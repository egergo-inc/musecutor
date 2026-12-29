//! Server-to-executor channel message types.
//!
//! The transport (authenticated channel, issue #15) carries these
//! as JSON. The executor verifies token and proof itself; the
//! server is a courier, never an authority on scope.

use serde::{Deserialize, Serialize};

use crate::pop::ProofOfPossession;
use crate::stream::{StreamAck, StreamChunk, StreamFinal};
use crate::transfer::{
    DownloadRequest, TransferAbortReason, TransferAck, TransferChunk, TransferStarted,
    UploadRequest,
};

/// Wire protocol version of the executor channel, separate
/// from the package version. Upgrades are lockstep-only
/// (#539): a peer announcing a different protocol version is
/// refused by name instead of failing as an opaque disconnect.
/// Version 0 is reserved for peers predating this field, which
/// parse through the serde default and are then refused with
/// the same named reason. Bump on any wire-incompatible frame
/// change. Version 4 raises the WebSocket message/frame
/// caps to one maximum Noise message (65,535 wire bytes,
/// 65,519 plaintext bytes) for binary transfer pieces
/// (#829); version 3 capped the wire at a 32 KiB JSON
/// frame plus tag. The greeting framing is unchanged, so
/// a version-3 peer is refused by name from its announced
/// version.
pub const PROTOCOL_VERSION: u32 = 4;

/// One command forwarded from the server to an executor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRequest {
    /// Dual-signed capability token (JWS General JSON).
    pub token: String,
    /// Dual-signed proof of possession for this command.
    pub proof: ProofOfPossession,
    /// Command specification as presented by the client.
    pub command: serde_json::Value,
    /// Session Ed25519 public key, base64url. Bound by token `cnf`.
    pub session_ed25519_public_key: String,
    /// Session ML-DSA-65 public key, base64url. Bound by token `cnf`.
    pub session_ml_dsa_65_public_key: String,
}

/// Audit entry reported by an executor after execution. The
/// executor-local JSONL remains the ground truth; this report feeds
/// the server-side audit table and UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditReport {
    /// Token identifier.
    pub jti: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether this command ran (or, on a refusal, was
    /// dispatched to run) as root: the proof elevate flag
    /// (#696), not the session scope flag. An unflagged
    /// command in a sudo session reports `false`; transfers
    /// never elevate and always report `false`.
    pub sudo: bool,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Command as presented.
    pub command: String,
    /// Time, Unix seconds.
    pub at: i64,
    /// Why the executor rejected the command without running
    /// it; `None` when the command ran. Defaults to `None` so
    /// reports from executors predating this field still parse.
    #[serde(default)]
    pub rejection_reason: Option<String>,
}

/// One frame on the Noise channel: JSON plaintext in one
/// Noise transport message in one WebSocket binary
/// message. JSON plaintext is capped at 32 KiB to limit
/// head-of-line blocking; large payloads chunk. Internal
/// transfer pieces still travel as JSON `transfer_chunk`
/// frames in this step.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelFrame {
    /// Executor greeting after handshake: identity and versions.
    Hello {
        /// Machine name this executor serves.
        machine: String,
        /// Unix user this instance executes as.
        user: String,
        /// Whether a root helper is configured for elevation.
        elevation_available: bool,
        /// Executor software (package) version.
        version: String,
        /// Executor wire protocol version; absent in peers
        /// predating #539, which default to 0 and are refused.
        #[serde(default)]
        protocol_version: u32,
    },
    /// Coordinator greeting: its clock for expiry sanity.
    Welcome {
        /// Coordinator time, Unix seconds.
        now: i64,
        /// Coordinator software (package) version; absent in
        /// peers predating #539.
        #[serde(default)]
        version: String,
        /// Coordinator wire protocol version; absent in peers
        /// predating #539, which default to 0 and are refused.
        #[serde(default)]
        protocol_version: u32,
    },
    /// Coordinator refusal of the channel before registration,
    /// naming the reason so the executor log states why instead
    /// of a bare disconnect (#539). Sent only for protocol
    /// version mismatch; allowlist refusal stays silent.
    Refused {
        /// Machine-readable refusal reason.
        reason: String,
        /// Protocol version the coordinator requires.
        expected_protocol_version: u32,
        /// Protocol version the executor announced.
        actual_protocol_version: u32,
    },
    /// Coordinator dispatches one command.
    Dispatch {
        /// Correlation identifier for this command.
        command_id: String,
        /// The forwarded command.
        request: Box<CommandRequest>,
    },
    /// Executor streams one output chunk for a running command.
    /// The chunk carries its stream and byte offset within that
    /// stream; `command_id` tags the command (#68).
    Stream {
        /// Correlation identifier from dispatch.
        command_id: String,
        /// The output chunk.
        chunk: StreamChunk,
    },
    /// Executor ends a command: exit status,
    /// timeout/cancellation state, and total bytes per stream.
    /// Sent after the command's chunks; streaming is the only
    /// output mode and there is no whole-output result frame
    /// (#68).
    StreamFinal {
        /// Correlation identifier from dispatch.
        command_id: String,
        /// How the command ended and how much it produced.
        stream_final: StreamFinal,
        /// Audit report for the server-side table.
        audit: AuditReport,
    },
    /// Coordinator cancels a running command (client disconnect
    /// or explicit cancel): the executor kills the process group
    /// and answers with a cancelled final frame. Highest-priority
    /// control frame (#68).
    Cancel {
        /// Correlation identifier from dispatch.
        command_id: String,
    },
    /// Coordinator acknowledges streamed bytes; after a channel
    /// drop the executor resumes the stream from the acknowledged
    /// offset (#68).
    StreamAck {
        /// Correlation identifier from dispatch.
        command_id: String,
        /// Acknowledged stream and next offset.
        ack: StreamAck,
    },
    /// Coordinator starts one upload (#550, #799):
    /// capability token, dual-signed proof of possession
    /// over the `{transfer_id, path, size, sha384, mode,
    /// overwrite}` body, and session public keys. The
    /// executor verifies all three, including proof
    /// freshness and nonce replay, before opening anything.
    UploadStart {
        /// The forwarded upload request.
        request: Box<UploadRequest>,
    },
    /// Coordinator starts one download (#549, #799):
    /// capability token, dual-signed proof of possession
    /// over the `{transfer_id, path}` body, and session
    /// public keys. The executor verifies all three before
    /// opening, measuring, or hashing anything.
    DownloadStart {
        /// The forwarded download request.
        request: Box<DownloadRequest>,
    },
    /// Executor answers a transfer start with the whole-file
    /// size and SHA-384 (measured and hashed at download
    /// start, echoed from the signed upload body) and the
    /// first wanted offset (#799).
    TransferStarted {
        /// The start answer.
        started: TransferStarted,
    },
    /// Coordinator asks the executor to serve one download
    /// range (#799): the executor answers with internal
    /// pieces covering exactly the range, then a
    /// [`ChannelFrame::TransferAck`] naming the offset one
    /// past it. Bounds are validated against the started
    /// size; an invalid range answers `TransferAbort` with
    /// `range_invalid` or `chunk_too_large`.
    TransferRange {
        /// Transfer the range belongs to.
        transfer_id: String,
        /// Byte offset of the range within the file.
        offset: u64,
        /// Range length, at most the client chunk cap.
        length: u64,
    },
    /// Coordinator offers one upload chunk (#799) before
    /// any piece flows: the executor answers a
    /// [`ChannelFrame::TransferAck`] naming the offset it
    /// wants; only an answer equal to `offset` accepts, and
    /// the coordinator then feeds the chunk as internal
    /// pieces, which the executor acknowledges again with
    /// the next wanted offset (and `landed` on the final,
    /// hash-verified landing). Any other answer is pushback
    /// and no pieces flow.
    TransferOffer {
        /// Transfer the chunk belongs to.
        transfer_id: String,
        /// Byte offset the chunk is offered at.
        offset: u64,
        /// Chunk length, at most the client chunk cap; zero
        /// only for the empty-file chunk that lands it.
        length: u64,
    },
    /// One internal file-transfer piece in either
    /// direction, tagged by transfer ID and byte offset
    /// (#799). Client chunks are split into pieces by the
    /// coordinator and download pieces are reassembled by
    /// it; the client never sees this framing.
    TransferChunk {
        /// The file piece.
        chunk: TransferChunk,
    },
    /// Executor acknowledgement or pushback (#799): the
    /// offset it wants next for an upload, or one past the
    /// download range just served. Ranked below pieces so
    /// a range acknowledgement never overtakes the pieces
    /// it terminates.
    TransferAck {
        /// Acknowledged transfer, next offset, landed flag.
        ack: TransferAck,
    },
    /// Either side aborts a transfer before completion; the
    /// executor deletes its upload temp file. Idle expiry
    /// needs no frame: each side expires its own state
    /// (#799).
    TransferAbort {
        /// Transfer being aborted.
        transfer_id: String,
        /// Why the transfer ended early.
        reason: TransferAbortReason,
    },
    /// Coordinator forwards the client's download
    /// completion signal (#811): the final byte arrived
    /// and the client verified the whole-file hash, so
    /// the executor drops the transfer state and releases
    /// its concurrency slot now instead of at idle
    /// expiry. Unknown or incomplete transfers are
    /// ignored; the idle timeout remains the fallback.
    TransferComplete {
        /// Transfer being completed.
        transfer_id: String,
    },
    /// Coordinator acknowledges a stream final; executor may
    /// drop its in-memory buffer for this command.
    Ack {
        /// Correlation identifier being acknowledged.
        command_id: String,
    },
    /// Liveness probe either direction.
    Ping {
        /// Probe sequence number.
        sequence: u64,
    },
    /// Liveness reply.
    Pong {
        /// Sequence number from the ping.
        sequence: u64,
    },
}

#[cfg(test)]
mod frame_tests {
    use super::ChannelFrame;
    use crate::stream::{OutputStream, StreamAck, StreamChunk, StreamFinal};

    #[test]
    fn frames_round_trip_and_reject_unknown() {
        let frame = ChannelFrame::Hello {
            machine: "host-a".to_owned(),
            user: "alice".to_owned(),
            elevation_available: true,
            version: "0.1.0".to_owned(),
            protocol_version: super::PROTOCOL_VERSION,
        };
        let json = serde_json::to_string(&frame).unwrap();
        let back: ChannelFrame = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, ChannelFrame::Hello { .. }));
        assert!(serde_json::from_str::<ChannelFrame>(r#"{"type":"nope"}"#).is_err());
        // Pre-#799 transfer frames refuse cleanly: the
        // trailer/complete frame no longer exists, and the
        // protocol version bump refuses the peer by name
        // before any frame is honoured.
        assert!(
            serde_json::from_str::<ChannelFrame>(
                r#"{"type":"transfer_complete","trailer":{"transfer_id":"t","size":1,"sha384":"AA"}}"#
            )
            .is_err()
        );
        assert_eq!(super::PROTOCOL_VERSION, 4);

        // Streaming frames (#68) round-trip with their tags.
        let frames = [
            ChannelFrame::Stream {
                command_id: "c1".to_owned(),
                chunk: StreamChunk::new(OutputStream::Stdout, 7, b"hi"),
            },
            ChannelFrame::Cancel {
                command_id: "c1".to_owned(),
            },
            ChannelFrame::TransferComplete {
                transfer_id: "t1".to_owned(),
            },
            ChannelFrame::StreamAck {
                command_id: "c1".to_owned(),
                ack: StreamAck {
                    stream: OutputStream::Stderr,
                    next_offset: 3,
                },
            },
        ];
        for frame in frames {
            let back: ChannelFrame =
                serde_json::from_str(&serde_json::to_string(&frame).unwrap()).unwrap();
            assert_eq!(
                serde_json::to_string(&back).unwrap(),
                serde_json::to_string(&frame).unwrap()
            );
        }
        let final_json = serde_json::to_string(&ChannelFrame::StreamFinal {
            command_id: "c1".to_owned(),
            stream_final: StreamFinal {
                exit_code: Some(0),
                timed_out: false,
                cancelled: false,
                signal: None,
                stdout_bytes: 2,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: super::AuditReport {
                jti: "j".to_owned(),
                machine: "host-a".to_owned(),
                user: "alice".to_owned(),
                sudo: false,
                purpose: "Test.".to_owned(),
                command: "true".to_owned(),
                at: 0,
                rejection_reason: None,
            },
        })
        .unwrap();
        assert!(
            final_json.contains(r#""type":"stream_final""#),
            "{final_json}"
        );
        assert!(serde_json::from_str::<ChannelFrame>(&final_json).is_ok());
    }

    #[test]
    fn pre_versioning_peers_parse_as_protocol_zero() {
        // A Hello/Welcome from before #539 has no protocol
        // version field; it must parse as 0 so the receiver can
        // refuse it by name instead of failing to parse.
        let hello: ChannelFrame = serde_json::from_str(
            r#"{"type":"hello","machine":"host-a","user":"alice","elevation_available":false,"version":"0.1.0"}"#,
        )
        .unwrap();
        assert!(matches!(
            hello,
            ChannelFrame::Hello {
                protocol_version: 0,
                ..
            }
        ));
        let welcome: ChannelFrame = serde_json::from_str(r#"{"type":"welcome","now":42}"#).unwrap();
        assert!(matches!(
            welcome,
            ChannelFrame::Welcome {
                protocol_version: 0,
                ..
            }
        ));
        let refused = ChannelFrame::Refused {
            reason: "protocol_version_mismatch".to_owned(),
            expected_protocol_version: super::PROTOCOL_VERSION,
            actual_protocol_version: 0,
        };
        let back: ChannelFrame =
            serde_json::from_str(&serde_json::to_string(&refused).unwrap()).unwrap();
        assert!(matches!(
            back,
            ChannelFrame::Refused {
                actual_protocol_version: 0,
                ..
            }
        ));
    }
}
