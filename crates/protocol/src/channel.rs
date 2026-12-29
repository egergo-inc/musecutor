//! Server-to-executor channel message types.
//!
//! The transport (authenticated channel, issue #15) carries these
//! as JSON. The executor verifies token and proof itself; the
//! server is a courier, never an authority on scope.

use serde::{Deserialize, Serialize};

use crate::binary_transfer::{BINARY_TRANSFER_PREFIX_BYTE, BinaryTransferPiece};

use crate::pop::ProofOfPossession;
use crate::stream::{StreamAck, StreamChunk, StreamFinal};
use crate::transfer::{
    DownloadRequest, TransferAbortReason, TransferAck, TransferStarted, UploadRequest,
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

/// Exact argv from a presented command specification
/// (#849): `Some` only when `argv` is an array whose every
/// element is a string, so a malformed presented command
/// yields `None` rather than a partial argv with the
/// non-string elements silently dropped.
#[must_use]
pub fn presented_argv(command: &serde_json::Value) -> Option<Vec<String>> {
    command
        .get("argv")?
        .as_array()?
        .iter()
        .map(|element| element.as_str().map(str::to_owned))
        .collect()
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
    /// Command as presented: the lossy space-joined argv
    /// rendering, kept for display and search and for rows
    /// that predate `argv` (#849).
    pub command: String,
    /// Exact argv as presented (#849); `None` for transfers,
    /// which run no command, for rejections whose presented
    /// command had no well-formed string-array argv, and for
    /// reports predating this field. Stored whole or not at
    /// all: a truncated argv is a wrong argv, so a report
    /// that cannot fit the channel frame cap drops this
    /// field whole instead of carrying a partial argv.
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    /// Time, Unix seconds.
    pub at: i64,
    /// Why the executor rejected the command without running
    /// it; `None` when the command ran. Defaults to `None` so
    /// reports from executors predating this field still parse.
    #[serde(default)]
    pub rejection_reason: Option<String>,
}

/// One JSON frame on the Noise channel, carried as the
/// plaintext of one Noise transport message in one
/// WebSocket binary message. JSON plaintext is capped at
/// 32 KiB to limit head-of-line blocking; large payloads
/// chunk. Transfer pieces travel as binary channel
/// messages instead (#830, #831, see
/// [`ChannelMessage`]); there is no JSON transfer
/// piece frame, and an old `transfer_chunk` frame is
/// an unknown frame type, refused as malformed (#834).
/// Protocol version stays 4.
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
        /// Audit report for the server-side table, boxed so
        /// the frame enum stays small.
        audit: Box<AuditReport>,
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

/// Why a channel-message plaintext was refused. Every
/// refusal is malformed channel input: nothing is
/// dispatched from it and the caller drops the connection,
/// as for a decrypt or JSON parse failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelMessageError {
    /// Unknown leading byte, oversize or unparseable JSON,
    /// or malformed binary piece framing.
    Malformed,
}

impl std::fmt::Display for ChannelMessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed channel message"),
        }
    }
}

impl std::error::Error for ChannelMessageError {}

/// One post-handshake channel message (#830): either a
/// JSON control frame or a binary transfer piece, carried
/// as the plaintext of one Noise transport message in one
/// WebSocket binary message. The leading plaintext byte
/// classifies it:
/// `{` selects the JSON decoder and the binary prefix
/// byte ([`BINARY_TRANSFER_PREFIX_BYTE`]) selects the
/// piece decoder; any other leading byte, including an
/// empty plaintext, is malformed. Control frames stay
/// JSON; only transfer pieces go binary.
#[derive(Clone, Debug)]
pub enum ChannelMessage {
    /// One JSON channel frame, at most
    /// [`crate::noise_channel::MAX_JSON_FRAME_BYTES`] of
    /// plaintext. Boxed so a channel message stays the
    /// size of its binary-piece variant in queues.
    Json(Box<ChannelFrame>),
    /// One binary transfer piece: header, envelope, and
    /// raw tail together at most 65,519 plaintext bytes,
    /// a full piece filling it exactly (see
    /// [`BinaryTransferPiece`]).
    Binary(BinaryTransferPiece),
}

impl From<ChannelFrame> for ChannelMessage {
    fn from(frame: ChannelFrame) -> Self {
        Self::Json(Box::new(frame))
    }
}

impl ChannelMessage {
    /// Encode this message as one channel-message
    /// plaintext for one Noise transport message. The
    /// JSON cap is enforced here, before any Noise nonce
    /// is consumed, so a refused oversize frame never
    /// desynchronises the transport.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelMessageError::Malformed`] when a
    /// JSON frame serializes past the JSON plaintext cap
    /// or a binary piece does not encode.
    pub fn encode_plaintext(&self) -> Result<Vec<u8>, ChannelMessageError> {
        match self {
            Self::Json(frame) => {
                let json = serde_json::to_vec(frame).map_err(|_| ChannelMessageError::Malformed)?;
                if json.len() > crate::noise_channel::MAX_JSON_FRAME_BYTES {
                    return Err(ChannelMessageError::Malformed);
                }
                Ok(json)
            }
            Self::Binary(piece) => piece
                .encode_plaintext()
                .map_err(|_| ChannelMessageError::Malformed),
        }
    }

    /// Decode one channel-message plaintext, classifying
    /// on its leading byte: `{` is a JSON control frame
    /// (still bounded by the JSON plaintext cap) and the
    /// binary prefix byte is a binary transfer piece.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelMessageError::Malformed`] on an
    /// empty plaintext, any other leading byte, oversize
    /// or unparseable JSON, or malformed binary framing;
    /// nothing is dispatched from a refused message.
    pub fn decode_plaintext(plaintext: &[u8]) -> Result<Self, ChannelMessageError> {
        match plaintext.first() {
            Some(b'{') => {
                if plaintext.len() > crate::noise_channel::MAX_JSON_FRAME_BYTES {
                    return Err(ChannelMessageError::Malformed);
                }
                serde_json::from_slice(plaintext)
                    .map(|frame| Self::Json(Box::new(frame)))
                    .map_err(|_| ChannelMessageError::Malformed)
            }
            Some(&BINARY_TRANSFER_PREFIX_BYTE) => BinaryTransferPiece::decode_plaintext(plaintext)
                .map(Self::Binary)
                .map_err(|_| ChannelMessageError::Malformed),
            _ => Err(ChannelMessageError::Malformed),
        }
    }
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
            audit: Box::new(super::AuditReport {
                jti: "j".to_owned(),
                machine: "host-a".to_owned(),
                user: "alice".to_owned(),
                sudo: false,
                purpose: "Test.".to_owned(),
                command: "true".to_owned(),
                argv: Some(vec!["true".to_owned()]),
                at: 0,
                rejection_reason: None,
            }),
        })
        .unwrap();
        assert!(
            final_json.contains(r#""type":"stream_final""#),
            "{final_json}"
        );
        assert!(serde_json::from_str::<ChannelFrame>(&final_json).is_ok());
    }

    #[test]
    fn audit_report_argv_round_trips_exactly_and_defaults_absent() {
        // #849: spaces, quotes, semicolons, $, empty strings
        // and newlines survive exactly; the lossy rendering
        // alone could not distinguish these argv.
        let argv = vec![
            "a b".to_owned(),
            "c\"d".to_owned(),
            "e;f".to_owned(),
            "$HOME".to_owned(),
            String::new(),
            "g\nh".to_owned(),
        ];
        let report = super::AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "alice".to_owned(),
            sudo: false,
            purpose: "Test.".to_owned(),
            command: argv.join(" "),
            argv: Some(argv.clone()),
            at: 0,
            rejection_reason: None,
        };
        let back: super::AuditReport =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(back.argv, Some(argv));
        // A report predating argv still parses, absent.
        let legacy: super::AuditReport = serde_json::from_str(
            r#"{"jti":"j","machine":"host-a","user":"alice","sudo":false,"purpose":"Test.","command":"true","at":0}"#,
        )
        .unwrap();
        assert_eq!(legacy.argv, None);
        // Presented argv is whole or absent, never partial.
        assert_eq!(
            super::presented_argv(&serde_json::json!({"argv": ["a b", ""]})),
            Some(vec!["a b".to_owned(), String::new()])
        );
        assert_eq!(
            super::presented_argv(&serde_json::json!({"argv": ["a", 1]})),
            None
        );
        assert_eq!(super::presented_argv(&serde_json::json!({})), None);
    }

    #[test]
    fn channel_message_classifies_json_and_binary_plaintext() {
        use super::{ChannelMessage, ChannelMessageError};
        use crate::binary_transfer::BinaryTransferPiece;

        let ping = ChannelMessage::from(ChannelFrame::Ping { sequence: 7 });
        let plaintext = ping.encode_plaintext().unwrap();
        assert_eq!(plaintext.first(), Some(&b'{'));
        assert!(matches!(
            ChannelMessage::decode_plaintext(&plaintext).unwrap(),
            ChannelMessage::Json(frame)
                if matches!(*frame, ChannelFrame::Ping { sequence: 7 })
        ));

        let piece = ChannelMessage::Binary(BinaryTransferPiece {
            transfer_id: "transfer-1".to_owned(),
            offset: 4096,
            data: b"hello".to_vec(),
        });
        let plaintext = piece.encode_plaintext().unwrap();
        assert_eq!(plaintext.first(), Some(&0x00));
        let ChannelMessage::Binary(back) = ChannelMessage::decode_plaintext(&plaintext).unwrap()
        else {
            panic!("binary piece expected");
        };
        assert_eq!(back.transfer_id, "transfer-1");
        assert_eq!(back.offset, 4096);
        assert_eq!(back.data, b"hello");

        // The old JSON piece frame (#834) is an unknown
        // frame type now: it refuses as malformed, like
        // any unknown frame, dispatching nothing.
        assert_eq!(
            ChannelMessage::decode_plaintext(
                br#"{"type":"transfer_chunk","chunk":{"transfer_id":"t","offset":0,"data":"eA"}}"#
            )
            .unwrap_err(),
            ChannelMessageError::Malformed
        );
        assert!(
            serde_json::from_str::<ChannelFrame>(
                r#"{"type":"transfer_chunk","chunk":{"transfer_id":"t","offset":0,"data":"eA"}}"#
            )
            .is_err()
        );

        // Empty plaintext, any other leading byte, broken
        // JSON, and malformed binary framing all refuse.
        for plaintext in [
            &b""[..],
            &b"\x01{}"[..],
            &b" {\"type\":\"ping\",\"sequence\":1}"[..],
            &b"{\"type\":\"nope\"}"[..],
            &b"\x00\x00"[..],
            &b"\x00\x00\x02{}x"[..],
        ] {
            assert_eq!(
                ChannelMessage::decode_plaintext(plaintext).unwrap_err(),
                ChannelMessageError::Malformed,
                "{plaintext:?}"
            );
        }
        // Oversize JSON refuses on decode even though one
        // Noise message could carry it, and at encode.
        let mut oversize = vec![b'{'];
        oversize.resize(crate::noise_channel::MAX_JSON_FRAME_BYTES + 1, b' ');
        assert_eq!(
            ChannelMessage::decode_plaintext(&oversize).unwrap_err(),
            ChannelMessageError::Malformed
        );
        let oversize_frame = ChannelMessage::from(ChannelFrame::Cancel {
            command_id: "c".repeat(crate::noise_channel::MAX_JSON_FRAME_BYTES),
        });
        assert_eq!(
            oversize_frame.encode_plaintext(),
            Err(ChannelMessageError::Malformed)
        );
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
