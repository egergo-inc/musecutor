//! Server-to-executor channel message types.
//!
//! The transport (authenticated channel, issue #15) carries these
//! as JSON. The executor verifies token and proof itself; the
//! server is a courier, never an authority on scope.

use serde::{Deserialize, Serialize};

use crate::pop::ProofOfPossession;
use crate::stream::{StreamAck, StreamChunk, StreamFinal};
use crate::transfer::{
    TransferAbortReason, TransferAck, TransferChunk, TransferRequest, TransferTrailer,
};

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

/// Result of one executed command.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandResponse {
    /// Token identifier the command ran under.
    pub jti: String,
    /// Process exit code, if it exited normally.
    pub exit_code: Option<i32>,
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error.
    pub stderr: String,
    /// Whether the command was killed at its timeout.
    pub timed_out: bool,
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
    /// Whether root execution was approved.
    pub sudo: bool,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Command as presented.
    pub command: String,
    /// Time, Unix seconds.
    pub at: i64,
}

/// One file-transfer chunk. Each chunk is bound to the session by
/// its own proof of possession over the chunk hash, offset, and
/// purpose (issue #58); the receiver writes to a temporary path,
/// verifies the whole-file hash, then renames.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileChunk {
    /// Token identifier the transfer runs under.
    pub jti: String,
    /// Destination path on the executor.
    pub path: String,
    /// Byte offset of this chunk in the file.
    pub offset: u64,
    /// Chunk bytes, base64url.
    pub data: String,
    /// SHA-384 hex of the whole file.
    pub file_sha384_hex: String,
    /// Total file size in bytes.
    pub total_bytes: u64,
}

/// One frame on the Noise channel, JSON inside the encrypted
/// transport. Frames are capped near 32 KiB on the wire to limit
/// head-of-line blocking; large payloads chunk.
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
        /// Executor software version.
        version: String,
    },
    /// Coordinator greeting: its clock for expiry sanity.
    Welcome {
        /// Coordinator time, Unix seconds.
        now: i64,
    },
    /// Coordinator dispatches one command.
    Dispatch {
        /// Correlation identifier for this command.
        command_id: String,
        /// The forwarded command.
        request: Box<CommandRequest>,
    },
    /// Executor returns one command result.
    Result {
        /// Correlation identifier from dispatch.
        command_id: String,
        /// Execution result.
        response: CommandResponse,
        /// Audit report for the server-side table.
        audit: AuditReport,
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
    /// Executor ends a streamed command: exit status,
    /// timeout/cancellation state, and total bytes per stream.
    /// Sent after the command's chunks; there is no whole-output
    /// result frame in the streaming mode (#68).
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
    /// One file-transfer chunk in either direction.
    File {
        /// Correlation identifier for this transfer.
        command_id: String,
        /// The file chunk.
        chunk: FileChunk,
    },
    /// Coordinator starts one file transfer: capability token,
    /// dual-signed manifest, and session public keys. The
    /// executor verifies all three before opening anything (#58).
    TransferStart {
        /// The forwarded transfer request.
        request: Box<TransferRequest>,
        /// Receiver's durably received byte count for a
        /// download resume: the executor opens the sender
        /// there and streams only the unacknowledged tail
        /// (#181). Zero for a fresh transfer and for
        /// uploads, where the executor's retained temp file
        /// is the authoritative resume state and a nonzero
        /// value is refused.
        resume_offset: u64,
    },
    /// One file-transfer chunk in either direction, tagged by
    /// transfer ID and byte offset inside the chunk (#58).
    TransferChunk {
        /// The file chunk.
        chunk: TransferChunk,
    },
    /// Receiver acknowledges durably received transfer bytes;
    /// after a channel drop the sender resumes from the
    /// acknowledged offset (#58).
    TransferAck {
        /// Acknowledged transfer and next offset.
        ack: TransferAck,
    },
    /// Sender ends a transfer with the actual size and
    /// whole-file SHA-384 trailer (#58).
    TransferComplete {
        /// The end-of-transfer trailer.
        trailer: TransferTrailer,
    },
    /// Either side aborts a transfer before completion; the
    /// receiver deletes its retained temp file (#58).
    TransferAbort {
        /// Transfer being aborted.
        transfer_id: String,
        /// Why the transfer ended early.
        reason: TransferAbortReason,
    },
    /// Coordinator acknowledges a result; executor may drop its
    /// in-memory buffer for this command.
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
        };
        let json = serde_json::to_string(&frame).unwrap();
        let back: ChannelFrame = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, ChannelFrame::Hello { .. }));
        assert!(serde_json::from_str::<ChannelFrame>(r#"{"type":"nope"}"#).is_err());

        // Streaming frames (#68) round-trip with their tags.
        let frames = [
            ChannelFrame::Stream {
                command_id: "c1".to_owned(),
                chunk: StreamChunk::new(OutputStream::Stdout, 7, b"hi"),
            },
            ChannelFrame::Cancel {
                command_id: "c1".to_owned(),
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
            },
        })
        .unwrap();
        assert!(
            final_json.contains(r#""type":"stream_final""#),
            "{final_json}"
        );
        assert!(serde_json::from_str::<ChannelFrame>(&final_json).is_ok());
    }
}
