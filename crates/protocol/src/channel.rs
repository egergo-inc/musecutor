//! Server-to-executor channel message types.
//!
//! The transport (authenticated channel, issue #15) carries these
//! as JSON. The executor verifies token and proof itself; the
//! server is a courier, never an authority on scope.

use serde::{Deserialize, Serialize};

use crate::pop::ProofOfPossession;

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

/// One streamed output chunk, executor to server to client.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamChunk {
    /// Token identifier the command runs under.
    pub jti: String,
    /// `stdout` or `stderr`.
    pub stream: String,
    /// Chunk bytes, base64url.
    pub data: String,
    /// Sequence number within the stream, starting at 0.
    pub sequence: u64,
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
    Stream {
        /// Correlation identifier from dispatch.
        command_id: String,
        /// The output chunk.
        chunk: StreamChunk,
    },
    /// One file-transfer chunk in either direction.
    File {
        /// Correlation identifier for this transfer.
        command_id: String,
        /// The file chunk.
        chunk: FileChunk,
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
    }
}
