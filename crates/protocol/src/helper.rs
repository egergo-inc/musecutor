//! Root-helper Unix socket protocol.
//!
//! The unprivileged executor forwards elevated command requests
//! to the root helper, which re-verifies both signatures and
//! proof of possession itself, owns the nonce store and the
//! authoritative audit log, and executes as root. Messages are
//! newline-delimited JSON, one request per connection. A
//! captured execution answers one reply; a streaming execution
//! (#68) answers zero or more chunk replies in offset order
//! per stream, then exactly one stream-final reply. Closing
//! the connection before the final reply is the executor's
//! cancellation signal to the helper. The request names the
//! reply shape explicitly so a captured consumer and a
//! streaming consumer can coexist until the captured path is
//! deleted (#68 remainder).

use serde::{Deserialize, Serialize};

use crate::channel::{AuditReport, CommandRequest, CommandResponse};
use crate::stream::{StreamChunk, StreamFinal};

/// Request from executor to root helper.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperRequest {
    /// Execute one elevated command, answering one captured
    /// `done` reply. Stays until dial-out consumes the
    /// streaming replies and the captured path is deleted.
    Execute {
        /// The forwarded command, verified again by the helper.
        request: Box<CommandRequest>,
    },
    /// Execute one elevated command streaming its output:
    /// zero or more `stream_chunk` replies as output is
    /// produced, then exactly one `stream_final` reply.
    /// Closing the connection before the final reply cancels
    /// the command.
    ExecuteStreaming {
        /// The forwarded command, verified again by the helper.
        request: Box<CommandRequest>,
    },
    /// Liveness probe.
    Ping,
}

/// Reply from root helper to executor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperReply {
    /// Execution finished.
    Done {
        /// Execution result.
        response: CommandResponse,
        /// Audit report.
        audit: AuditReport,
    },
    /// One streamed output chunk of a running elevated
    /// command (#68); the same offset-tagged chunk the
    /// executor forwards on the channel, so no re-chunking
    /// or re-offsetting happens at the executor.
    StreamChunk {
        /// The output chunk.
        chunk: StreamChunk,
    },
    /// Streaming execution finished: sent after every chunk
    /// reply, with the totals the executor checks against
    /// the chunks it received.
    StreamFinal {
        /// How the command ended and how much it produced.
        stream_final: StreamFinal,
        /// Audit report.
        audit: AuditReport,
    },
    /// Verification or policy rejection; nothing executed.
    Rejected {
        /// Coarse reason, no oracle detail.
        reason: String,
    },
    /// Liveness reply.
    Pong,
}

#[cfg(test)]
mod tests {
    use super::{HelperReply, HelperRequest};
    use crate::channel::AuditReport;
    use crate::stream::{OutputStream, StreamChunk, StreamFinal};

    #[test]
    fn round_trip_and_reject_unknown() {
        let json = serde_json::to_string(&HelperRequest::Ping).unwrap();
        assert!(matches!(
            serde_json::from_str::<HelperRequest>(&json).unwrap(),
            HelperRequest::Ping
        ));
        assert!(serde_json::from_str::<HelperRequest>(r#"{"type":"nope"}"#).is_err());
        // The streaming request is its own type tag, so a
        // helper that does not know it refuses rather than
        // answering captured replies to a streaming consumer.
        let streaming = serde_json::from_str::<HelperRequest>(
            r#"{"type":"execute_streaming","request":{"token":"t","session_ed25519_public_key":"AA","session_ml_dsa_65_public_key":"AA","proof":{"payload":{"jti":"j","method":"POST","path":"/v1/commands","body_sha384":"AA","iat":0,"nonce":"AA","purpose":"p","elevate":true},"ed25519_signature":"AA","ml_dsa_65_signature":"AA"},"command":{"argv":["true"]}}}"#,
        )
        .unwrap();
        assert!(matches!(streaming, HelperRequest::ExecuteStreaming { .. }));
        assert!(
            serde_json::to_string(&streaming)
                .unwrap()
                .contains(r#""type":"execute_streaming""#)
        );
        let json = serde_json::to_string(&HelperReply::Pong).unwrap();
        assert!(matches!(
            serde_json::from_str::<HelperReply>(&json).unwrap(),
            HelperReply::Pong
        ));
    }

    #[test]
    fn streaming_replies_round_trip_and_reject_unknown_fields() {
        let chunk = HelperReply::StreamChunk {
            chunk: StreamChunk::new(OutputStream::Stderr, 7, b"hi"),
        };
        let json = serde_json::to_string(&chunk).unwrap();
        assert!(json.contains(r#""type":"stream_chunk""#), "{json}");
        assert!(matches!(
            serde_json::from_str::<HelperReply>(&json).unwrap(),
            HelperReply::StreamChunk { .. }
        ));
        assert!(
            serde_json::from_str::<HelperReply>(
                r#"{"type":"stream_chunk","chunk":{"stream":"stdout","offset":0,"data":"aGk"},"extra":1}"#
            )
            .is_err()
        );

        let final_reply = HelperReply::StreamFinal {
            stream_final: StreamFinal {
                exit_code: Some(0),
                timed_out: false,
                cancelled: false,
                stdout_bytes: 2,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: AuditReport {
                jti: "j".to_owned(),
                machine: "host-a".to_owned(),
                user: "alice".to_owned(),
                sudo: true,
                purpose: "Test.".to_owned(),
                command: "true".to_owned(),
                at: 0,
            },
        };
        let json = serde_json::to_string(&final_reply).unwrap();
        assert!(json.contains(r#""type":"stream_final""#), "{json}");
        assert!(matches!(
            serde_json::from_str::<HelperReply>(&json).unwrap(),
            HelperReply::StreamFinal { .. }
        ));
    }
}
