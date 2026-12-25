//! In-memory command outcome buffer.
//!
//! Captured results and streamed finals live only in executor
//! memory until the coordinator acknowledges them; a restart
//! loses them by design. On reconnect, unacknowledged outcomes
//! are resent (#68): a resent final completes the coordinator
//! waiter and records audit even when the first final was lost
//! with the channel, with any missing chunks declared through
//! the final totals.

use std::collections::HashMap;

use musecutor_protocol::channel::{AuditReport, CommandResponse};
use musecutor_protocol::stream::StreamFinal;

/// One buffered result awaiting coordinator ack.
#[derive(Clone, Debug)]
pub struct BufferedResult {
    /// Execution result.
    pub response: CommandResponse,
    /// Audit report for the server-side table.
    pub audit: AuditReport,
}

/// One buffered stream final awaiting coordinator ack.
#[derive(Clone, Debug)]
pub struct BufferedStreamFinal {
    /// How the streamed command ended and how much it produced.
    pub stream_final: StreamFinal,
    /// Audit report for the server-side table.
    pub audit: AuditReport,
}

/// Outcomes keyed by command identifier. A command ends as
/// exactly one of a captured result or a stream final, so the
/// two maps never hold the same identifier.
#[derive(Default)]
pub struct ResultBuffer {
    results: HashMap<String, BufferedResult>,
    finals: HashMap<String, BufferedStreamFinal>,
}

impl ResultBuffer {
    /// Store a result until acknowledged.
    pub fn store(&mut self, command_id: &str, result: BufferedResult) {
        self.results.insert(command_id.to_owned(), result);
    }

    /// Store a stream final until acknowledged.
    pub fn store_final(&mut self, command_id: &str, buffered: BufferedStreamFinal) {
        self.finals.insert(command_id.to_owned(), buffered);
    }

    /// Drop an outcome on coordinator ack, captured or
    /// streamed. Returns whether it existed.
    pub fn ack(&mut self, command_id: &str) -> bool {
        let captured = self.results.remove(command_id).is_some();
        let streamed = self.finals.remove(command_id).is_some();
        captured || streamed
    }

    /// Unacknowledged results to resend after reconnect.
    #[must_use]
    pub fn pending(&self) -> Vec<(&str, &BufferedResult)> {
        self.results
            .iter()
            .map(|(id, result)| (id.as_str(), result))
            .collect()
    }

    /// Unacknowledged stream finals to resend after reconnect.
    #[must_use]
    pub fn pending_finals(&self) -> Vec<(&str, &BufferedStreamFinal)> {
        self.finals
            .iter()
            .map(|(id, buffered)| (id.as_str(), buffered))
            .collect()
    }

    /// Number of unacknowledged outcomes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.results.len() + self.finals.len()
    }

    /// Whether nothing awaits ack.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.results.is_empty() && self.finals.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::{AuditReport, CommandResponse};

    use super::{BufferedResult, BufferedStreamFinal, ResultBuffer};

    fn result() -> BufferedResult {
        BufferedResult {
            response: CommandResponse {
                jti: "j".to_owned(),
                exit_code: Some(0),
                stdout: "ok".to_owned(),
                stderr: String::new(),
                timed_out: false,
            },
            audit: AuditReport {
                jti: "j".to_owned(),
                machine: "host-a".to_owned(),
                user: "carol".to_owned(),
                sudo: false,
                purpose: "Test.".to_owned(),
                command: "true".to_owned(),
                at: 0,
            },
        }
    }

    #[test]
    fn store_ack_pending() {
        let mut buffer = ResultBuffer::default();
        assert!(buffer.is_empty());
        buffer.store("c1", result());
        buffer.store("c2", result());
        assert_eq!(buffer.len(), 2);
        assert_eq!(buffer.pending().len(), 2);
        assert!(buffer.ack("c1"));
        assert!(!buffer.ack("c1"));
        assert_eq!(buffer.len(), 1);
    }

    #[test]
    fn stream_final_store_ack_pending() {
        let mut buffer = ResultBuffer::default();
        buffer.store_final(
            "c9",
            BufferedStreamFinal {
                stream_final: musecutor_protocol::stream::StreamFinal {
                    exit_code: Some(0),
                    timed_out: false,
                    cancelled: false,
                    stdout_bytes: 3,
                    stderr_bytes: 0,
                    stdout_sha384_hex: "ab".to_owned(),
                    stderr_sha384_hex: "cd".to_owned(),
                },
                audit: result().audit,
            },
        );
        assert_eq!(buffer.len(), 1);
        assert!(!buffer.is_empty());
        let pending = buffer.pending_finals();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, "c9");
        assert_eq!(pending[0].1.stream_final.stdout_bytes, 3);
        assert!(buffer.pending().is_empty());
        // The coordinator ack for a final is the same Ack frame
        // as for a captured result; it drops the final.
        assert!(buffer.ack("c9"));
        assert!(!buffer.ack("c9"));
        assert!(buffer.is_empty());
    }
}
