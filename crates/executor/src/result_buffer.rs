//! In-memory command result buffer.
//!
//! Results live only in executor memory until the coordinator
//! acknowledges them; a restart loses them by design. On
//! reconnect, unacknowledged results are resent.

use std::collections::HashMap;

use musecutor_protocol::channel::{AuditReport, CommandResponse};

/// One buffered result awaiting coordinator ack.
#[derive(Clone, Debug)]
pub struct BufferedResult {
    /// Execution result.
    pub response: CommandResponse,
    /// Audit report for the server-side table.
    pub audit: AuditReport,
}

/// Results keyed by command identifier.
#[derive(Default)]
pub struct ResultBuffer {
    results: HashMap<String, BufferedResult>,
}

impl ResultBuffer {
    /// Store a result until acknowledged.
    pub fn store(&mut self, command_id: &str, result: BufferedResult) {
        self.results.insert(command_id.to_owned(), result);
    }

    /// Drop a result on coordinator ack. Returns whether it existed.
    pub fn ack(&mut self, command_id: &str) -> bool {
        self.results.remove(command_id).is_some()
    }

    /// Unacknowledged results to resend after reconnect.
    #[must_use]
    pub fn pending(&self) -> Vec<(&str, &BufferedResult)> {
        self.results
            .iter()
            .map(|(id, result)| (id.as_str(), result))
            .collect()
    }

    /// Number of unacknowledged results.
    #[must_use]
    pub fn len(&self) -> usize {
        self.results.len()
    }

    /// Whether nothing awaits ack.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.results.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::{AuditReport, CommandResponse};

    use super::{BufferedResult, ResultBuffer};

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
                user: "egergo".to_owned(),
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
}
