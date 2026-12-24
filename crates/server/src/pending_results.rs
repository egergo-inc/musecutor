//! Pending command results awaiting executor response.
//!
//! Dispatch registers a waiter by command_id; the channel
//! handler completes it on Result. Waiters time out with the
//! command; nothing is queued for offline executors.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, Sender};

use musecutor_protocol::channel::{AuditReport, CommandResponse};

/// One completed result.
pub type CompletedResult = (CommandResponse, AuditReport);

/// Waiters by command identifier.
#[derive(Default)]
pub struct PendingResults {
    waiters: HashMap<String, Sender<CompletedResult>>,
}

impl PendingResults {
    /// Register a waiter, returning its receiver.
    pub fn register(&mut self, command_id: &str) -> Receiver<CompletedResult> {
        let (sender, receiver) = std::sync::mpsc::channel();
        self.waiters.insert(command_id.to_owned(), sender);
        receiver
    }

    /// Complete a waiter. Returns whether one existed.
    pub fn complete(&mut self, command_id: &str, result: CompletedResult) -> bool {
        match self.waiters.remove(command_id) {
            Some(sender) => sender.send(result).is_ok(),
            None => false,
        }
    }

    /// Drop a waiter on timeout.
    pub fn cancel(&mut self, command_id: &str) {
        self.waiters.remove(command_id);
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::{AuditReport, CommandResponse};

    use super::PendingResults;

    #[test]
    fn register_complete_cancel() {
        let mut pending = PendingResults::default();
        let receiver = pending.register("c1");
        let result = (
            CommandResponse {
                jti: "j".to_owned(),
                exit_code: Some(0),
                stdout: "ok".to_owned(),
                stderr: String::new(),
                timed_out: false,
            },
            AuditReport {
                jti: "j".to_owned(),
                machine: "host-a".to_owned(),
                user: "egergo".to_owned(),
                sudo: false,
                purpose: "Test.".to_owned(),
                command: "true".to_owned(),
                at: 0,
            },
        );
        assert!(pending.complete("c1", result));
        assert_eq!(receiver.recv().unwrap().0.stdout, "ok");
        assert!(!pending.complete(
            "c1",
            (
                CommandResponse {
                    jti: "j".to_owned(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    timed_out: false,
                },
                AuditReport {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "egergo".to_owned(),
                    sudo: false,
                    purpose: "Test.".to_owned(),
                    command: "true".to_owned(),
                    at: 0,
                },
            )
        ));
        pending.register("c2");
        pending.cancel("c2");
    }
}
