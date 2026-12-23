//! Root-helper Unix socket protocol.
//!
//! The unprivileged executor forwards elevated command requests
//! to the root helper, which re-verifies both signatures and
//! proof of possession itself, owns the nonce store and the
//! authoritative audit log, and executes as root. Messages are
//! newline-delimited JSON, one request per connection.

use serde::{Deserialize, Serialize};

use crate::channel::{AuditReport, CommandRequest, CommandResponse};

/// Request from executor to root helper.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperRequest {
    /// Execute one elevated command.
    Execute {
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

    #[test]
    fn round_trip_and_reject_unknown() {
        let json = serde_json::to_string(&HelperRequest::Ping).unwrap();
        assert!(matches!(
            serde_json::from_str::<HelperRequest>(&json).unwrap(),
            HelperRequest::Ping
        ));
        assert!(serde_json::from_str::<HelperRequest>(r#"{"type":"nope"}"#).is_err());
        let json = serde_json::to_string(&HelperReply::Pong).unwrap();
        assert!(matches!(
            serde_json::from_str::<HelperReply>(&json).unwrap(),
            HelperReply::Pong
        ));
    }
}
