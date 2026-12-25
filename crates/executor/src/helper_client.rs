//! Forward elevated commands to the root helper.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use musecutor_protocol::channel::{AuditReport, CommandRequest, CommandResponse};
use musecutor_protocol::helper::{HelperReply, HelperRequest};

/// Why forwarding an elevated command to the root helper did
/// not produce an execution result. The classes stay coarse:
/// the helper reply reason is deliberately not propagated, so
/// the client learns that nothing executed, not which check
/// failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelperForwardError {
    /// Helper unreachable or its reply unreadable: connect,
    /// write, read, or decode failure.
    Unavailable,
    /// Helper answered `Rejected`: verification or policy
    /// refused the command and nothing executed.
    Rejected,
}

impl HelperForwardError {
    /// Stderr marker for the rejection result frame returned
    /// to the client instead of hanging the coordinator
    /// waiter until its timeout.
    #[must_use]
    pub fn rejection_stderr(self) -> &'static str {
        match self {
            Self::Unavailable => {
                "[musecutor: root helper unavailable; elevated command not executed]"
            }
            Self::Rejected => {
                "[musecutor: root helper rejected the elevated command; not executed]"
            }
        }
    }
}

/// Send one elevated command to the helper and await its reply.
///
/// # Errors
///
/// Returns [`HelperForwardError::Unavailable`] on transport
/// failure and [`HelperForwardError::Rejected`] when the
/// helper refuses the command.
pub fn forward_elevated(
    socket_path: &std::path::Path,
    request: &CommandRequest,
) -> Result<(CommandResponse, AuditReport), HelperForwardError> {
    let mut stream =
        UnixStream::connect(socket_path).map_err(|_| HelperForwardError::Unavailable)?;
    let json = serde_json::to_string(&HelperRequest::Execute {
        request: Box::new(request.clone()),
    })
    .map_err(|_| HelperForwardError::Unavailable)?;
    writeln!(stream, "{json}").map_err(|_| HelperForwardError::Unavailable)?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|_| HelperForwardError::Unavailable)?;
    match serde_json::from_str::<HelperReply>(&line) {
        Ok(HelperReply::Done { response, audit }) => Ok((response, audit)),
        Ok(HelperReply::Rejected { .. }) => Err(HelperForwardError::Rejected),
        _ => Err(HelperForwardError::Unavailable),
    }
}
