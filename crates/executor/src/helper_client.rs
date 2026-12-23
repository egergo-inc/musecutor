//! Forward elevated commands to the root helper.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use musecutor_protocol::channel::{AuditReport, CommandRequest, CommandResponse};
use musecutor_protocol::helper::{HelperReply, HelperRequest};

use crate::ExecutorError;

/// Send one elevated command to the helper and await its reply.
///
/// # Errors
///
/// Returns [`ExecutorError::Unauthorized`] on transport failure
/// or helper rejection.
pub fn forward_elevated(
    socket_path: &std::path::Path,
    request: &CommandRequest,
) -> Result<(CommandResponse, AuditReport), ExecutorError> {
    let mut stream = UnixStream::connect(socket_path).map_err(|_| ExecutorError::Unauthorized)?;
    let json = serde_json::to_string(&HelperRequest::Execute {
        request: Box::new(request.clone()),
    })
    .map_err(|_| ExecutorError::Unauthorized)?;
    writeln!(stream, "{json}").map_err(|_| ExecutorError::Unauthorized)?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|_| ExecutorError::Unauthorized)?;
    match serde_json::from_str::<HelperReply>(&line) {
        Ok(HelperReply::Done { response, audit }) => Ok((response, audit)),
        _ => Err(ExecutorError::Unauthorized),
    }
}
