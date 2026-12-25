//! Forward elevated commands to the root helper.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use musecutor_protocol::channel::{AuditReport, CommandRequest, CommandResponse};
use musecutor_protocol::helper::{HelperReply, HelperRequest};
use musecutor_protocol::stream::{
    ChunkOutcome, OutputStream, StreamChunk, StreamFinal, StreamReceiver,
};

/// Why forwarding an elevated command to the root helper did
/// not produce an execution result. The classes stay coarse:
/// the helper reply reason is deliberately not propagated, so
/// the client learns that nothing executed, not which check
/// failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelperForwardError {
    /// Helper unreachable or its reply unreadable: connect,
    /// write, read, or decode failure, or a streaming reply
    /// sequence that violates offset order or final totals.
    Unavailable,
    /// Helper answered `Rejected`: verification or policy
    /// refused the command and nothing executed.
    Rejected,
    /// The chunk consumer went away mid-stream; the helper
    /// connection was dropped, which is the cancellation
    /// signal to the helper.
    Cancelled,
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
            Self::Cancelled => "[musecutor: elevated command cancelled; output consumer went away]",
        }
    }
}

fn send_execute(
    socket_path: &std::path::Path,
    request: &CommandRequest,
    streaming: bool,
) -> Result<BufReader<UnixStream>, HelperForwardError> {
    let mut stream =
        UnixStream::connect(socket_path).map_err(|_| HelperForwardError::Unavailable)?;
    // The request names the reply shape: captured `done` for
    // the current dial-out path, chunk/final replies for the
    // streaming consumer, until the captured path is deleted.
    let helper_request = if streaming {
        HelperRequest::ExecuteStreaming {
            request: Box::new(request.clone()),
        }
    } else {
        HelperRequest::Execute {
            request: Box::new(request.clone()),
        }
    };
    let json =
        serde_json::to_string(&helper_request).map_err(|_| HelperForwardError::Unavailable)?;
    writeln!(stream, "{json}").map_err(|_| HelperForwardError::Unavailable)?;
    Ok(BufReader::new(stream))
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
    let mut reader = send_execute(socket_path, request, false)?;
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

/// Send one elevated command to the helper and consume its
/// streaming replies (#68): each chunk is validated against
/// per-stream offset order and handed to `on_chunk` in
/// arrival order; returning `false` from `on_chunk` drops
/// the connection (the helper's cancellation signal) and
/// reports [`HelperForwardError::Cancelled`]. The final
/// reply's per-stream totals must equal the bytes received,
/// so a helper that loses output mid-stream fails closed
/// instead of presenting truncated output as complete.
///
/// The helper streams chunk replies for this request;
/// dial-out dispatch does not call this yet, so elevated
/// commands there still run captured.
///
/// # Errors
///
/// Returns [`HelperForwardError::Rejected`] when the helper
/// refuses before any chunk, [`HelperForwardError::Cancelled`]
/// when the consumer goes away, and
/// [`HelperForwardError::Unavailable`] on transport failure
/// or a malformed reply sequence.
pub fn forward_elevated_streaming(
    socket_path: &std::path::Path,
    request: &CommandRequest,
    on_chunk: &mut dyn FnMut(StreamChunk) -> bool,
) -> Result<(StreamFinal, AuditReport), HelperForwardError> {
    let reader = send_execute(socket_path, request, true)?;
    read_streaming_replies(reader, on_chunk)
}

fn read_streaming_replies(
    mut reader: impl BufRead,
    on_chunk: &mut dyn FnMut(StreamChunk) -> bool,
) -> Result<(StreamFinal, AuditReport), HelperForwardError> {
    let mut receiver = StreamReceiver::default();
    let mut saw_chunk = false;
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|_| HelperForwardError::Unavailable)?;
        if read == 0 {
            // EOF before the final reply: output may be lost.
            return Err(HelperForwardError::Unavailable);
        }
        match serde_json::from_str::<HelperReply>(&line) {
            Ok(HelperReply::StreamChunk { chunk }) => {
                if receiver.accept(&chunk) != ChunkOutcome::Accepted {
                    return Err(HelperForwardError::Unavailable);
                }
                saw_chunk = true;
                if !on_chunk(chunk) {
                    return Err(HelperForwardError::Cancelled);
                }
            }
            Ok(HelperReply::StreamFinal {
                stream_final,
                audit,
            }) => {
                if stream_final.total_bytes(OutputStream::Stdout)
                    != receiver.next_offset(OutputStream::Stdout)
                    || stream_final.total_bytes(OutputStream::Stderr)
                        != receiver.next_offset(OutputStream::Stderr)
                {
                    return Err(HelperForwardError::Unavailable);
                }
                return Ok((stream_final, audit));
            }
            Ok(HelperReply::Rejected { .. }) if !saw_chunk => {
                return Err(HelperForwardError::Rejected);
            }
            _ => return Err(HelperForwardError::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn audit() -> AuditReport {
        AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "alice".to_owned(),
            sudo: true,
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            at: 0,
        }
    }

    fn lines(replies: &[HelperReply]) -> Cursor<Vec<u8>> {
        let mut bytes = Vec::new();
        for reply in replies {
            bytes.extend_from_slice(serde_json::to_string(reply).unwrap().as_bytes());
            bytes.push(b'\n');
        }
        Cursor::new(bytes)
    }

    fn final_reply(stdout_bytes: u64, stderr_bytes: u64) -> HelperReply {
        HelperReply::StreamFinal {
            stream_final: StreamFinal {
                exit_code: Some(0),
                timed_out: false,
                cancelled: false,
                stdout_bytes,
                stderr_bytes,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: audit(),
        }
    }

    #[test]
    fn streaming_replies_forward_chunks_in_order_to_final() {
        let reader = lines(&[
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hel"),
            },
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stderr, 0, b"e"),
            },
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stdout, 3, b"lo"),
            },
            final_reply(5, 1),
        ]);
        let mut seen = Vec::new();
        let (stream_final, report) = read_streaming_replies(reader, &mut |chunk| {
            seen.push((chunk.stream, chunk.offset));
            true
        })
        .unwrap();
        assert_eq!(
            seen,
            [
                (OutputStream::Stdout, 0),
                (OutputStream::Stderr, 0),
                (OutputStream::Stdout, 3),
            ]
        );
        assert_eq!(stream_final.stdout_bytes, 5);
        assert!(report.sudo);
    }

    #[test]
    fn streaming_replies_fail_closed_on_gap_totals_and_eof() {
        // Gap: first chunk does not start at offset zero.
        let reader = lines(&[HelperReply::StreamChunk {
            chunk: StreamChunk::new(OutputStream::Stdout, 3, b"lo"),
        }]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
        // Final totals claim bytes that never arrived.
        let reader = lines(&[
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hi"),
            },
            final_reply(5, 0),
        ]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
        // EOF before the final reply.
        let reader = lines(&[HelperReply::StreamChunk {
            chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hi"),
        }]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
        // A non-streaming reply is not a streaming sequence.
        let reader = lines(&[HelperReply::Pong]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Unavailable)
        ));
    }

    #[test]
    fn streaming_replies_rejection_and_consumer_cancel() {
        let reader = lines(&[HelperReply::Rejected {
            reason: "policy".to_owned(),
        }]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| true),
            Err(HelperForwardError::Rejected)
        ));
        let reader = lines(&[
            HelperReply::StreamChunk {
                chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hi"),
            },
            final_reply(2, 0),
        ]);
        assert!(matches!(
            read_streaming_replies(reader, &mut |_| false),
            Err(HelperForwardError::Cancelled)
        ));
    }
}
