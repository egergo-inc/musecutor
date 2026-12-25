//! In-memory command outcome buffer.
//!
//! Captured results, streamed chunks, and streamed finals live
//! only in executor memory until the coordinator acknowledges
//! them; a restart loses them by design. On reconnect,
//! unacknowledged chunks resend in their original order before
//! unacknowledged finals, so a channel drop resumes each stream
//! from the last acknowledged offset (#68/#181) and a resent
//! final completes the coordinator waiter and records audit even
//! when the first final was lost with the channel.

use std::collections::{HashMap, VecDeque};

use musecutor_protocol::channel::{AuditReport, CommandResponse};
use musecutor_protocol::stream::{StreamAck, StreamChunk, StreamFinal};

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
/// two maps never hold the same identifier. Stream chunks are
/// kept in emission order across commands until a stream ack
/// covers them or the final ack ends the command.
#[derive(Default)]
pub struct ResultBuffer {
    results: HashMap<String, BufferedResult>,
    finals: HashMap<String, BufferedStreamFinal>,
    chunks: VecDeque<(String, StreamChunk)>,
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

    /// Retain one emitted stream chunk until a stream ack
    /// covers it. Retention happens before the frame is queued
    /// for the writer, so a chunk lost with the channel is
    /// still here to resend after reconnect.
    pub fn store_chunk(&mut self, command_id: &str, chunk: StreamChunk) {
        self.chunks.push_back((command_id.to_owned(), chunk));
    }

    /// Drop retained chunks a stream ack covers: same command,
    /// same stream, and the chunk ends at or below the
    /// acknowledged next offset. A partial ack keeps the chunk
    /// whole, since the relay acknowledges whole chunks and
    /// dedups a resend by offset. Returns how many dropped.
    pub fn ack_stream(&mut self, command_id: &str, ack: StreamAck) -> usize {
        let before = self.chunks.len();
        self.chunks.retain(|(id, chunk)| {
            id != command_id
                || chunk.stream != ack.stream
                || chunk
                    .next_offset()
                    .is_none_or(|next| next > ack.next_offset)
        });
        before - self.chunks.len()
    }

    /// Unacknowledged stream chunks to resend after reconnect,
    /// in original emission order.
    #[must_use]
    pub fn pending_chunks(&self) -> Vec<(String, StreamChunk)> {
        self.chunks.iter().cloned().collect()
    }

    /// Number of retained unacknowledged stream chunks.
    #[must_use]
    pub fn chunk_len(&self) -> usize {
        self.chunks.len()
    }

    /// Drop an outcome on coordinator ack, captured or
    /// streamed, with any chunks the final ack makes moot: the
    /// coordinator completed the waiter, so resending output
    /// for it would only answer unknown-command. Returns
    /// whether an outcome existed.
    pub fn ack(&mut self, command_id: &str) -> bool {
        let captured = self.results.remove(command_id).is_some();
        let streamed = self.finals.remove(command_id).is_some();
        self.chunks.retain(|(id, _)| id != command_id);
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
        self.results.is_empty() && self.finals.is_empty() && self.chunks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::{AuditReport, CommandResponse};
    use musecutor_protocol::stream::{OutputStream, StreamAck, StreamChunk};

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

    #[test]
    fn stream_chunks_prune_by_ack_and_resend_in_order() {
        let mut buffer = ResultBuffer::default();
        buffer.store_chunk("c1", StreamChunk::new(OutputStream::Stdout, 0, b"hello"));
        buffer.store_chunk("c1", StreamChunk::new(OutputStream::Stderr, 0, b"err"));
        buffer.store_chunk("c1", StreamChunk::new(OutputStream::Stdout, 5, b"world"));
        buffer.store_chunk("c2", StreamChunk::new(OutputStream::Stdout, 0, b"other"));
        assert_eq!(buffer.chunk_len(), 4);
        assert!(!buffer.is_empty());

        // A partial ack keeps the chunk whole; the relay
        // acknowledges whole chunks, never half of one.
        let partial = StreamAck {
            stream: OutputStream::Stdout,
            next_offset: 3,
        };
        assert_eq!(buffer.ack_stream("c1", partial), 0);
        // Covering the first stdout chunk prunes only it: the
        // stderr chunk and the other command stay retained.
        let covered = StreamAck {
            stream: OutputStream::Stdout,
            next_offset: 5,
        };
        assert_eq!(buffer.ack_stream("c1", covered), 1);
        let pending = buffer.pending_chunks();
        assert_eq!(pending.len(), 3);
        assert_eq!(pending[0].1.stream, OutputStream::Stderr);
        assert_eq!(pending[1].1.offset, 5);
        assert_eq!(pending[2].0, "c2");

        // The final ack drops the command's remaining chunks
        // with its outcome; the other command is untouched.
        buffer.store_final(
            "c1",
            BufferedStreamFinal {
                stream_final: musecutor_protocol::stream::StreamFinal {
                    exit_code: Some(0),
                    timed_out: false,
                    cancelled: false,
                    stdout_bytes: 10,
                    stderr_bytes: 3,
                    stdout_sha384_hex: "ab".to_owned(),
                    stderr_sha384_hex: "cd".to_owned(),
                },
                audit: result().audit,
            },
        );
        assert!(buffer.ack("c1"));
        assert_eq!(buffer.chunk_len(), 1);
        assert_eq!(buffer.pending_chunks()[0].0, "c2");
    }
}
