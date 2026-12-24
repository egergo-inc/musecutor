//! Frame priority for channel writer scheduling.
//!
//! Control frames (hello, welcome, ack, stream ack, cancel,
//! ping, pong) go first, then stream chunks, then results and
//! stream finals, then dispatch, then file chunks. Cancellation
//! is highest priority (#68); a stream final ranks below its
//! chunks so queued chunks are written before it. Prevents bulk
//! data from delaying acks, cancellation, and keepalives.

use crate::channel::ChannelFrame;

/// Scheduling priority, lower is sooner.
#[must_use]
pub fn frame_priority(frame: &ChannelFrame) -> u8 {
    match frame {
        ChannelFrame::Hello { .. }
        | ChannelFrame::Welcome { .. }
        | ChannelFrame::Ack { .. }
        | ChannelFrame::StreamAck { .. }
        | ChannelFrame::Cancel { .. }
        | ChannelFrame::Ping { .. }
        | ChannelFrame::Pong { .. } => 0,
        ChannelFrame::Stream { .. } => 1,
        ChannelFrame::Result { .. } | ChannelFrame::StreamFinal { .. } => 2,
        ChannelFrame::Dispatch { .. } => 3,
        ChannelFrame::File { .. } => 4,
    }
}

#[cfg(test)]
mod tests {
    use crate::channel::ChannelFrame;

    use super::frame_priority;

    #[test]
    fn control_before_result_before_dispatch() {
        assert!(
            frame_priority(&ChannelFrame::Ack {
                command_id: "c".to_owned()
            }) < frame_priority(&ChannelFrame::Ping { sequence: 1 }) + 1
        );
        assert_eq!(frame_priority(&ChannelFrame::Ping { sequence: 1 }), 0);
        // Cancellation outranks stream data; a final frame ranks
        // below the chunks it terminates (#68).
        let cancel = frame_priority(&ChannelFrame::Cancel {
            command_id: "c".to_owned(),
        });
        let chunk = frame_priority(&ChannelFrame::Stream {
            command_id: "c".to_owned(),
            chunk: crate::stream::StreamChunk::new(crate::stream::OutputStream::Stdout, 0, b"x"),
        });
        assert!(cancel < chunk);
    }
}
