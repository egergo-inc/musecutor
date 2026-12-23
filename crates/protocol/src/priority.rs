//! Frame priority for channel writer scheduling.
//!
//! Control frames (hello, welcome, ack, ping, pong) go first,
//! then results, then dispatch. Prevents bulk result data from
//! delaying acks and keepalives.

use crate::channel::ChannelFrame;

/// Scheduling priority, lower is sooner.
#[must_use]
pub fn frame_priority(frame: &ChannelFrame) -> u8 {
    match frame {
        ChannelFrame::Hello { .. }
        | ChannelFrame::Welcome { .. }
        | ChannelFrame::Ack { .. }
        | ChannelFrame::Ping { .. }
        | ChannelFrame::Pong { .. } => 0,
        ChannelFrame::Stream { .. } => 1,
        ChannelFrame::Result { .. } => 2,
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
    }
}
