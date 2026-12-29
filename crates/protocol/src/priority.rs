//! Frame priority for channel writer scheduling.
//!
//! Control frames (hello, welcome, ack, stream ack,
//! transfer abort, cancel, ping, pong) go first, then stream
//! chunks, then stream finals, then dispatch and transfer
//! starts/ranges/offers, then binary transfer pieces
//! (both directions, #830, #831), then transfer
//! acknowledgements. Cancellation is highest
//! priority (#68); a stream final and a transfer
//! acknowledgement rank below the chunks/pieces they
//! terminate so queued data is written before them
//! (#353, #799).
//! Prevents bulk data from delaying acks, cancellation, and
//! keepalives.

use std::collections::{BTreeMap, VecDeque};

use crate::channel::{ChannelFrame, ChannelMessage};

/// Scheduling priority, lower is sooner.
#[must_use]
pub fn frame_priority(frame: &ChannelFrame) -> u8 {
    match frame {
        ChannelFrame::Hello { .. }
        | ChannelFrame::Welcome { .. }
        | ChannelFrame::Refused { .. }
        | ChannelFrame::Ack { .. }
        | ChannelFrame::StreamAck { .. }
        | ChannelFrame::TransferAbort { .. }
        | ChannelFrame::TransferComplete { .. }
        | ChannelFrame::Cancel { .. }
        | ChannelFrame::Ping { .. }
        | ChannelFrame::Pong { .. } => 0,
        ChannelFrame::Stream { .. } => 1,
        ChannelFrame::StreamFinal { .. } => 2,
        ChannelFrame::Dispatch { .. }
        | ChannelFrame::UploadStart { .. }
        | ChannelFrame::DownloadStart { .. }
        | ChannelFrame::TransferStarted { .. }
        | ChannelFrame::TransferRange { .. }
        | ChannelFrame::TransferOffer { .. } => 3,
        // Class 4 is binary transfer pieces, ranked by
        // `message_priority`; no JSON frame carries it.
        // Below the pieces it terminates: a range
        // acknowledgement queued behind download pieces
        // must never overtake them (#353, #799).
        ChannelFrame::TransferAck { .. } => 5,
    }
}

/// Scheduling priority of one channel message, lower is
/// sooner (#830, #831): a binary transfer piece ranks
/// below every control frame, so a queued
/// cancel or ping overtakes queued pieces, and above
/// `transfer_ack`, so an acknowledgement never overtakes
/// the pieces it terminates.
#[must_use]
pub fn message_priority(message: &ChannelMessage) -> u8 {
    match message {
        ChannelMessage::Json(frame) => frame_priority(frame),
        ChannelMessage::Binary(_) => 4,
    }
}

/// Backlog queue for a channel writer: [`Self::pop`] returns
/// the lowest-priority-numbered item first, first-in-first-out
/// within one priority class, so a control frame queued behind
/// bulk data is written before it while same-class frames keep
/// their order (stream chunks before the final that ends them
/// is a class difference; chunks among themselves stay FIFO).
/// The writer drains whatever producers queued while it was
/// blocked on a send into this queue before choosing the next
/// frame, which is where the reordering happens; a frame
/// already being written is never preempted.
#[derive(Debug)]
pub struct PriorityQueue<T> {
    queues: BTreeMap<u8, VecDeque<T>>,
    len: usize,
}

impl<T> Default for PriorityQueue<T> {
    fn default() -> Self {
        Self {
            queues: BTreeMap::new(),
            len: 0,
        }
    }
}

impl<T> PriorityQueue<T> {
    /// Queue `item` at `priority` (lower is sooner, as
    /// [`frame_priority`] ranks frames).
    pub fn push(&mut self, priority: u8, item: T) {
        self.queues.entry(priority).or_default().push_back(item);
        self.len += 1;
    }

    /// Remove and return the soonest item: lowest priority
    /// number, oldest within that class. `None` when empty.
    pub fn pop(&mut self) -> Option<T> {
        let priority = *self.queues.keys().next()?;
        let queue = self.queues.get_mut(&priority)?;
        let item = queue.pop_front()?;
        self.len -= 1;
        if queue.is_empty() {
            self.queues.remove(&priority);
        }
        Some(item)
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// How many items are queued across all classes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use crate::channel::ChannelFrame;

    use super::{PriorityQueue, frame_priority, message_priority};

    #[test]
    fn control_before_final_before_dispatch() {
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
        // A transfer acknowledgement ranks below the
        // binary transfer pieces it terminates, so queued
        // download pieces drain before it (#353, #799).
        let transfer_piece = message_priority(&crate::channel::ChannelMessage::Binary(
            crate::binary_transfer::BinaryTransferPiece {
                transfer_id: "t".to_owned(),
                offset: 0,
                data: b"x".to_vec(),
            },
        ));
        let ack = frame_priority(&ChannelFrame::TransferAck {
            ack: crate::transfer::TransferAck {
                transfer_id: "t".to_owned(),
                next_offset: 1,
                landed: false,
            },
        });
        assert!(transfer_piece < ack);
    }

    #[test]
    fn binary_piece_ranks_below_control_and_above_transfer_ack() {
        use crate::binary_transfer::BinaryTransferPiece;
        use crate::channel::ChannelMessage;

        let piece = ChannelMessage::Binary(BinaryTransferPiece {
            transfer_id: "t".to_owned(),
            offset: 0,
            data: b"x".to_vec(),
        });
        let cancel = ChannelMessage::from(ChannelFrame::Cancel {
            command_id: "c".to_owned(),
        });
        let ack = ChannelMessage::from(ChannelFrame::TransferAck {
            ack: crate::transfer::TransferAck {
                transfer_id: "t".to_owned(),
                next_offset: 1,
                landed: false,
            },
        });
        assert!(message_priority(&cancel) < message_priority(&piece));
        assert!(message_priority(&piece) < message_priority(&ack));
        // A control frame queued behind binary pieces is
        // written before them; the acknowledgement queued
        // behind its pieces stays behind them.
        let mut queue = PriorityQueue::default();
        queue.push(message_priority(&piece), "piece-1");
        queue.push(message_priority(&piece), "piece-2");
        queue.push(message_priority(&ack), "ack");
        queue.push(message_priority(&cancel), "cancel");
        let order: Vec<&str> = std::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(order, ["cancel", "piece-1", "piece-2", "ack"]);
    }

    #[test]
    fn queue_pops_lowest_priority_first_fifo_within_class() {
        let mut queue = PriorityQueue::default();
        assert!(queue.is_empty());
        assert_eq!(queue.pop(), None::<&str>);
        // Queued bulk-first, as a backlog behind a blocked send
        // would accumulate: file, final, stream, control.
        queue.push(4, "file-1");
        queue.push(2, "final-1");
        queue.push(1, "stream-1");
        queue.push(0, "cancel-1");
        queue.push(1, "stream-2");
        queue.push(0, "pong-1");
        queue.push(3, "dispatch-1");
        assert_eq!(queue.len(), 7);
        let order: Vec<&str> = std::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(
            order,
            [
                "cancel-1",
                "pong-1",
                "stream-1",
                "stream-2",
                "final-1",
                "dispatch-1",
                "file-1"
            ]
        );
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);
    }

    #[test]
    fn queue_reopens_a_drained_class() {
        let mut queue = PriorityQueue::default();
        queue.push(0, "pong-1");
        assert_eq!(queue.pop(), Some("pong-1"));
        queue.push(4, "file-1");
        queue.push(0, "pong-2");
        assert_eq!(queue.pop(), Some("pong-2"));
        assert_eq!(queue.pop(), Some("file-1"));
        assert_eq!(queue.pop(), None);
    }
}
