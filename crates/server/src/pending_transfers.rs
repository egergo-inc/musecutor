//! Pending file transfers awaiting executor frames (#58).
//!
//! A transfer route registers a bounded relay queue by
//! transfer ID before dispatch; the channel handler offers
//! executor transfer acknowledgements, download chunks,
//! completion trailers, and aborts to it as they arrive.
//! Download chunk dedup is by byte offset (#181): only the
//! next expected chunk is queued, and duplicates, gaps, and
//! malformed chunks are answered with the current
//! acknowledgement offset so the executor can drop or resume
//! correctly after a reconnect. Upload acknowledgements are
//! relayed only when they advance, so a resent or regressed
//! acknowledgement cannot move a client resume point
//! backwards. A full queue suspends the offering task
//! instead of dropping a frame, which is the coordinator
//! half of the decided backpressure rule; the HTTP relay
//! draining the queue is what ultimately unblocks the
//! executor.
//!
//! The channel handler offers transfer frames to this
//! registry and answers download chunks with transfer acks
//! (#181). Transfer routes and client transport register and
//! drain relays in later #58 slices.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use musecutor_protocol::transfer::{
    TransferAbortReason, TransferAck, TransferChunk, TransferTrailer,
};
use tokio::sync::mpsc;

/// Relay queue capacity in events per transfer. At the
/// protocol chunk size of 18 KiB raw this bounds queued
/// download data near 144 KiB per transfer while absorbing
/// bursts.
pub const TRANSFER_RELAY_QUEUE_CAPACITY: usize = 8;

/// One event relayed toward the client for a file transfer,
/// in executor arrival order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransferEvent {
    /// Advancing upload acknowledgement from the executor.
    Ack(TransferAck),
    /// Next expected download chunk.
    Chunk(TransferChunk),
    /// End of the transfer with actual size and whole-file
    /// SHA-384. Terminal: the relay entry is removed.
    Complete(TransferTrailer),
    /// Transfer aborted before completion. Terminal: the
    /// relay entry is removed.
    Abort {
        /// Transfer being aborted.
        transfer_id: String,
        /// Why the transfer ended early.
        reason: TransferAbortReason,
    },
}

/// Outcome of offering one download chunk to the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChunkOutcome {
    /// Chunk queued; acknowledge `ack` to the executor.
    Queued {
        /// Acknowledgement at the new receiver state.
        ack: u64,
    },
    /// Chunk already received (resend after reconnect); not
    /// queued again, acknowledge `ack` so the executor can
    /// drop it.
    Duplicate {
        /// Acknowledgement at the current receiver state.
        ack: u64,
    },
    /// Chunk starts past the expected offset; not queued,
    /// acknowledge `ack` so the executor resumes from the
    /// gap instead of past it.
    Gap {
        /// Acknowledgement naming the expected offset.
        ack: u64,
    },
    /// Chunk partially overlaps received bytes, is empty,
    /// does not decode, or exceeds the chunk cap; not
    /// queued. A conforming executor never emits it.
    Malformed {
        /// Acknowledgement at the unchanged receiver state.
        ack: u64,
    },
    /// No relay is registered for this transfer; nothing
    /// was queued and nothing may be acknowledged.
    UnknownTransfer,
    /// The relay consumer is gone (client disconnect); the
    /// entry is removed and the caller should abort the
    /// transfer on the executor.
    ReceiverGone,
}

/// Outcome of offering one upload acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckOutcome {
    /// Advancing acknowledgement queued for the client.
    Queued,
    /// Acknowledgement did not advance past the last relayed
    /// offset; not queued again.
    Duplicate,
    /// No relay is registered for this transfer.
    UnknownTransfer,
    /// The relay consumer is gone; the entry is removed.
    ReceiverGone,
}

/// Outcome of offering a terminal completion or abort.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalOutcome {
    /// Terminal event queued and the entry removed.
    Queued,
    /// Completion trailer hash is malformed; not queued
    /// and the entry remains registered.
    Malformed,
    /// No relay is registered for this transfer.
    UnknownTransfer,
    /// The relay consumer is gone; the entry is removed.
    ReceiverGone,
}

struct PendingTransfer {
    next_chunk_offset: u64,
    acked_offset: u64,
    sender: mpsc::Sender<TransferEvent>,
}

/// Relay queues by transfer identifier. Interior locking
/// keeps registration synchronous while offering a frame may
/// suspend on a full queue without holding the registry.
#[derive(Default)]
pub struct PendingTransfers {
    entries: Mutex<HashMap<String, Arc<tokio::sync::Mutex<PendingTransfer>>>>,
}

impl PendingTransfers {
    /// Register a relay for `transfer_id` with the default
    /// queue capacity. Returns the event receiver, or
    /// `None` when a relay is already registered for the
    /// transfer.
    ///
    /// # Panics
    ///
    /// Panics if the registry lock is poisoned.
    pub fn register(&self, transfer_id: &str) -> Option<mpsc::Receiver<TransferEvent>> {
        self.register_with_capacity(transfer_id, TRANSFER_RELAY_QUEUE_CAPACITY)
    }

    /// Register a relay with an explicit queue capacity.
    /// A capacity of zero is treated as one, matching the
    /// bounded-channel minimum.
    ///
    /// # Panics
    ///
    /// Panics if the registry lock is poisoned.
    pub fn register_with_capacity(
        &self,
        transfer_id: &str,
        capacity: usize,
    ) -> Option<mpsc::Receiver<TransferEvent>> {
        let (sender, receiver) = mpsc::channel(capacity.max(1));
        let entry = Arc::new(tokio::sync::Mutex::new(PendingTransfer {
            next_chunk_offset: 0,
            acked_offset: 0,
            sender,
        }));
        let mut entries = self.entries.lock().expect("pending transfers poisoned");
        if entries.contains_key(transfer_id) {
            return None;
        }
        entries.insert(transfer_id.to_owned(), entry);
        Some(receiver)
    }

    /// Drop the relay for `transfer_id`, closing its event
    /// queue. Returns whether one existed. The consumer
    /// sees the queue end without a terminal event.
    ///
    /// # Panics
    ///
    /// Panics if the registry lock is poisoned.
    pub fn cancel(&self, transfer_id: &str) -> bool {
        self.entries
            .lock()
            .expect("pending transfers poisoned")
            .remove(transfer_id)
            .is_some()
    }

    fn entry(&self, transfer_id: &str) -> Option<Arc<tokio::sync::Mutex<PendingTransfer>>> {
        self.entries
            .lock()
            .expect("pending transfers poisoned")
            .get(transfer_id)
            .cloned()
    }

    fn remove_if_same(&self, transfer_id: &str, entry: &Arc<tokio::sync::Mutex<PendingTransfer>>) {
        let mut entries = self.entries.lock().expect("pending transfers poisoned");
        if entries
            .get(transfer_id)
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            entries.remove(transfer_id);
        }
    }

    /// Offer one download chunk from the executor. Only the
    /// next expected chunk is queued; queueing suspends
    /// while the bounded relay queue is full, and the
    /// receiver state advances only once queue space is
    /// reserved, so a consumer disappearing mid-wait does
    /// not acknowledge bytes nobody received.
    pub async fn offer_chunk(&self, chunk: TransferChunk) -> ChunkOutcome {
        let transfer_id = chunk.transfer_id.clone();
        let Some(entry) = self.entry(&transfer_id) else {
            return ChunkOutcome::UnknownTransfer;
        };
        let mut pending = entry.lock().await;
        let ack = pending.next_chunk_offset;
        let Some(next_offset) = chunk.next_offset() else {
            return ChunkOutcome::Malformed { ack };
        };
        if chunk.offset == next_offset {
            return ChunkOutcome::Malformed { ack };
        }
        if chunk.offset > ack {
            return ChunkOutcome::Gap { ack };
        }
        if next_offset <= ack {
            return ChunkOutcome::Duplicate { ack };
        }
        if chunk.offset < ack {
            return ChunkOutcome::Malformed { ack };
        }
        // Clone the sender so the permit does not borrow
        // `pending` while the receiver state advances.
        let sender = pending.sender.clone();
        let Ok(permit) = sender.reserve().await else {
            drop(pending);
            self.remove_if_same(&transfer_id, &entry);
            return ChunkOutcome::ReceiverGone;
        };
        pending.next_chunk_offset = next_offset;
        permit.send(TransferEvent::Chunk(chunk));
        ChunkOutcome::Queued { ack: next_offset }
    }

    /// Offer one upload acknowledgement from the executor.
    /// Only an acknowledgement advancing past the last
    /// relayed offset is queued; queueing suspends while
    /// the bounded relay queue is full, and the relayed
    /// offset advances only once queue space is reserved.
    pub async fn offer_ack(&self, ack: TransferAck) -> AckOutcome {
        let transfer_id = ack.transfer_id.clone();
        let Some(entry) = self.entry(&transfer_id) else {
            return AckOutcome::UnknownTransfer;
        };
        let mut pending = entry.lock().await;
        if ack.next_offset <= pending.acked_offset {
            return AckOutcome::Duplicate;
        }
        let sender = pending.sender.clone();
        let Ok(permit) = sender.reserve().await else {
            drop(pending);
            self.remove_if_same(&transfer_id, &entry);
            return AckOutcome::ReceiverGone;
        };
        pending.acked_offset = ack.next_offset;
        permit.send(TransferEvent::Ack(ack));
        AckOutcome::Queued
    }

    /// Offer the completion trailer. A malformed trailer
    /// hash is refused without queueing or removing the
    /// entry. A queued completion is terminal: it follows
    /// every accepted chunk and the entry is removed.
    pub async fn offer_complete(&self, trailer: TransferTrailer) -> TerminalOutcome {
        let transfer_id = trailer.transfer_id.clone();
        let Some(entry) = self.entry(&transfer_id) else {
            return TerminalOutcome::UnknownTransfer;
        };
        if !trailer.sha384_well_formed() {
            return TerminalOutcome::Malformed;
        }
        self.offer_terminal(&transfer_id, &entry, TransferEvent::Complete(trailer))
            .await
    }

    /// Offer an abort. A queued abort is terminal: it
    /// follows every accepted chunk and the entry is
    /// removed.
    pub async fn offer_abort(
        &self,
        transfer_id: &str,
        reason: TransferAbortReason,
    ) -> TerminalOutcome {
        let Some(entry) = self.entry(transfer_id) else {
            return TerminalOutcome::UnknownTransfer;
        };
        self.offer_terminal(
            transfer_id,
            &entry,
            TransferEvent::Abort {
                transfer_id: transfer_id.to_owned(),
                reason,
            },
        )
        .await
    }

    async fn offer_terminal(
        &self,
        transfer_id: &str,
        entry: &Arc<tokio::sync::Mutex<PendingTransfer>>,
        event: TransferEvent,
    ) -> TerminalOutcome {
        let pending = entry.lock().await;
        let Ok(permit) = pending.sender.reserve().await else {
            drop(pending);
            self.remove_if_same(transfer_id, entry);
            return TerminalOutcome::ReceiverGone;
        };
        permit.send(event);
        drop(pending);
        self.remove_if_same(transfer_id, entry);
        TerminalOutcome::Queued
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::transfer::{
        TransferAbortReason, TransferAck, TransferChunk, TransferTrailer,
    };

    use super::{AckOutcome, ChunkOutcome, PendingTransfers, TerminalOutcome, TransferEvent};

    fn trailer(transfer_id: &str) -> TransferTrailer {
        TransferTrailer {
            transfer_id: transfer_id.to_owned(),
            size: 5,
            // Unpadded base64url for 48 zero bytes.
            sha384: "A".repeat(64),
        }
    }

    #[tokio::test]
    async fn chunks_dedup_gap_and_ack_by_offset() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        assert!(pending.register("t1").is_none());

        let first = TransferChunk::new("t1".to_owned(), 0, b"hello");
        assert_eq!(
            pending.offer_chunk(first.clone()).await,
            ChunkOutcome::Queued { ack: 5 }
        );
        // Resend after reconnect: dropped, re-acknowledged.
        assert_eq!(
            pending.offer_chunk(first).await,
            ChunkOutcome::Duplicate { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(TransferChunk::new("t1".to_owned(), 10, b"world"))
                .await,
            ChunkOutcome::Gap { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(TransferChunk::new("t1".to_owned(), 3, b"lo wo"))
                .await,
            ChunkOutcome::Malformed { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(TransferChunk::new("t1".to_owned(), 5, b""))
                .await,
            ChunkOutcome::Malformed { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(TransferChunk::new("nope".to_owned(), 0, b"x"))
                .await,
            ChunkOutcome::UnknownTransfer
        );

        // Only the accepted chunk was queued.
        assert!(matches!(events.recv().await, Some(TransferEvent::Chunk(_))));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn acks_relay_only_when_advancing() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        let ack = |next_offset| TransferAck {
            transfer_id: "t1".to_owned(),
            next_offset,
        };
        assert_eq!(pending.offer_ack(ack(5)).await, AckOutcome::Queued);
        assert_eq!(pending.offer_ack(ack(5)).await, AckOutcome::Duplicate);
        assert_eq!(pending.offer_ack(ack(3)).await, AckOutcome::Duplicate);
        assert_eq!(pending.offer_ack(ack(9)).await, AckOutcome::Queued);
        assert_eq!(
            pending
                .offer_ack(TransferAck {
                    transfer_id: "nope".to_owned(),
                    next_offset: 1,
                })
                .await,
            AckOutcome::UnknownTransfer
        );
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Ack(TransferAck { next_offset: 5, .. }))
        ));
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Ack(TransferAck { next_offset: 9, .. }))
        ));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn terminal_events_remove_entry_and_malformed_trailer_does_not() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        let mut bad = trailer("t1");
        bad.sha384 = "not-a-hash".to_owned();
        assert_eq!(
            pending.offer_complete(bad).await,
            TerminalOutcome::Malformed
        );
        assert_eq!(
            pending.offer_complete(trailer("t1")).await,
            TerminalOutcome::Queued
        );
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Complete(_))
        ));
        // Entry removed: resent terminal frames are unknown
        // and the queue closes after the terminal event.
        assert_eq!(
            pending
                .offer_abort("t1", TransferAbortReason::Cancelled)
                .await,
            TerminalOutcome::UnknownTransfer
        );
        assert!(events.recv().await.is_none());

        let mut events = pending.register("t2").unwrap();
        assert_eq!(
            pending.offer_abort("t2", TransferAbortReason::Policy).await,
            TerminalOutcome::Queued
        );
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Abort {
                reason: TransferAbortReason::Policy,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn full_queue_suspends_until_drained_and_receiver_gone_removes() {
        let pending = std::sync::Arc::new(PendingTransfers::default());
        let mut events = pending.register_with_capacity("t1", 1).unwrap();
        pending
            .offer_chunk(TransferChunk::new("t1".to_owned(), 0, b"a"))
            .await;
        // A duplicate is answered without queue space.
        assert_eq!(
            pending
                .offer_chunk(TransferChunk::new("t1".to_owned(), 0, b"a"))
                .await,
            ChunkOutcome::Duplicate { ack: 1 }
        );
        let offering = {
            let pending = std::sync::Arc::clone(&pending);
            tokio::spawn(async move {
                pending
                    .offer_chunk(TransferChunk::new("t1".to_owned(), 1, b"b"))
                    .await
            })
        };
        tokio::task::yield_now().await;
        assert!(!offering.is_finished());
        events.recv().await;
        assert_eq!(offering.await.unwrap(), ChunkOutcome::Queued { ack: 2 });

        let events = pending.register("t2").unwrap();
        drop(events);
        assert_eq!(
            pending
                .offer_chunk(TransferChunk::new("t2".to_owned(), 0, b"x"))
                .await,
            ChunkOutcome::ReceiverGone
        );
        assert_eq!(
            pending.offer_complete(trailer("t2")).await,
            TerminalOutcome::UnknownTransfer
        );

        let mut events = pending.register("t3").unwrap();
        assert!(pending.cancel("t3"));
        assert!(!pending.cancel("t3"));
        assert!(events.recv().await.is_none());
    }
}
