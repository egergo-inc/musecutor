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
//! relayed when they advance, so a resent or regressed
//! acknowledgement cannot move a client resume point
//! backwards; the first acknowledgement and one explicitly
//! expected acknowledgement are relayed even when they do
//! not advance, because the start acknowledgement (the
//! admission and resume offset, possibly zero) and the
//! completion acknowledgement (the full size, already
//! acknowledged by the last chunk) are the only signals
//! those transitions happened. A full queue suspends the
//! offering task instead of dropping a frame, which is the
//! coordinator half of the decided backpressure rule; the
//! HTTP relay draining the queue is what ultimately
//! unblocks the executor. The suspension is bounded by
//! [`RELAY_OFFER_DEADLINE`]: the channel pump offers
//! inline, so an unbounded wait would let one non-reading
//! client, or a flood of advancing acknowledgements, stall
//! pings, acks, and aborts for every transfer on that
//! executor (#547). A relay that cannot accept in time is
//! cancelled instead: its queue closes and the caller
//! aborts the transfer on the executor.
//!
//! The channel handler offers transfer frames to this
//! registry and answers download chunks with transfer acks
//! (#181). The transfer routes register and drain relays
//! (#336); client transport is a later #58 slice.
//!
//! The registry is also the next UI's in-flight transfer
//! list (#661): production entries carry display metadata
//! and a byte-progress cell the UI snapshot reads without
//! waiting on a relay offer, and mutations bump the
//! `running` invalidation kind so tabs refetch that
//! snapshot beside the running commands. Notification is
//! a non-blocking broadcast send, coalesced per transfer
//! for progress, so no tab can backpressure the relay.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use musecutor_protocol::transfer::{
    TransferAbortReason, TransferAck, TransferChunk, TransferDirection, TransferTrailer,
};
use tokio::sync::mpsc;

use crate::channel_registry::FrameSource;

/// Relay queue capacity in events per transfer. At the
/// protocol chunk size of 18 KiB raw this bounds queued
/// download data near 144 KiB per transfer while absorbing
/// bursts.
pub const TRANSFER_RELAY_QUEUE_CAPACITY: usize = 8;

/// Live relay cap for the registry (#396). Each entry queues
/// at most `TRANSFER_RELAY_QUEUE_CAPACITY` events (~144 KiB
/// of download data), so 64 entries bound queued data near
/// 9 MiB; an approved session opening transfers faster than
/// they complete is refused instead of growing coordinator
/// memory without bound.
pub const MAX_PENDING_TRANSFERS: usize = 64;

/// Longest an offer may wait for relay queue space before
/// the relay is cancelled as stalled (#547), matching the
/// pending-stream offer deadline: the channel pump offers
/// inline, so this bounds how long one non-reading client
/// or acknowledgement flood can delay pings and other
/// relays on the same executor channel.
pub const RELAY_OFFER_DEADLINE: Duration = Duration::from_secs(5);

/// Shortest gap between progress-driven `running`
/// invalidations for one transfer (#661), matching the
/// running-command output coalescing: the first progress
/// notifies immediately, a burst coalesces to this rate,
/// and the client's once-a-second running-snapshot poll
/// while anything runs covers the trailing edge.
pub const PROGRESS_NOTIFY_INTERVAL: Duration = Duration::from_millis(200);

/// Why relay registration was refused (#396).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterError {
    /// A relay is already registered for this transfer.
    Duplicate,
    /// The registry already holds `MAX_PENDING_TRANSFERS`
    /// live relays.
    Full,
}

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
    /// queued. Malformed takes precedence over Duplicate
    /// and Gap: an empty chunk is malformed wherever it
    /// sits, and a partially overlapping chunk is malformed
    /// even though part of it was already received. A
    /// conforming executor never emits it.
    Malformed {
        /// Acknowledgement at the unchanged receiver state.
        ack: u64,
    },
    /// No relay is registered for this transfer; nothing
    /// was queued and nothing may be acknowledged.
    UnknownTransfer,
    /// The frame's authenticated instance is not the instance
    /// the relay was admitted for; dropped, never
    /// acknowledged, relay untouched (#542).
    WrongInstance,
    /// The relay consumer is gone (client disconnect); the
    /// entry is removed and the caller should abort the
    /// transfer on the executor.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`] (client not reading); the
    /// entry is removed, its queue closes after the
    /// buffered events, and the caller should abort the
    /// transfer on the executor (#547).
    ReceiverStalled,
}

/// Outcome of offering one upload acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckOutcome {
    /// Acknowledgement queued for the client: it advanced,
    /// or it was the first or an explicitly expected
    /// acknowledgement.
    Queued,
    /// Acknowledgement did not advance past the last relayed
    /// offset and none was expected; not queued again.
    Duplicate,
    /// No relay is registered for this transfer.
    UnknownTransfer,
    /// The frame's authenticated instance is not the instance
    /// the relay was admitted for; dropped, relay untouched
    /// (#542).
    WrongInstance,
    /// The relay consumer is gone; the entry is removed.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`]; the entry is removed and
    /// its queue closes after the buffered events (#547).
    ReceiverStalled,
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
    /// The frame's authenticated instance is not the instance
    /// the relay was admitted for; dropped, relay untouched
    /// (#542).
    WrongInstance,
    /// The relay consumer is gone; the entry is removed.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`]; the entry is removed and
    /// its queue closes after the buffered events (#547).
    ReceiverStalled,
}

/// Session a download relay was admitted under, so
/// revoking that session can find and abort it (#428).
#[derive(Clone, Debug)]
pub struct RelaySession {
    /// Approved-session identifier.
    pub jti: String,
    /// Executor machine the relay dispatched to.
    pub machine: String,
    /// Executor user the relay dispatched to.
    pub user: String,
}

/// Display metadata for one in-flight transfer, recorded
/// at registration so the next UI can show the transfer
/// while it runs (#661). `id` is the audit identity the
/// completed transfer's coordinator audit entry carries,
/// minted per attempt because a transfer ID is reused
/// across resumes; `sudo` is the session scope flag,
/// matching the audit entry.
#[derive(Clone, Debug)]
pub struct RunningTransferInfo {
    /// Audit identity for this attempt, shared with the
    /// audit entry the transfer transitions into.
    pub id: String,
    /// Which way the file moves, relative to the executor.
    pub direction: TransferDirection,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Absolute file path on the executor. Metadata only:
    /// no file content ever reaches the UI.
    pub path: String,
    /// Whether the session scope carries sudo.
    pub sudo: bool,
    /// Total file size when known at registration: the
    /// declared upload size, `None` for a download, whose
    /// size only the completion trailer names.
    pub total_bytes: Option<u64>,
    /// Registration time, Unix seconds.
    pub started_at: i64,
}

/// One in-flight transfer as the next-UI running snapshot
/// serves it (#661): identity, display metadata, and the
/// byte progress the relay has confirmed so far.
#[derive(Clone, Debug)]
pub struct RunningTransfer {
    /// Transfer identifier the relay is registered under.
    pub transfer_id: String,
    /// Approved-session identifier.
    pub jti: String,
    /// Executor machine the transfer dispatched to.
    pub machine: String,
    /// Executor user the transfer dispatched to.
    pub user: String,
    /// Display metadata recorded at registration.
    pub info: RunningTransferInfo,
    /// Bytes confirmed so far: the next expected download
    /// offset, or the executor's acknowledged upload
    /// offset.
    pub bytes: u64,
}

/// Byte progress for one relay, behind a briefly-held
/// synchronous mutex outside the async relay mutex so the
/// UI snapshot never waits on a frame offer suspended on
/// a full relay queue (#661).
struct Progress {
    bytes: u64,
    last_progress_notify: Option<Instant>,
}

/// Why a bounded queue-space reservation was refused
/// (#547).
enum ReserveRefusal {
    ReceiverGone,
    ReceiverStalled,
}

struct PendingTransfer {
    next_chunk_offset: u64,
    acked_offset: u64,
    // Relay the next acknowledgement even when it does not
    // advance: set at registration for the start
    // acknowledgement and by `expect_ack_dispatch` while it
    // dispatches the frame the acknowledgement answers,
    // cleared once one is queued.
    relay_next_ack: bool,
    sender: mpsc::Sender<TransferEvent>,
}

/// One registry entry: the relay queue plus the session it
/// was admitted under, kept outside the async mutex so
/// revocation can match it without waiting on a chunk offer.
/// The cloned handles one offer works with: admission
/// session, progress cell, and the relay itself.
type EntryParts = (
    Option<RelaySession>,
    Arc<Mutex<Progress>>,
    Arc<tokio::sync::Mutex<PendingTransfer>>,
);

struct TransferEntry {
    session: Option<RelaySession>,
    info: Option<RunningTransferInfo>,
    progress: Arc<Mutex<Progress>>,
    pending: Arc<tokio::sync::Mutex<PendingTransfer>>,
}

/// Relay queues by transfer identifier. Interior locking
/// keeps registration synchronous while offering a frame may
/// suspend on a full queue without holding the registry.
#[derive(Default)]
pub struct PendingTransfers {
    entries: Mutex<HashMap<String, TransferEntry>>,
    /// Next-UI invalidation hub bumped on running-list
    /// changes (#661); `None` in tests that do not watch
    /// the feed, where bumps are simply dropped.
    ui_events: Option<Arc<crate::ui_events::UiEvents>>,
    /// Transfers whose relay was cancelled as stalled, so
    /// the consumer ending the client body can name
    /// `relay_stalled` (#547). Taken by that consumer.
    stalled: Mutex<HashSet<String>>,
}

impl PendingTransfers {
    /// A registry whose running-list changes bump the
    /// next-UI invalidation feed (#661). Production wiring
    /// shares the one hub the feed serves.
    #[must_use]
    pub fn with_ui_events(ui_events: Arc<crate::ui_events::UiEvents>) -> Self {
        Self {
            ui_events: Some(ui_events),
            ..Self::default()
        }
    }

    /// Tell watching tabs the running list or a transfer's
    /// progress changed. Never blocks: the broadcast send
    /// drops the event when no tab is connected, and a
    /// lagging tab resyncs from the snapshot.
    fn notify_running(&self) {
        if let Some(events) = &self.ui_events {
            events.bump(&[crate::ui_events::UiEventKind::Running]);
        }
    }

    /// Record confirmed byte progress and bump `running`,
    /// coalesced per transfer (#661): the first progress
    /// notifies immediately, a burst inside
    /// [`PROGRESS_NOTIFY_INTERVAL`] does not, and the
    /// client's snapshot poll covers the trailing edge.
    fn note_progress(&self, progress: &Arc<Mutex<Progress>>, bytes: u64) {
        let mut progress = crate::lock_unpoisoned(progress);
        progress.bytes = progress.bytes.max(bytes);
        let now = Instant::now();
        let due = progress
            .last_progress_notify
            .is_none_or(|last| now.duration_since(last) >= PROGRESS_NOTIFY_INTERVAL);
        if due {
            progress.last_progress_notify = Some(now);
            drop(progress);
            self.notify_running();
        }
    }

    /// Register a relay for `transfer_id` with the default
    /// queue capacity.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Duplicate`] when a relay is already
    /// registered for the transfer, [`RegisterError::Full`]
    /// at the live-relay cap.
    ///
    pub fn register(
        &self,
        transfer_id: &str,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_with_capacity(transfer_id, TRANSFER_RELAY_QUEUE_CAPACITY)
    }

    /// Register a download relay at the client's resume
    /// offset: chunks the executor resends at or below it
    /// dedup as duplicates and are acknowledged at the
    /// resume offset, and only the next expected chunk
    /// queues toward the client (#337).
    /// # Errors
    ///
    /// Same refusals as [`PendingTransfers::register`].
    pub fn register_at(
        &self,
        transfer_id: &str,
        resume_offset: u64,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_with_capacity_at(transfer_id, TRANSFER_RELAY_QUEUE_CAPACITY, resume_offset)
    }

    /// Register a download relay at the client's resume
    /// offset, admitted under an approved session, so
    /// session revocation can abort it (#428).
    ///
    /// # Errors
    ///
    /// Same refusals as [`PendingTransfers::register`].
    pub fn register_at_for_session(
        &self,
        transfer_id: &str,
        resume_offset: u64,
        session: RelaySession,
        info: RunningTransferInfo,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_inner(
            transfer_id,
            TRANSFER_RELAY_QUEUE_CAPACITY,
            resume_offset,
            Some(session),
            Some(info),
        )
    }

    /// Register a relay with an explicit queue capacity.
    /// A capacity of zero is treated as one, matching the
    /// bounded-channel minimum.
    ///
    /// # Errors
    ///
    /// Same refusals as [`PendingTransfers::register`].
    pub fn register_with_capacity(
        &self,
        transfer_id: &str,
        capacity: usize,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_with_capacity_at(transfer_id, capacity, 0)
    }

    fn register_with_capacity_at(
        &self,
        transfer_id: &str,
        capacity: usize,
        resume_offset: u64,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        self.register_inner(transfer_id, capacity, resume_offset, None, None)
    }

    fn register_inner(
        &self,
        transfer_id: &str,
        capacity: usize,
        resume_offset: u64,
        session: Option<RelaySession>,
        info: Option<RunningTransferInfo>,
    ) -> Result<mpsc::Receiver<TransferEvent>, RegisterError> {
        let (sender, receiver) = mpsc::channel(capacity.max(1));
        let visible = info.is_some();
        let entry = TransferEntry {
            session,
            info,
            // A resumed download already holds the resume
            // offset's bytes; an upload's retained offset
            // arrives with its start acknowledgement.
            progress: Arc::new(Mutex::new(Progress {
                bytes: resume_offset,
                last_progress_notify: None,
            })),
            pending: Arc::new(tokio::sync::Mutex::new(PendingTransfer {
                next_chunk_offset: resume_offset,
                acked_offset: 0,
                relay_next_ack: true,
                sender,
            })),
        };
        let mut entries = crate::lock_unpoisoned(&self.entries);
        if entries.contains_key(transfer_id) {
            return Err(RegisterError::Duplicate);
        }
        if entries.len() >= MAX_PENDING_TRANSFERS {
            return Err(RegisterError::Full);
        }
        entries.insert(transfer_id.to_owned(), entry);
        drop(entries);
        if visible {
            self.notify_running();
        }
        Ok(receiver)
    }

    /// Every in-flight transfer with display metadata,
    /// oldest first, for the next-UI running snapshot
    /// (#661). Sessionless test relays carry no metadata
    /// and never appear. Reads only briefly-held
    /// synchronous locks, so a frame offer suspended on a
    /// full relay queue cannot stall the snapshot.
    #[must_use]
    pub fn running_snapshot(&self) -> Vec<RunningTransfer> {
        let entries = crate::lock_unpoisoned(&self.entries);
        let mut running: Vec<RunningTransfer> = entries
            .iter()
            .filter_map(|(transfer_id, entry)| Self::running_row(transfer_id, entry))
            .collect();
        running.sort_by(|a, b| {
            a.info
                .started_at
                .cmp(&b.info.started_at)
                .then_with(|| a.transfer_id.cmp(&b.transfer_id))
        });
        running
    }

    /// One in-flight transfer by ID, for the audit entry
    /// its terminal frame transitions into (#661).
    #[must_use]
    pub fn running_transfer(&self, transfer_id: &str) -> Option<RunningTransfer> {
        let entries = crate::lock_unpoisoned(&self.entries);
        entries
            .get(transfer_id)
            .and_then(|entry| Self::running_row(transfer_id, entry))
    }

    fn running_row(transfer_id: &str, entry: &TransferEntry) -> Option<RunningTransfer> {
        let (session, info) = (entry.session.as_ref()?, entry.info.as_ref()?);
        Some(RunningTransfer {
            transfer_id: transfer_id.to_owned(),
            jti: session.jti.clone(),
            machine: session.machine.clone(),
            user: session.user.clone(),
            info: info.clone(),
            bytes: crate::lock_unpoisoned(&entry.progress).bytes,
        })
    }

    /// Drop the relay for `transfer_id`, closing its event
    /// queue. Returns whether one existed. The consumer
    /// sees the queue end without a terminal event.
    ///
    pub fn cancel(&self, transfer_id: &str) -> bool {
        let removed = crate::lock_unpoisoned(&self.entries).remove(transfer_id);
        if removed.as_ref().is_some_and(|entry| entry.info.is_some()) {
            self.notify_running();
        }
        removed.is_some()
    }

    /// Drop every relay admitted under session `jti`,
    /// closing their event queues, and return each dropped
    /// relay's `(transfer_id, session)` so the caller can
    /// dispatch a transfer abort to its executor (#428).
    /// Relays of other sessions and relays registered
    /// without a session are untouched.
    ///
    pub fn cancel_session(&self, jti: &str) -> Vec<(String, RelaySession)> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let ids: Vec<String> = entries
            .iter()
            .filter(|(_, entry)| {
                entry
                    .session
                    .as_ref()
                    .is_some_and(|session| session.jti == jti)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let cancelled: Vec<(String, RelaySession)> = ids
            .into_iter()
            .filter_map(|id| {
                entries
                    .remove(&id)
                    .and_then(|entry| entry.session.map(|session| (id, session)))
            })
            .collect();
        drop(entries);
        if !cancelled.is_empty() {
            self.notify_running();
        }
        cancelled
    }

    /// Drop every relay dispatched to executor instance
    /// `(machine, user)`, closing their event queues (#599).
    /// Called only after the instance's channel closed and
    /// no reconnect arrived within the grace period, so a
    /// transient channel drop still resumes (#181) while a
    /// dead executor ends its in-flight transfer bodies
    /// promptly instead of at their deadlines. Held uploads
    /// are not relays and stay resumable under a fresh
    /// session (#550). Returns the dropped transfer
    /// identifiers.
    pub fn cancel_instance(&self, machine: &str, user: &str) -> Vec<String> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let ids: Vec<String> = entries
            .iter()
            .filter(|(_, entry)| {
                entry
                    .session
                    .as_ref()
                    .is_some_and(|session| session.machine == machine && session.user == user)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ids {
            entries.remove(id);
        }
        drop(entries);
        if !ids.is_empty() {
            self.notify_running();
        }
        ids
    }

    /// Expect one acknowledgement for `transfer_id` to be
    /// relayed even when it does not advance past the last
    /// relayed offset, dispatching the frame it answers
    /// atomically with that registration (#710): `dispatch`
    /// runs while the entry lock is held, so no
    /// acknowledgement can be processed between registration
    /// and dispatch. Without that, an acknowledgement racing
    /// registration (a duplicate or gap answer for an
    /// earlier frame) could consume the expectation, and the
    /// dispatched frame's own non-advancing answer would
    /// then be suppressed as a duplicate, stalling a
    /// transfer that actually progressed. The transfer route
    /// dispatches each upload chunk and the completion
    /// trailer this way: the executor answers a landed
    /// upload with an acknowledgement at the full size,
    /// which the last chunk acknowledgement already reached,
    /// and that answer is the only landing confirmation.
    /// `dispatch` must be synchronous and must not offer
    /// frames to this registry. Returns `None` when no relay
    /// is registered, otherwise the dispatch result; a
    /// failed dispatch restores the previous expectation.
    pub async fn expect_ack_dispatch<E>(
        &self,
        transfer_id: &str,
        dispatch: impl FnOnce() -> Result<(), E>,
    ) -> Option<Result<(), E>> {
        let (_, _, entry) = self.entry(transfer_id)?;
        let mut pending = entry.lock().await;
        let previous = pending.relay_next_ack;
        pending.relay_next_ack = true;
        let dispatched = dispatch();
        if dispatched.is_err() {
            pending.relay_next_ack = previous;
        }
        Some(dispatched)
    }

    /// Whether `transfer_id`'s relay was cancelled as
    /// stalled, clearing the mark (#547).
    pub fn take_stalled(&self, transfer_id: &str) -> bool {
        crate::lock_unpoisoned(&self.stalled).remove(transfer_id)
    }

    fn mark_stalled(&self, transfer_id: &str) {
        crate::lock_unpoisoned(&self.stalled).insert(transfer_id.to_owned());
    }

    fn entry(&self, transfer_id: &str) -> Option<EntryParts> {
        crate::lock_unpoisoned(&self.entries)
            .get(transfer_id)
            .map(|entry| {
                (
                    entry.session.clone(),
                    Arc::clone(&entry.progress),
                    Arc::clone(&entry.pending),
                )
            })
    }

    /// Whether `source` may feed a relay admitted under
    /// `session`. Production relays always carry a session;
    /// a sessionless relay exists only in tests and is
    /// unbound.
    fn source_admitted(session: Option<&RelaySession>, source: &FrameSource) -> bool {
        session
            .is_none_or(|session| session.machine == source.machine && session.user == source.user)
    }

    /// Remove the entry if it is still this relay. `notify`
    /// bumps `running` for removals with no audit entry
    /// following; terminal-frame removals pass `false`
    /// because the channel handler bumps `audit` and
    /// `running` together once the audit row lands, so the
    /// card never flickers out before its audit entry
    /// appears (#661).
    fn remove_if_same(
        &self,
        transfer_id: &str,
        entry: &Arc<tokio::sync::Mutex<PendingTransfer>>,
        notify: bool,
    ) {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let removed = entries
            .get(transfer_id)
            .is_some_and(|current| Arc::ptr_eq(&current.pending, entry))
            .then(|| entries.remove(transfer_id))
            .flatten();
        drop(entries);
        if notify && removed.as_ref().is_some_and(|entry| entry.info.is_some()) {
            self.notify_running();
        }
    }

    /// Reserve relay queue space within `deadline`,
    /// cancelling the relay as stalled when the queue stays
    /// full (#547).
    async fn reserve_bounded(
        &self,
        transfer_id: &str,
        entry: &Arc<tokio::sync::Mutex<PendingTransfer>>,
        sender: mpsc::Sender<TransferEvent>,
        deadline: Duration,
    ) -> Result<mpsc::OwnedPermit<TransferEvent>, ReserveRefusal> {
        match tokio::time::timeout(deadline, sender.reserve_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => {
                self.remove_if_same(transfer_id, entry, true);
                Err(ReserveRefusal::ReceiverGone)
            }
            Err(_elapsed) => {
                self.remove_if_same(transfer_id, entry, true);
                self.mark_stalled(transfer_id);
                Err(ReserveRefusal::ReceiverStalled)
            }
        }
    }

    /// Offer one download chunk from the executor. Only the
    /// next expected chunk is queued; queueing suspends
    /// while the bounded relay queue is full, and the
    /// receiver state advances only once queue space is
    /// reserved, so a consumer disappearing mid-wait does
    /// not acknowledge bytes nobody received.
    pub async fn offer_chunk(&self, source: &FrameSource, chunk: TransferChunk) -> ChunkOutcome {
        self.offer_chunk_with_deadline(source, chunk, RELAY_OFFER_DEADLINE)
            .await
    }

    async fn offer_chunk_with_deadline(
        &self,
        source: &FrameSource,
        chunk: TransferChunk,
        deadline: Duration,
    ) -> ChunkOutcome {
        let transfer_id = chunk.transfer_id.clone();
        let Some((session, progress, entry)) = self.entry(&transfer_id) else {
            return ChunkOutcome::UnknownTransfer;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return ChunkOutcome::WrongInstance;
        }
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
        let permit = match self
            .reserve_bounded(&transfer_id, &entry, sender, deadline)
            .await
        {
            Ok(permit) => permit,
            Err(ReserveRefusal::ReceiverGone) => {
                drop(pending);
                return ChunkOutcome::ReceiverGone;
            }
            Err(ReserveRefusal::ReceiverStalled) => {
                drop(pending);
                return ChunkOutcome::ReceiverStalled;
            }
        };
        pending.next_chunk_offset = next_offset;
        permit.send(TransferEvent::Chunk(chunk));
        drop(pending);
        self.note_progress(&progress, next_offset);
        ChunkOutcome::Queued { ack: next_offset }
    }

    /// Offer one upload acknowledgement from the executor.
    /// An acknowledgement advancing past the last relayed
    /// offset is queued, as is the first acknowledgement and
    /// one made expected with [`Self::expect_ack_dispatch`]; any other
    /// non-advancing acknowledgement is a duplicate. Queueing
    /// suspends while the bounded relay queue is full, and
    /// the relayed offset advances only once queue space is
    /// reserved.
    pub async fn offer_ack(&self, source: &FrameSource, ack: TransferAck) -> AckOutcome {
        self.offer_ack_with_deadline(source, ack, RELAY_OFFER_DEADLINE)
            .await
    }

    async fn offer_ack_with_deadline(
        &self,
        source: &FrameSource,
        ack: TransferAck,
        deadline: Duration,
    ) -> AckOutcome {
        let transfer_id = ack.transfer_id.clone();
        let Some((session, progress, entry)) = self.entry(&transfer_id) else {
            return AckOutcome::UnknownTransfer;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return AckOutcome::WrongInstance;
        }
        let mut pending = entry.lock().await;
        if ack.next_offset <= pending.acked_offset && !pending.relay_next_ack {
            return AckOutcome::Duplicate;
        }
        let sender = pending.sender.clone();
        let permit = match self
            .reserve_bounded(&transfer_id, &entry, sender, deadline)
            .await
        {
            Ok(permit) => permit,
            Err(ReserveRefusal::ReceiverGone) => {
                drop(pending);
                return AckOutcome::ReceiverGone;
            }
            Err(ReserveRefusal::ReceiverStalled) => {
                drop(pending);
                return AckOutcome::ReceiverStalled;
            }
        };
        pending.acked_offset = pending.acked_offset.max(ack.next_offset);
        let acked_offset = pending.acked_offset;
        pending.relay_next_ack = false;
        permit.send(TransferEvent::Ack(ack));
        drop(pending);
        self.note_progress(&progress, acked_offset);
        AckOutcome::Queued
    }

    /// Offer the completion trailer. A malformed trailer
    /// hash is refused without queueing or removing the
    /// entry. A queued completion is terminal: it follows
    /// every accepted chunk and the entry is removed.
    pub async fn offer_complete(
        &self,
        source: &FrameSource,
        trailer: TransferTrailer,
    ) -> TerminalOutcome {
        let transfer_id = trailer.transfer_id.clone();
        let Some((session, _progress, entry)) = self.entry(&transfer_id) else {
            return TerminalOutcome::UnknownTransfer;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return TerminalOutcome::WrongInstance;
        }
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
        source: &FrameSource,
        transfer_id: &str,
        reason: TransferAbortReason,
    ) -> TerminalOutcome {
        let Some((session, _progress, entry)) = self.entry(transfer_id) else {
            return TerminalOutcome::UnknownTransfer;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return TerminalOutcome::WrongInstance;
        }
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
        self.offer_terminal_with_deadline(transfer_id, entry, event, RELAY_OFFER_DEADLINE)
            .await
    }

    async fn offer_terminal_with_deadline(
        &self,
        transfer_id: &str,
        entry: &Arc<tokio::sync::Mutex<PendingTransfer>>,
        event: TransferEvent,
        deadline: Duration,
    ) -> TerminalOutcome {
        let pending = entry.lock().await;
        let sender = pending.sender.clone();
        let permit = match self
            .reserve_bounded(transfer_id, entry, sender, deadline)
            .await
        {
            Ok(permit) => permit,
            Err(ReserveRefusal::ReceiverGone) => {
                drop(pending);
                return TerminalOutcome::ReceiverGone;
            }
            Err(ReserveRefusal::ReceiverStalled) => {
                drop(pending);
                return TerminalOutcome::ReceiverStalled;
            }
        };
        permit.send(event);
        drop(pending);
        self.remove_if_same(transfer_id, entry, false);
        TerminalOutcome::Queued
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::transfer::{
        TransferAbortReason, TransferAck, TransferChunk, TransferTrailer,
    };

    use crate::channel_registry::FrameSource;

    use super::{
        AckOutcome, ChunkOutcome, MAX_PENDING_TRANSFERS, PendingTransfers, RegisterError,
        RelaySession, RunningTransferInfo, TerminalOutcome, TransferEvent,
    };

    fn source() -> FrameSource {
        FrameSource {
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

    fn info() -> RunningTransferInfo {
        RunningTransferInfo {
            id: "audit-1".to_owned(),
            direction: musecutor_protocol::transfer::TransferDirection::Download,
            purpose: "Fetch the fictional report.".to_owned(),
            path: "/srv/report.txt".to_owned(),
            sudo: false,
            total_bytes: None,
            started_at: 42,
        }
    }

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
        assert_eq!(pending.register("t1").err(), Some(RegisterError::Duplicate));

        let first = TransferChunk::new("t1".to_owned(), 0, b"hello");
        assert_eq!(
            pending.offer_chunk(&source(), first.clone()).await,
            ChunkOutcome::Queued { ack: 5 }
        );
        // Resend after reconnect: dropped, re-acknowledged.
        assert_eq!(
            pending.offer_chunk(&source(), first).await,
            ChunkOutcome::Duplicate { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 10, b"world"))
                .await,
            ChunkOutcome::Gap { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 3, b"lo wo"))
                .await,
            ChunkOutcome::Malformed { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 5, b""))
                .await,
            ChunkOutcome::Malformed { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("nope".to_owned(), 0, b"x"))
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
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Duplicate
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(3)).await,
            AckOutcome::Duplicate
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(9)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending
                .offer_ack(
                    &source(),
                    TransferAck {
                        transfer_id: "nope".to_owned(),
                        next_offset: 1,
                    }
                )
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
    async fn first_and_expected_acks_relay_without_advancing() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        let ack = |next_offset| TransferAck {
            transfer_id: "t1".to_owned(),
            next_offset,
        };
        // The start acknowledgement at zero is the admission
        // signal and relays even though nothing advanced.
        assert_eq!(
            pending.offer_ack(&source(), ack(0)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(0)).await,
            AckOutcome::Duplicate
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Duplicate
        );
        // The completion acknowledgement repeats the full
        // size; expected, it relays once as the landing
        // confirmation, then duplicates drop again.
        assert_eq!(
            pending.expect_ack_dispatch("t1", || Ok::<(), ()>(())).await,
            Some(Ok(()))
        );
        assert_eq!(
            pending
                .expect_ack_dispatch("nope", || Ok::<(), ()>(()))
                .await,
            None
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Duplicate
        );
        let mut offsets = Vec::new();
        while let Ok(event) = events.try_recv() {
            let TransferEvent::Ack(ack) = event else {
                panic!("ack event expected");
            };
            offsets.push(ack.next_offset);
        }
        assert_eq!(offsets, vec![0, 5, 5]);
    }

    #[tokio::test]
    async fn ack_racing_expectation_cannot_consume_it() {
        // #710: an acknowledgement processed while the
        // expectation is being registered must not consume
        // it. Registration and dispatch hold the entry lock,
        // so the racing acknowledgement is processed only
        // after dispatch and relays as the expected answer
        // instead of being suppressed as a duplicate while
        // the dispatched frame's answer is lost.
        let pending = std::sync::Arc::new(PendingTransfers::default());
        let mut events = pending.register("t1").unwrap();
        let ack = |next_offset| TransferAck {
            transfer_id: "t1".to_owned(),
            next_offset,
        };
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Queued
        );
        // A duplicate acknowledgement racing registration:
        // it is offered while dispatch is in progress.
        let racing = {
            let pending = std::sync::Arc::clone(&pending);
            tokio::spawn(async move { pending.offer_ack(&source(), ack(5)).await })
        };
        let dispatched = pending
            .expect_ack_dispatch("t1", || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                Ok::<(), ()>(())
            })
            .await;
        assert_eq!(dispatched, Some(Ok(())));
        assert_eq!(racing.await.unwrap(), AckOutcome::Queued);
        // The expectation is spent exactly once.
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Duplicate
        );
        // A failed dispatch restores the previous
        // expectation instead of arming a new one.
        assert_eq!(
            pending
                .expect_ack_dispatch("t1", || Err::<(), ()>(()))
                .await,
            Some(Err(()))
        );
        assert_eq!(
            pending.offer_ack(&source(), ack(5)).await,
            AckOutcome::Duplicate
        );
        let mut offsets = Vec::new();
        while let Ok(event) = events.try_recv() {
            let TransferEvent::Ack(ack) = event else {
                panic!("ack event expected");
            };
            offsets.push(ack.next_offset);
        }
        assert_eq!(offsets, vec![5, 5]);
    }

    #[tokio::test]
    async fn empty_and_overlapping_chunks_are_malformed_at_any_position() {
        // Malformed takes precedence over Duplicate and Gap
        // (#710): empty chunks below, at, and past the
        // receiver state, and a partially overlapping chunk,
        // all classify Malformed; a fully received chunk is
        // the Duplicate case.
        let pending = PendingTransfers::default();
        let _events = pending.register("t1").unwrap();
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 0, b"hello"))
                .await,
            ChunkOutcome::Queued { ack: 5 }
        );
        for offset in [0, 5, 10] {
            assert_eq!(
                pending
                    .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), offset, b""))
                    .await,
                ChunkOutcome::Malformed { ack: 5 },
                "empty chunk at {offset}"
            );
        }
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 3, b"lo wo"))
                .await,
            ChunkOutcome::Malformed { ack: 5 }
        );
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 0, b"hello"))
                .await,
            ChunkOutcome::Duplicate { ack: 5 }
        );
    }

    #[tokio::test]
    async fn terminal_events_remove_entry_and_malformed_trailer_does_not() {
        let pending = PendingTransfers::default();
        let mut events = pending.register("t1").unwrap();
        let mut bad = trailer("t1");
        bad.sha384 = "not-a-hash".to_owned();
        assert_eq!(
            pending.offer_complete(&source(), bad).await,
            TerminalOutcome::Malformed
        );
        assert_eq!(
            pending.offer_complete(&source(), trailer("t1")).await,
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
                .offer_abort(&source(), "t1", TransferAbortReason::Cancelled)
                .await,
            TerminalOutcome::UnknownTransfer
        );
        assert!(events.recv().await.is_none());

        let mut events = pending.register("t2").unwrap();
        assert_eq!(
            pending
                .offer_abort(&source(), "t2", TransferAbortReason::Policy)
                .await,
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
            .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 0, b"a"))
            .await;
        // A duplicate is answered without queue space.
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 0, b"a"))
                .await,
            ChunkOutcome::Duplicate { ack: 1 }
        );
        let offering = {
            let pending = std::sync::Arc::clone(&pending);
            tokio::spawn(async move {
                pending
                    .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 1, b"b"))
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
                .offer_chunk(&source(), TransferChunk::new("t2".to_owned(), 0, b"x"))
                .await,
            ChunkOutcome::ReceiverGone
        );
        assert_eq!(
            pending.offer_complete(&source(), trailer("t2")).await,
            TerminalOutcome::UnknownTransfer
        );

        let mut events = pending.register("t3").unwrap();
        assert!(pending.cancel("t3"));
        assert!(!pending.cancel("t3"));
        assert!(events.recv().await.is_none());
    }

    #[tokio::test]
    async fn stalled_relay_is_cancelled_and_others_unaffected() {
        // #547: a flood of advancing acknowledgements fills
        // the relay queue; the next offer must time out and
        // cancel only that relay instead of suspending the
        // channel pump behind it, while a concurrent
        // transfer still relays.
        let pending = PendingTransfers::default();
        let ack = |transfer_id: &str, next_offset: u64| TransferAck {
            transfer_id: transfer_id.to_owned(),
            next_offset,
        };
        let short = std::time::Duration::from_millis(50);
        let mut ack_events = pending.register_with_capacity("t1", 1).unwrap();
        assert_eq!(
            pending.offer_ack(&source(), ack("t1", 5)).await,
            AckOutcome::Queued
        );
        assert_eq!(
            pending
                .offer_ack_with_deadline(&source(), ack("t1", 9), short)
                .await,
            AckOutcome::ReceiverStalled
        );
        assert!(pending.take_stalled("t1"));
        assert!(matches!(
            ack_events.recv().await,
            Some(TransferEvent::Ack(_))
        ));
        assert!(ack_events.recv().await.is_none());
        assert_eq!(
            pending.offer_ack(&source(), ack("t1", 9)).await,
            AckOutcome::UnknownTransfer
        );
        // A download chunk offered to a full queue stalls
        // the same way.
        let mut chunk_events = pending.register_with_capacity("t2", 1).unwrap();
        pending
            .offer_chunk(&source(), TransferChunk::new("t2".to_owned(), 0, b"a"))
            .await;
        assert_eq!(
            pending
                .offer_chunk_with_deadline(
                    &source(),
                    TransferChunk::new("t2".to_owned(), 1, b"b"),
                    short,
                )
                .await,
            ChunkOutcome::ReceiverStalled
        );
        assert!(matches!(
            chunk_events.recv().await,
            Some(TransferEvent::Chunk(_))
        ));
        assert!(chunk_events.recv().await.is_none());
        // A concurrent transfer relays normally.
        let mut other_events = pending.register("t3").unwrap();
        assert_eq!(
            pending.offer_ack(&source(), ack("t3", 0)).await,
            AckOutcome::Queued
        );
        assert!(matches!(
            other_events.recv().await,
            Some(TransferEvent::Ack(_))
        ));
    }

    #[test]
    fn registration_refuses_past_the_live_relay_cap() {
        let pending = PendingTransfers::default();
        let mut held = Vec::new();
        for index in 0..MAX_PENDING_TRANSFERS {
            held.push(pending.register(&format!("t{index}")).unwrap());
        }
        assert_eq!(
            pending.register("one-too-many").err(),
            Some(RegisterError::Full)
        );
        assert_eq!(pending.register("t0").err(), Some(RegisterError::Duplicate));
        assert!(pending.cancel("t0"));
        held.push(pending.register("one-too-many").unwrap());
    }

    #[tokio::test]
    async fn cross_instance_frames_are_refused_and_relay_untouched() {
        // #542: download chunks, upload acks, completion, and
        // abort from another allowlisted instance never reach
        // a relay admitted for host-a/carol; in particular a
        // forged full-size ack cannot confirm a landing.
        let pending = PendingTransfers::default();
        let mut events = pending
            .register_at_for_session(
                "t1",
                0,
                RelaySession {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                info(),
            )
            .unwrap();
        let intruder = FrameSource {
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        };
        assert_eq!(
            pending
                .offer_chunk(&intruder, TransferChunk::new("t1".to_owned(), 0, b"evil"),)
                .await,
            ChunkOutcome::WrongInstance
        );
        assert_eq!(
            pending
                .offer_ack(
                    &intruder,
                    TransferAck {
                        transfer_id: "t1".to_owned(),
                        next_offset: 5,
                    },
                )
                .await,
            AckOutcome::WrongInstance
        );
        assert_eq!(
            pending.offer_complete(&intruder, trailer("t1")).await,
            TerminalOutcome::WrongInstance
        );
        assert_eq!(
            pending
                .offer_abort(&intruder, "t1", TransferAbortReason::Cancelled)
                .await,
            TerminalOutcome::WrongInstance
        );
        assert!(events.try_recv().is_err());
        // The admitted instance still completes the transfer.
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 0, b"hello"),)
                .await,
            ChunkOutcome::Queued { ack: 5 }
        );
        assert_eq!(
            pending.offer_complete(&source(), trailer("t1")).await,
            TerminalOutcome::Queued
        );
    }
    #[tokio::test]
    async fn running_snapshot_tracks_progress_and_notifies_coalesced() {
        // #661: the registry is the UI's in-flight transfer
        // list. Registration and the first progress bump the
        // running invalidation; a burst inside the coalescing
        // window does not, and the snapshot carries the
        // confirmed byte count and display metadata.
        let events = std::sync::Arc::new(crate::ui_events::UiEvents::new());
        let pending = PendingTransfers::with_ui_events(std::sync::Arc::clone(&events));
        let mut relay = pending
            .register_at_for_session(
                "t1",
                5,
                RelaySession {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                info(),
            )
            .unwrap();
        assert_eq!(events.revision(), 1, "registration bumps running");
        let running = pending.running_snapshot();
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].transfer_id, "t1");
        assert_eq!(running[0].info.id, "audit-1");
        assert_eq!(running[0].info.started_at, 42);
        assert_eq!(running[0].bytes, 5, "resume offset is confirmed progress");
        assert_eq!(pending.running_transfer("t1").map(|row| row.bytes), Some(5));
        assert!(pending.running_transfer("nope").is_none());

        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 5, b"world"),)
                .await,
            ChunkOutcome::Queued { ack: 10 }
        );
        assert_eq!(events.revision(), 2, "first progress bumps running");
        assert_eq!(
            pending
                .offer_chunk(&source(), TransferChunk::new("t1".to_owned(), 10, b"!"),)
                .await,
            ChunkOutcome::Queued { ack: 11 }
        );
        assert_eq!(events.revision(), 2, "burst coalesces inside the window");
        assert_eq!(pending.running_snapshot()[0].bytes, 11);
        while relay.try_recv().is_ok() {}

        // A terminal frame removes the entry without a
        // running bump: the channel handler bumps audit and
        // running together once the audit row lands.
        assert_eq!(
            pending.offer_complete(&source(), trailer("t1")).await,
            TerminalOutcome::Queued
        );
        assert_eq!(events.revision(), 2, "terminal removal defers the bump");
        assert!(pending.running_snapshot().is_empty());
    }
}
