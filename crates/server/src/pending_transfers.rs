//! Coordinator transfer state (#58, #799).
//!
//! A signed start registers one entry here before dispatch;
//! the entry then holds everything the client-driven chunk
//! protocol needs between requests: the admitting session,
//! display/audit metadata, the started size and SHA-384,
//! byte progress (download highest byte seen, upload last
//! wanted offset), last chunk activity, and at most one
//! waiter — the HTTP request currently awaiting executor
//! frames for this transfer. Executor frames are offered
//! to the waiter of the transfer they name, bound to the
//! authenticated instance the transfer was admitted for.
//!
//! There is no relay queue, dedup, or acknowledgement
//! monotonicity machinery: chunks are sequential
//! request/response and the executor's pushback
//! reconciles offsets. A download closes on the
//! client's explicit completion signal after the final
//! byte and hash verification (#811), releasing the
//! entry immediately; the 60-second idle timeout is the
//! fallback closure for a client that never signals —
//! [`PendingTransfers::expire_timed_out`] removes stale
//! entries and hands incomplete ones to the caller for
//! the aborted/timed-out audit record. A completed entry
//! leaves the running snapshot at the last byte. An
//! upload closes on the executor's landed
//! acknowledgement (#825): the route relaying it drops
//! the entry at once, and only an acknowledgement that
//! arrived after its chunk request timed out leaves a
//! completed entry behind, which answers the retried
//! final chunk as landed and drops then — the executor
//! slot is already free either way.
//!
//! The registry is also the next UI's in-flight transfer
//! list: progress mutations bump the `running`
//! invalidation kind, coalesced per transfer, so the
//! running card's progress bar (both directions, the total
//! known from the start answer) stays live without any
//! tab backpressuring a chunk request.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use musecutor_protocol::binary_transfer::BinaryTransferPiece;
use musecutor_protocol::transfer::{
    TRANSFER_IDLE_TIMEOUT_SECS, TRANSFER_START_TIMEOUT_SECS, TransferAbortReason, TransferAck,
    TransferDirection, TransferStarted,
};
use tokio::sync::mpsc;

use crate::channel_registry::FrameSource;

/// Live transfer cap for the registry. Each entry buffers
/// at most one client chunk in its waiter channel pieces,
/// so 64 entries bound coordinator transfer memory.
pub const MAX_PENDING_TRANSFERS: usize = 64;

/// Shortest gap between progress-driven `running`
/// invalidations for one transfer, matching the
/// running-command output coalescing: the first progress
/// notifies immediately, a burst coalesces to this rate,
/// and the client's once-a-second running-snapshot poll
/// while anything runs covers the trailing edge.
pub const PROGRESS_NOTIFY_INTERVAL: Duration = Duration::from_millis(200);

/// Idle lifetime before a transfer expires, mirroring the
/// executor's (#799).
pub const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(TRANSFER_IDLE_TIMEOUT_SECS as u64);

/// Start-phase lifetime before an unanswered start
/// expires (#799): a download start hashes up to 4 GiB
/// before answering, so an entry whose start answer has
/// not landed is governed by the start deadline plus a
/// grace for the executor's answer (started or
/// `start_timeout` abort) to arrive, not the idle
/// timeout, and is never swept mid-hash.
pub const TRANSFER_START_TIMEOUT: Duration =
    Duration::from_secs(TRANSFER_START_TIMEOUT_SECS as u64 + 10);

/// Why registration was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterError {
    /// A transfer is already registered under this ID.
    Duplicate,
    /// The registry already holds `MAX_PENDING_TRANSFERS`.
    Full,
}

/// One executor frame relayed to the waiting HTTP request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransferEvent {
    /// Start answer: whole-file size and SHA-384.
    Started(TransferStarted),
    /// One internal download piece as a binary piece
    /// (#831): the waiting request streams its raw tail
    /// into the chunk body (#832).
    Chunk(BinaryTransferPiece),
    /// Acknowledgement or pushback.
    Ack(TransferAck),
    /// Transfer aborted before completion.
    Abort {
        /// Transfer being aborted.
        transfer_id: String,
        /// Why the transfer ended early.
        reason: TransferAbortReason,
    },
}

/// Outcome of offering one executor frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfferOutcome {
    /// Delivered to the waiting request.
    Delivered,
    /// No entry for this transfer; dropped.
    UnknownTransfer,
    /// The frame's authenticated instance is not the
    /// instance the transfer was admitted for; dropped,
    /// entry untouched.
    WrongInstance,
    /// Entry exists but no request is waiting (a stray or
    /// late frame); progress still recorded where the
    /// frame carries it.
    NoWaiter,
}

/// Session a transfer was admitted under, so chunk proofs
/// verify against it and revoking it can find the
/// transfer.
#[derive(Clone, Debug)]
pub struct RelaySession {
    /// Approved-session identifier.
    pub jti: String,
    /// Executor machine the transfer dispatched to.
    pub machine: String,
    /// Executor user the transfer dispatched to.
    pub user: String,
}

/// Display metadata for one in-flight transfer, recorded
/// at registration so the UI can show it while it runs.
/// `id` is the audit identity the completed transfer's
/// coordinator audit entry carries, minted per start.
/// Transfers never elevate, so no sudo flag is carried
/// (#696, #807): a transfer inside a sudo-capable session
/// never displays as sudo. `total_bytes` is the declared
/// upload size at
/// registration and the measured download size once the
/// start answer lands — known in both directions before
/// the first chunk, so the progress bar always has a
/// total (#798, #799).
#[derive(Clone, Debug)]
pub struct RunningTransferInfo {
    /// Audit identity for this transfer.
    pub id: String,
    /// Which way the file moves, relative to the executor.
    pub direction: TransferDirection,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Absolute file path on the executor. Metadata only.
    pub path: String,
    /// Total file size when known.
    pub total_bytes: Option<u64>,
    /// Registration time, Unix seconds.
    pub started_at: i64,
    /// Registration instant, for the coordinator-measured
    /// audit duration with sub-second precision (#875):
    /// `started_at` alone only resolves whole seconds.
    pub started: Instant,
}

impl RunningTransferInfo {
    /// Elapsed milliseconds since registration, saturating
    /// at `u64::MAX` rather than wrapping.
    #[must_use]
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// One in-flight transfer as the running snapshot serves
/// it: identity, display metadata, and byte progress.
#[derive(Clone, Debug)]
pub struct RunningTransfer {
    /// Transfer identifier.
    pub transfer_id: String,
    /// Approved-session identifier.
    pub jti: String,
    /// Executor machine.
    pub machine: String,
    /// Executor user.
    pub user: String,
    /// Display metadata recorded at registration.
    pub info: RunningTransferInfo,
    /// Bytes moved: download highest byte seen, upload
    /// last wanted offset.
    pub bytes: u64,
}

/// Snapshot of one entry for a chunk request: everything
/// the route verifies and dispatches against.
#[derive(Clone, Debug)]
pub struct TransferState {
    /// Admitting session.
    pub session: RelaySession,
    /// Display/audit metadata.
    pub info: RunningTransferInfo,
    /// Started whole-file size, once the executor answered.
    pub size: Option<u64>,
    /// Started whole-file SHA-384, once answered.
    pub sha384: Option<String>,
    /// Bytes moved so far.
    pub bytes: u64,
    /// Whether the last byte (and, for uploads, the
    /// landing) already completed the transfer.
    pub complete: bool,
}

/// One entry removed by a deadline sweep, for the
/// caller's audit record when it timed out incomplete.
#[derive(Clone, Debug)]
pub struct TimedOutTransfer {
    /// Running row at expiry.
    pub running: RunningTransfer,
    /// Whether it had already completed (no abort audit).
    pub complete: bool,
    /// Which deadline fired: the start deadline while the
    /// start answer was pending, the idle timeout after
    /// it (#879).
    pub reason: TransferAbortReason,
}

struct Entry {
    session: RelaySession,
    info: RunningTransferInfo,
    size: Option<u64>,
    sha384: Option<String>,
    bytes: u64,
    complete: bool,
    /// Start answer not yet landed: expiry follows the
    /// start deadline, not the idle timeout.
    starting: bool,
    audit_done: bool,
    last_activity: Instant,
    last_progress_notify: Option<Instant>,
    waiter: Option<mpsc::Sender<TransferEvent>>,
}

impl Entry {
    fn running(&self, transfer_id: &str) -> RunningTransfer {
        RunningTransfer {
            transfer_id: transfer_id.to_owned(),
            jti: self.session.jti.clone(),
            machine: self.session.machine.clone(),
            user: self.session.user.clone(),
            info: self.info.clone(),
            bytes: self.bytes,
        }
    }

    fn source_admitted(&self, source: &FrameSource) -> bool {
        self.session.machine == source.machine && self.session.user == source.user
    }
}

/// Transfer entries by transfer identifier.
#[derive(Default)]
pub struct PendingTransfers {
    entries: Mutex<HashMap<String, Entry>>,
    ui_events: Option<Arc<crate::ui_events::UiEvents>>,
}

impl PendingTransfers {
    /// A registry whose running-list changes bump the UI
    /// invalidation feed.
    #[must_use]
    pub fn with_ui_events(ui_events: Arc<crate::ui_events::UiEvents>) -> Self {
        Self {
            entries: Mutex::default(),
            ui_events: Some(ui_events),
        }
    }

    fn notify_running(&self) {
        if let Some(events) = &self.ui_events {
            events.bump(&[crate::ui_events::UiEventKind::Running]);
        }
    }

    /// Register a transfer at its signed start, before
    /// dispatch.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Duplicate`] when the ID is live,
    /// [`RegisterError::Full`] at the cap.
    pub fn register(
        &self,
        transfer_id: &str,
        session: RelaySession,
        info: RunningTransferInfo,
    ) -> Result<(), RegisterError> {
        self.register_at(transfer_id, session, info, Instant::now())
    }

    /// [`PendingTransfers::register`] with an injected
    /// clock for expiry tests.
    ///
    /// # Errors
    /// As [`PendingTransfers::register`].
    pub fn register_at(
        &self,
        transfer_id: &str,
        session: RelaySession,
        info: RunningTransferInfo,
        now: Instant,
    ) -> Result<(), RegisterError> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        if entries.contains_key(transfer_id) {
            return Err(RegisterError::Duplicate);
        }
        if entries.len() >= MAX_PENDING_TRANSFERS {
            return Err(RegisterError::Full);
        }
        entries.insert(
            transfer_id.to_owned(),
            Entry {
                session,
                info,
                size: None,
                sha384: None,
                bytes: 0,
                complete: false,
                starting: true,
                audit_done: false,
                last_activity: now,
                last_progress_notify: None,
                waiter: None,
            },
        );
        drop(entries);
        self.notify_running();
        Ok(())
    }

    /// Snapshot one entry for a chunk request.
    #[must_use]
    pub fn state(&self, transfer_id: &str) -> Option<TransferState> {
        let entries = crate::lock_unpoisoned(&self.entries);
        entries.get(transfer_id).map(|entry| TransferState {
            session: entry.session.clone(),
            info: entry.info.clone(),
            size: entry.size,
            sha384: entry.sha384.clone(),
            bytes: entry.bytes,
            complete: entry.complete,
        })
    }

    /// Begin waiting for executor frames for one request
    /// (the start answer or one chunk): installs the
    /// waiter and returns its receiver. `None` when the
    /// transfer is unknown or another request is already
    /// waiting — chunks are sequential, so a second
    /// concurrent chunk request is refused by the caller.
    pub fn begin_wait(&self, transfer_id: &str) -> Option<mpsc::Receiver<TransferEvent>> {
        // Download pieces of one 4 MiB chunk: about 65
        // exact-fill binary pieces (#831), plus the
        // terminating ack. The channel is bounded well
        // past that so offering never suspends the channel
        // pump; the waiting request drains it.
        let (sender, receiver) = mpsc::channel(512);
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let entry = entries.get_mut(transfer_id)?;
        if entry.waiter.is_some() {
            return None;
        }
        entry.waiter = Some(sender);
        Some(receiver)
    }

    /// End the current wait, whatever its outcome.
    pub fn end_wait(&self, transfer_id: &str) {
        if let Some(entry) = crate::lock_unpoisoned(&self.entries).get_mut(transfer_id) {
            entry.waiter = None;
        }
    }

    /// Record chunk activity, restarting the idle timeout.
    /// Called when a chunk request actually dispatches to
    /// the executor, not on a failed offline attempt, so
    /// coordinator state cannot outlive executor state by
    /// retrying against a dead executor.
    pub fn touch(&self, transfer_id: &str) {
        self.touch_at(transfer_id, Instant::now());
    }

    /// [`PendingTransfers::touch`] with an injected clock.
    pub fn touch_at(&self, transfer_id: &str, now: Instant) {
        if let Some(entry) = crate::lock_unpoisoned(&self.entries).get_mut(transfer_id) {
            entry.last_activity = now;
        }
    }

    fn note_progress(&self, entry: &mut Entry, bytes: u64) {
        if bytes <= entry.bytes {
            return;
        }
        entry.bytes = bytes;
        let now = Instant::now();
        let due = entry
            .last_progress_notify
            .is_none_or(|last| now.duration_since(last) >= PROGRESS_NOTIFY_INTERVAL);
        if due {
            entry.last_progress_notify = Some(now);
            self.notify_running();
        }
    }

    fn deliver(entry: &Entry, event: TransferEvent) -> OfferOutcome {
        match &entry.waiter {
            Some(sender) => {
                if sender.try_send(event).is_ok() {
                    OfferOutcome::Delivered
                } else {
                    OfferOutcome::NoWaiter
                }
            }
            None => OfferOutcome::NoWaiter,
        }
    }

    /// Offer the executor's start answer: records size,
    /// hash, and the UI total, completes an empty
    /// transfer, and delivers to the start waiter.
    pub fn offer_started(&self, source: &FrameSource, started: TransferStarted) -> OfferOutcome {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let Some(entry) = entries.get_mut(&started.transfer_id) else {
            return OfferOutcome::UnknownTransfer;
        };
        if !entry.source_admitted(source) {
            return OfferOutcome::WrongInstance;
        }
        entry.size = Some(started.size);
        entry.sha384 = Some(started.sha384.clone());
        entry.info.total_bytes = Some(started.size);
        entry.starting = false;
        // Only an empty download completes at start; an
        // upload is never empty (size at least 1) and
        // completes only when its final byte lands.
        if started.size == 0 && entry.info.direction == TransferDirection::Download {
            entry.complete = true;
        }
        entry.last_activity = Instant::now();
        let outcome = Self::deliver(entry, TransferEvent::Started(started));
        drop(entries);
        self.notify_running();
        outcome
    }

    /// Offer one binary download piece (#831): records
    /// the highest byte seen for progress and delivers
    /// the raw tail to the chunk waiter.
    pub fn offer_chunk(&self, source: &FrameSource, piece: BinaryTransferPiece) -> OfferOutcome {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let Some(entry) = entries.get_mut(&piece.transfer_id) else {
            return OfferOutcome::UnknownTransfer;
        };
        if !entry.source_admitted(source) {
            return OfferOutcome::WrongInstance;
        }
        entry.starting = false;
        if let Some(next) = piece
            .offset
            .checked_add(u64::try_from(piece.data.len()).unwrap_or(u64::MAX))
        {
            self.note_progress(entry, next);
        }
        Self::deliver(entry, TransferEvent::Chunk(piece))
    }

    /// Offer an acknowledgement/pushback: records the
    /// wanted/served offset as progress, marks a landed
    /// upload (or a download reaching its size) complete,
    /// and delivers to the waiter.
    pub fn offer_ack(&self, source: &FrameSource, ack: TransferAck) -> OfferOutcome {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let Some(entry) = entries.get_mut(&ack.transfer_id) else {
            return OfferOutcome::UnknownTransfer;
        };
        if !entry.source_admitted(source) {
            return OfferOutcome::WrongInstance;
        }
        entry.starting = false;
        self.note_progress(entry, ack.next_offset);
        let reached_size = entry.size.is_some_and(|size| ack.next_offset >= size);
        if ack.landed || (entry.info.direction == TransferDirection::Download && reached_size) {
            entry.complete = true;
        }
        Self::deliver(entry, TransferEvent::Ack(ack))
    }

    /// Offer an abort: delivers to the waiter and removes
    /// the entry. The caller audits through
    /// [`PendingTransfers::claim_audit`] semantics — the
    /// returned running row is present only when this
    /// abort is the first terminal outcome, so the audit
    /// record is written exactly once.
    pub fn offer_abort(
        &self,
        source: &FrameSource,
        transfer_id: &str,
        reason: TransferAbortReason,
    ) -> (OfferOutcome, Option<RunningTransfer>) {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let Some(entry) = entries.get(transfer_id) else {
            return (OfferOutcome::UnknownTransfer, None);
        };
        if !entry.source_admitted(source) {
            return (OfferOutcome::WrongInstance, None);
        }
        let Some(entry) = entries.remove(transfer_id) else {
            return (OfferOutcome::UnknownTransfer, None);
        };
        let outcome = Self::deliver(
            &entry,
            TransferEvent::Abort {
                transfer_id: transfer_id.to_owned(),
                reason,
            },
        );
        let running = (!entry.audit_done).then(|| entry.running(transfer_id));
        drop(entries);
        self.notify_running();
        (outcome, running)
    }

    /// Remove one entry on a coordinator-initiated abort
    /// (#833, a streamed upload chunk whose final hash
    /// mismatched after pieces already flowed): returns
    /// the running row when this abort is the first
    /// terminal outcome, so the caller records the abort
    /// audit exactly once. The waiter, if any, is dropped
    /// with the entry; the caller answers its own request
    /// with the abort record and dispatches the abort
    /// frame to the executor, which deletes any upload
    /// temp and releases its slot.
    pub fn abort_local(&self, transfer_id: &str) -> Option<RunningTransfer> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let entry = entries.remove(transfer_id)?;
        let running = (!entry.audit_done).then(|| entry.running(transfer_id));
        drop(entries);
        self.notify_running();
        running
    }

    /// Claim the one coordinator audit record for a
    /// transfer that completed: returns the running row
    /// the first time only, so completion, abort, and
    /// expiry cannot double-record.
    pub fn claim_audit(&self, transfer_id: &str) -> Option<RunningTransfer> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let entry = entries.get_mut(transfer_id)?;
        if entry.audit_done {
            return None;
        }
        entry.audit_done = true;
        Some(entry.running(transfer_id))
    }

    /// Release one landed upload (#825): removes the
    /// entry only when it is an upload whose landed
    /// acknowledgement already arrived, and returns the
    /// running row when this release is the first
    /// terminal outcome, so the caller records completion
    /// exactly once. `None` when the transfer is unknown,
    /// a download, not yet landed, or already audited —
    /// the entry is removed in the already-audited case
    /// too, so a second release finds nothing.
    pub fn release_landed_upload(&self, transfer_id: &str) -> Option<RunningTransfer> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let entry = entries.get(transfer_id)?;
        if entry.info.direction != TransferDirection::Upload || !entry.complete {
            return None;
        }
        let entry = entries.remove(transfer_id)?;
        let running = (!entry.audit_done).then(|| entry.running(transfer_id));
        drop(entries);
        self.notify_running();
        running
    }

    /// Release one completed download on the client's
    /// completion signal (#811): removes the entry only
    /// when it is a download admitted under `jti` whose
    /// last byte already arrived, and returns the
    /// running row plus the audit size when this release
    /// is the first terminal outcome (the caller records
    /// completion exactly once; `None` size means the
    /// last-byte audit already claimed it). `None`
    /// overall when the transfer is unknown, another
    /// session's, an upload, or not yet complete — the
    /// entry is untouched in every refusal, so a
    /// wrong-session or premature signal changes nothing
    /// and a repeated signal after release is a harmless
    /// unknown.
    pub fn release_completed(
        &self,
        transfer_id: &str,
        jti: &str,
    ) -> Option<(RunningTransfer, Option<u64>)> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let entry = entries.get(transfer_id)?;
        if entry.session.jti != jti
            || entry.info.direction != TransferDirection::Download
            || !entry.complete
        {
            return None;
        }
        let entry = entries.remove(transfer_id)?;
        let audit_size = (!entry.audit_done).then(|| entry.size.unwrap_or(entry.bytes));
        let running = entry.running(transfer_id);
        drop(entries);
        self.notify_running();
        Some((running, audit_size))
    }

    /// Every in-flight (not yet complete) transfer, oldest
    /// first, for the running snapshot.
    #[must_use]
    pub fn running_snapshot(&self) -> Vec<RunningTransfer> {
        let entries = crate::lock_unpoisoned(&self.entries);
        let mut running: Vec<RunningTransfer> = entries
            .iter()
            .filter(|(_, entry)| !entry.complete)
            .map(|(id, entry)| entry.running(id))
            .collect();
        running.sort_by(|a, b| {
            a.info
                .started_at
                .cmp(&b.info.started_at)
                .then_with(|| a.transfer_id.cmp(&b.transfer_id))
        });
        running
    }

    /// One transfer's running row, complete or not.
    #[must_use]
    pub fn running_transfer(&self, transfer_id: &str) -> Option<RunningTransfer> {
        crate::lock_unpoisoned(&self.entries)
            .get(transfer_id)
            .map(|entry| entry.running(transfer_id))
    }

    /// Drop one entry. Returns whether one existed.
    pub fn cancel(&self, transfer_id: &str) -> bool {
        let removed = crate::lock_unpoisoned(&self.entries).remove(transfer_id);
        if removed.is_some() {
            self.notify_running();
        }
        removed.is_some()
    }

    /// Drop every entry admitted under session `jti` and
    /// return each `(transfer_id, session)` so the caller
    /// can dispatch a transfer abort to its executor
    /// (revocation).
    pub fn cancel_session(&self, jti: &str) -> Vec<(String, RelaySession)> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let ids: Vec<String> = entries
            .iter()
            .filter(|(_, entry)| entry.session.jti == jti)
            .map(|(id, _)| id.clone())
            .collect();
        let cancelled: Vec<(String, RelaySession)> = ids
            .into_iter()
            .filter_map(|id| entries.remove(&id).map(|entry| (id, entry.session)))
            .collect();
        drop(entries);
        if !cancelled.is_empty() {
            self.notify_running();
        }
        cancelled
    }

    /// Expire entries past their deadline (#799): the
    /// start deadline while the start answer is pending,
    /// the idle timeout afterwards,
    /// returning them for audit: incomplete ones are
    /// aborted/timed-out with bytes moved, completed ones
    /// simply leave. Injected clock for tests.
    pub fn expire_timed_out(&self, now: Instant) -> Vec<TimedOutTransfer> {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let ids: Vec<String> = entries
            .iter()
            .filter(|(_, entry)| {
                let limit = if entry.starting {
                    TRANSFER_START_TIMEOUT
                } else {
                    TRANSFER_IDLE_TIMEOUT
                };
                now.duration_since(entry.last_activity) > limit
            })
            .map(|(id, _)| id.clone())
            .collect();
        let timed_out: Vec<TimedOutTransfer> = ids
            .into_iter()
            .filter_map(|id| {
                entries.remove(&id).map(|entry| TimedOutTransfer {
                    complete: entry.complete || entry.audit_done,
                    reason: if entry.starting {
                        TransferAbortReason::StartTimeout
                    } else {
                        TransferAbortReason::IdleTimeout
                    },
                    running: entry.running(&id),
                })
            })
            .collect();
        drop(entries);
        if !timed_out.is_empty() {
            self.notify_running();
        }
        timed_out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> FrameSource {
        FrameSource {
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

    fn session() -> RelaySession {
        RelaySession {
            jti: "jti-1".to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
        }
    }

    fn info(direction: TransferDirection) -> RunningTransferInfo {
        RunningTransferInfo {
            id: "audit-1".to_owned(),
            direction,
            purpose: "Fetch the fictional report.".to_owned(),
            path: "/srv/report.txt".to_owned(),
            total_bytes: None,
            started_at: 42,
            started: Instant::now(),
        }
    }

    fn started(size: u64) -> TransferStarted {
        TransferStarted {
            transfer_id: "t1".to_owned(),
            size,
            sha384: "A".repeat(64),
            next_offset: 0,
        }
    }

    #[test]
    fn elapsed_ms_has_sub_second_precision() {
        // #875: the audit duration must not collapse to
        // whole seconds the way the Unix-seconds
        // `started_at` difference did.
        let mut info = info(TransferDirection::Download);
        info.started = Instant::now()
            .checked_sub(Duration::from_millis(1234))
            .unwrap();
        let elapsed = info.elapsed_ms();
        assert!((1234..1500).contains(&elapsed), "elapsed {elapsed}ms");
        assert_ne!(elapsed % 1000, 0, "elapsed {elapsed}ms is whole seconds");
    }

    #[tokio::test]
    async fn started_sets_total_and_progress_both_directions() {
        let pending = PendingTransfers::default();
        pending
            .register("t1", session(), info(TransferDirection::Download))
            .unwrap();
        assert_eq!(
            pending.register("t1", session(), info(TransferDirection::Download)),
            Err(RegisterError::Duplicate)
        );
        let mut events = pending.begin_wait("t1").unwrap();
        assert!(pending.begin_wait("t1").is_none(), "one waiter at a time");
        assert_eq!(
            pending.offer_started(&source(), started(10)),
            OfferOutcome::Delivered
        );
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Started(_))
        ));
        pending.end_wait("t1");
        // Download progress is the highest byte seen; the
        // total is known from the start answer (#798).
        let mut events = pending.begin_wait("t1").unwrap();
        assert_eq!(
            pending.offer_chunk(
                &source(),
                BinaryTransferPiece {
                    transfer_id: "t1".to_owned(),
                    offset: 0,
                    data: b"hello".to_vec(),
                }
            ),
            OfferOutcome::Delivered
        );
        match events.recv().await {
            Some(TransferEvent::Chunk(piece)) => assert_eq!(piece.data, b"hello"),
            other => panic!("expected binary piece event, got {other:?}"),
        }

        let running = pending.running_snapshot();
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].bytes, 5);
        assert_eq!(running[0].info.total_bytes, Some(10));
        // A second binary piece arrives as the same
        // piece event.
        assert_eq!(
            pending.offer_chunk(
                &source(),
                BinaryTransferPiece {
                    transfer_id: "t1".to_owned(),
                    offset: 5,
                    data: b"world".to_vec(),
                }
            ),
            OfferOutcome::Delivered
        );
        match events.recv().await {
            Some(TransferEvent::Chunk(piece)) => {
                assert_eq!(piece.offset, 5);
                assert_eq!(piece.data, b"world");
            }
            other => panic!("expected binary piece event, got {other:?}"),
        }
        // Final ack completes: the card leaves the snapshot.
        pending.offer_ack(
            &source(),
            TransferAck {
                transfer_id: "t1".to_owned(),
                next_offset: 10,
                landed: false,
            },
        );
        assert!(pending.running_snapshot().is_empty());
        assert!(pending.state("t1").unwrap().complete);
        // Audit claimed exactly once.
        assert!(pending.claim_audit("t1").is_some());
        assert!(pending.claim_audit("t1").is_none());
    }

    #[tokio::test]
    async fn upload_pushback_progress_and_wrong_instance() {
        let pending = PendingTransfers::default();
        let mut upload_info = info(TransferDirection::Upload);
        upload_info.total_bytes = Some(10);
        pending.register("t1", session(), upload_info).unwrap();
        let mut events = pending.begin_wait("t1").unwrap();
        pending.offer_started(&source(), started(10));
        let _ = events.recv().await;
        // Pushback names the wanted offset as progress.
        pending.offer_ack(
            &source(),
            TransferAck {
                transfer_id: "t1".to_owned(),
                next_offset: 4,
                landed: false,
            },
        );
        assert_eq!(pending.running_snapshot()[0].bytes, 4);
        assert_eq!(pending.running_snapshot()[0].info.total_bytes, Some(10));
        // A frame from another instance is dropped.
        let wrong = FrameSource {
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        };
        assert_eq!(
            pending.offer_ack(
                &wrong,
                TransferAck {
                    transfer_id: "t1".to_owned(),
                    next_offset: 10,
                    landed: true,
                },
            ),
            OfferOutcome::WrongInstance
        );
        assert!(!pending.state("t1").unwrap().complete);
        assert_eq!(
            pending.offer_ack(
                &source(),
                TransferAck {
                    transfer_id: "nope".to_owned(),
                    next_offset: 1,
                    landed: false,
                },
            ),
            OfferOutcome::UnknownTransfer
        );
    }

    #[test]
    fn idle_expiry_injected_clock() {
        let pending = PendingTransfers::default();
        let t0 = Instant::now();
        pending
            .register_at("t1", session(), info(TransferDirection::Upload), t0)
            .unwrap();
        pending.offer_ack(
            &source(),
            TransferAck {
                transfer_id: "t1".to_owned(),
                next_offset: 4,
                landed: false,
            },
        );
        // Activity restarts the timeout.
        pending.touch_at("t1", t0 + Duration::from_secs(50));
        assert!(
            pending
                .expire_timed_out(t0 + Duration::from_secs(110))
                .is_empty()
        );
        let expired = pending.expire_timed_out(t0 + Duration::from_secs(111));
        assert_eq!(expired.len(), 1);
        assert!(!expired[0].complete);
        assert_eq!(expired[0].reason, TransferAbortReason::IdleTimeout);
        assert_eq!(expired[0].running.bytes, 4);
        assert!(pending.state("t1").is_none());
    }

    #[test]
    fn starting_entry_expires_on_start_deadline_not_idle() {
        let pending = PendingTransfers::default();
        let t0 = Instant::now();
        pending
            .register_at("t1", session(), info(TransferDirection::Download), t0)
            .unwrap();
        // A hash slower than the 60s idle timeout is not
        // swept mid-start; the 180s start deadline governs.
        assert!(
            pending
                .expire_timed_out(t0 + Duration::from_secs(61))
                .is_empty()
        );
        assert!(
            pending
                .expire_timed_out(t0 + TRANSFER_START_TIMEOUT)
                .is_empty()
        );
        let expired =
            pending.expire_timed_out(t0 + TRANSFER_START_TIMEOUT + Duration::from_secs(1));
        assert_eq!(expired.len(), 1);
        assert!(!expired[0].complete);
        assert_eq!(expired[0].reason, TransferAbortReason::StartTimeout);
        // Once the start answer lands, idle expiry applies
        // from the answer, not registration.
        pending
            .register_at("t2", session(), info(TransferDirection::Download), t0)
            .unwrap();
        let mut started = started(10);
        started.transfer_id = "t2".to_owned();
        pending.offer_started(&source(), started);
        pending.touch_at("t2", t0 + Duration::from_secs(120));
        assert!(
            pending
                .expire_timed_out(t0 + Duration::from_secs(180))
                .is_empty()
        );
        let idle = pending.expire_timed_out(t0 + Duration::from_secs(181));
        assert_eq!(idle.len(), 1);
        assert_eq!(idle[0].reason, TransferAbortReason::IdleTimeout);
    }

    #[tokio::test]
    async fn empty_started_upload_is_not_complete() {
        // Uploads are never empty in honest operation (size
        // at least 1); even if a started answer claimed
        // zero, it must not mark the upload complete
        // before landing.
        let pending = PendingTransfers::default();
        let mut upload_info = info(TransferDirection::Upload);
        upload_info.total_bytes = Some(0);
        pending.register("t1", session(), upload_info).unwrap();
        pending.offer_started(&source(), started(0));
        assert!(!pending.state("t1").unwrap().complete);
        assert_eq!(pending.running_snapshot().len(), 1);
    }

    #[test]
    fn release_completed_only_for_own_complete_download() {
        let pending = PendingTransfers::default();
        pending
            .register("t1", session(), info(TransferDirection::Download))
            .unwrap();
        pending.offer_started(&source(), started(10));
        // Premature signal: not complete, entry untouched.
        assert!(pending.release_completed("t1", "jti-1").is_none());
        assert!(pending.state("t1").is_some());
        pending.offer_ack(
            &source(),
            TransferAck {
                transfer_id: "t1".to_owned(),
                next_offset: 10,
                landed: false,
            },
        );
        // Wrong session: refused, entry untouched.
        assert!(pending.release_completed("t1", "jti-2").is_none());
        assert!(pending.state("t1").is_some());
        // Own session: released, audit size claimed once.
        let (running, audit_size) = pending.release_completed("t1", "jti-1").unwrap();
        assert_eq!(running.bytes, 10);
        assert_eq!(audit_size, Some(10));
        assert!(pending.state("t1").is_none());
        // Repeated signal is a harmless unknown; expiry
        // afterwards finds nothing to audit again.
        assert!(pending.release_completed("t1", "jti-1").is_none());
        assert!(
            pending
                .expire_timed_out(Instant::now() + TRANSFER_IDLE_TIMEOUT + Duration::from_secs(1))
                .is_empty()
        );
        // Uploads never release on the download signal;
        // they release on the landed acknowledgement
        // (#825), exactly once.
        pending
            .register("t2", session(), info(TransferDirection::Upload))
            .unwrap();
        assert!(pending.release_landed_upload("t2").is_none());
        assert!(pending.state("t2").is_some());
        pending.offer_ack(
            &source(),
            TransferAck {
                transfer_id: "t2".to_owned(),
                next_offset: 10,
                landed: true,
            },
        );
        assert!(pending.release_completed("t2", "jti-1").is_none());
        assert!(pending.state("t2").is_some());
        let running = pending.release_landed_upload("t2").unwrap();
        assert_eq!(running.bytes, 10);
        assert!(pending.state("t2").is_none());
        assert!(pending.release_landed_upload("t2").is_none());
        assert!(
            pending
                .expire_timed_out(Instant::now() + TRANSFER_IDLE_TIMEOUT + Duration::from_secs(1))
                .is_empty()
        );
        // A download never releases on the landed path.
        pending
            .register("t3", session(), info(TransferDirection::Download))
            .unwrap();
        pending.offer_started(&source(), {
            let mut started = started(10);
            started.transfer_id = "t3".to_owned();
            started
        });
        pending.offer_ack(
            &source(),
            TransferAck {
                transfer_id: "t3".to_owned(),
                next_offset: 10,
                landed: false,
            },
        );
        assert!(pending.release_landed_upload("t3").is_none());
        assert!(pending.state("t3").is_some());
    }

    #[tokio::test]
    async fn abort_delivers_removes_and_audits_once() {
        let pending = PendingTransfers::default();
        pending
            .register("t1", session(), info(TransferDirection::Download))
            .unwrap();
        let mut events = pending.begin_wait("t1").unwrap();
        let (outcome, running) = pending.offer_abort(&source(), "t1", TransferAbortReason::Policy);
        assert_eq!(outcome, OfferOutcome::Delivered);
        assert!(running.is_some());
        assert!(matches!(
            events.recv().await,
            Some(TransferEvent::Abort { .. })
        ));
        assert!(pending.state("t1").is_none());
        let (outcome, running) = pending.offer_abort(&source(), "t1", TransferAbortReason::Policy);
        assert_eq!(outcome, OfferOutcome::UnknownTransfer);
        assert!(running.is_none());
    }
}
