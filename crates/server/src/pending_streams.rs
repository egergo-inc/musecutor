//! Pending streamed commands awaiting executor output (#68).
//!
//! The command route registers a bounded relay queue by
//! `command_id` before dispatch; the channel handler offers
//! stream chunks and the final frame to it as they arrive.
//! Chunk dedup is by per-stream byte offset (#181): only the
//! next expected chunk is queued, duplicates and gaps are
//! answered with the current acknowledgement offset so the
//! executor can drop or resume correctly after a reconnect.
//! A full queue suspends the offering task instead of
//! dropping output, which is the coordinator half of the
//! decided backpressure rule; the HTTP relay draining the
//! queue is what ultimately unblocks the executor. The
//! suspension is bounded by [`RELAY_OFFER_DEADLINE`]: the
//! channel pump offers inline, so an unbounded wait would
//! let one non-reading client stall pings, acks, and cancel
//! frames for every command on that executor (#547). A
//! relay that cannot accept in time is cancelled instead:
//! its queue closes, the client body ends with a
//! `relay_stalled` error record, and the caller answers the
//! executor with a cancel frame.
//!
//! The channel handler offers stream and stream-final
//! frames to this registry and answers with stream acks
//! (#181); the command route registers relays before
//! dispatch and drains them incrementally over chunked
//! NDJSON HTTP (#68).
//!
//! The registry is also the next UI's in-flight command
//! list (#624): entries carry display metadata and the
//! capped recorded-output prefix, the UI snapshot reads
//! them without waiting on a relay offer, and mutations
//! bump the `running` invalidation kind so tabs refetch
//! that snapshot. Notification is a non-blocking broadcast
//! send, coalesced per command for output chunks, so no
//! tab can backpressure the relay or the client.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use musecutor_protocol::channel::AuditReport;
use musecutor_protocol::stream::{
    ChunkOutcome, OutputStream, StreamAck, StreamChunk, StreamFinal, StreamReceiver,
};
use tokio::sync::mpsc;

use crate::channel_registry::FrameSource;

/// Relay queue capacity in events per command. At the
/// protocol chunk size of 18 KiB raw this bounds queued
/// output near 144 KiB per command while absorbing bursts.
pub const STREAM_RELAY_QUEUE_CAPACITY: usize = 8;

/// Live relay cap for the registry (#396). Each entry queues
/// at most `STREAM_RELAY_QUEUE_CAPACITY` events (~144 KiB),
/// so 64 entries bound queued output near 9 MiB while staying
/// far above any executor's concurrent-command limit; an
/// approved session opening relays faster than they complete
/// is refused instead of growing coordinator memory.
pub const MAX_PENDING_STREAMS: usize = 64;

/// Longest an offer may wait for relay queue space before
/// the relay is cancelled as stalled (#547). The channel
/// pump offers inline, so this bounds how long one
/// non-reading client can delay pings, acks, other relays,
/// and cancel frames on the same executor channel; it sits
/// well under the executor's 20-second pong deadline, and
/// a client draining steadily frees a queue slot far
/// sooner than this.
pub const RELAY_OFFER_DEADLINE: Duration = Duration::from_secs(5);

/// Recorded output cap per stream for coordinator audit
/// (#405), matching the executor-local audit cap. The
/// next UI's live output view shows exactly this prefix
/// (#624), never more than audit will store.
pub const AUDIT_OUTPUT_CAP_BYTES: usize = 64 * 1024;

/// Shortest gap between output-driven `running`
/// invalidations for one command (#624). The first chunk
/// notifies immediately; a burst coalesces to this rate,
/// and the client's once-a-second running-snapshot poll
/// while anything runs covers the trailing edge.
pub const OUTPUT_NOTIFY_INTERVAL: Duration = Duration::from_millis(200);

/// Why relay registration was refused (#396).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterError {
    /// A relay is already registered for this command.
    Duplicate,
    /// The registry already holds `MAX_PENDING_STREAMS`
    /// live relays.
    Full,
}

/// One event relayed toward the client for a streamed
/// command, in executor arrival order.
#[derive(Clone, Debug)]
pub enum StreamEvent {
    /// Next expected output chunk for its stream.
    Chunk(StreamChunk),
    /// End of the command. `complete` is whether every byte
    /// counted in the final totals was received; `false`
    /// means output was lost (for example a chunk abandoned
    /// at timeout) and the totals say how much.
    Final {
        /// How the command ended and how much it produced.
        stream_final: StreamFinal,
        /// Audit report for the server-side table.
        audit: Box<AuditReport>,
        /// Whether received bytes match the final totals.
        complete: bool,
    },
}

/// Outcome of offering one chunk to the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayOutcome {
    /// Chunk queued; acknowledge `ack` to the executor.
    Queued {
        /// Acknowledgement at the new receiver state.
        ack: StreamAck,
    },
    /// Chunk already received (resend after reconnect); not
    /// queued again, acknowledge `ack` so the executor can
    /// drop it.
    Duplicate {
        /// Acknowledgement at the current receiver state.
        ack: StreamAck,
    },
    /// Chunk starts past the expected offset; not queued,
    /// acknowledge `ack` so the executor resumes from the
    /// gap instead of past it.
    Gap {
        /// Acknowledgement naming the expected offset.
        ack: StreamAck,
    },
    /// Chunk partially overlaps received bytes, is empty, or
    /// does not decode; not queued. A conforming executor
    /// never emits it.
    Malformed {
        /// Acknowledgement at the unchanged receiver state.
        ack: StreamAck,
    },
    /// No relay is registered for this command; nothing was
    /// queued and nothing may be acknowledged.
    UnknownCommand,
    /// The frame's authenticated instance is not the instance
    /// the relay was admitted for; dropped, never
    /// acknowledged, relay untouched (#542).
    WrongInstance,
    /// The relay consumer is gone (client disconnect); the
    /// entry is removed and the caller should cancel the
    /// command on the executor.
    ReceiverGone,
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`] (client not reading); the
    /// entry is removed, its queue closes after the
    /// buffered events, and the caller should cancel the
    /// command on the executor (#547).
    ReceiverStalled,
}

/// Outcome of offering the final frame to the relay.
///
/// Every outcome that completes an admitted relay carries
/// `duration_ms`: the coordinator-measured runtime (#622),
/// from relay registration (immediately before dispatch) to
/// this final frame's receipt, taken before any wait for
/// relay queue space so client backpressure never inflates
/// it. It includes channel transit and executor scheduling;
/// it is not pure process spawn-to-reap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FinalOutcome {
    /// Final event queued and the entry removed.
    Queued {
        /// Whether received bytes match the final totals.
        complete: bool,
        /// Recorded stdout prefix from accepted chunks,
        /// capped at [`AUDIT_OUTPUT_CAP_BYTES`].
        recorded_stdout: Vec<u8>,
        /// Recorded stderr prefix, as stdout.
        recorded_stderr: Vec<u8>,
        /// Coordinator-measured runtime in milliseconds.
        duration_ms: u64,
    },
    /// No relay is registered for this command.
    UnknownCommand,
    /// The frame's authenticated instance (or the audit
    /// report's identity) is not the instance/session the
    /// relay was admitted for; dropped, no audit row, relay
    /// untouched (#542).
    WrongInstance,
    /// The relay consumer is gone; the entry is removed.
    ReceiverGone {
        /// Coordinator-measured runtime in milliseconds.
        duration_ms: u64,
    },
    /// The relay queue stayed full for
    /// [`RELAY_OFFER_DEADLINE`]; the entry is removed and
    /// its queue closes after the buffered events (#547).
    ReceiverStalled {
        /// Coordinator-measured runtime in milliseconds.
        duration_ms: u64,
    },
}

impl FinalOutcome {
    /// Coordinator-measured runtime for outcomes that
    /// completed an admitted relay; `None` when no relay
    /// completed, so no audit duration may be recorded.
    #[must_use]
    pub fn duration_ms(&self) -> Option<u64> {
        match self {
            Self::Queued { duration_ms, .. }
            | Self::ReceiverGone { duration_ms }
            | Self::ReceiverStalled { duration_ms } => Some(*duration_ms),
            Self::UnknownCommand | Self::WrongInstance => None,
        }
    }
}

/// Session a relay was admitted under, so revoking that
/// session can find and cancel its in-flight relays (#428).
#[derive(Clone, Debug)]
pub struct RelaySession {
    /// Approved-session identifier.
    pub jti: String,
    /// Executor machine the relay dispatched to.
    pub machine: String,
    /// Executor user the relay dispatched to.
    pub user: String,
}

/// Display metadata for one in-flight command, recorded at
/// registration so the next UI can show the command while
/// it runs (#624). `command` is the argv joined with
/// spaces and `elevated` is this command's
/// root-execution flag, both matching the audit entry the
/// command transitions into (#696, #807): the session
/// scope flag is deliberately not carried, so a plain
/// command in a sudo-capable session never displays as
/// sudo.
#[derive(Clone, Debug)]
pub struct RunningCommandInfo {
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Command as presented, argv joined with spaces.
    pub command: String,
    /// Exact argv as presented (#849), `None` when the
    /// presented argv was not a well-formed string array;
    /// matches what the audit entry carries on completion.
    pub argv: Option<Vec<String>>,
    /// Whether this command runs elevated as root.
    pub elevated: bool,
    /// Registration time, Unix seconds.
    pub started_at: i64,
}

/// One in-flight command as the next-UI running snapshot
/// serves it (#624): identity, display metadata, received
/// byte totals, and the capped recorded prefix per stream.
#[derive(Clone, Debug)]
pub struct RunningCommand {
    /// Coordinator command identifier, the same identifier
    /// the audit entry carries on completion.
    pub command_id: String,
    /// Approved-session identifier.
    pub jti: String,
    /// Executor machine the command dispatched to.
    pub machine: String,
    /// Executor user the command dispatched to.
    pub user: String,
    /// Display metadata recorded at registration.
    pub info: RunningCommandInfo,
    /// Stdout bytes received from the executor so far.
    pub stdout_bytes: u64,
    /// Recorded stdout prefix, capped at
    /// [`AUDIT_OUTPUT_CAP_BYTES`].
    pub recorded_stdout: Vec<u8>,
    /// Stderr bytes received from the executor so far.
    pub stderr_bytes: u64,
    /// Recorded stderr prefix, as stdout.
    pub recorded_stderr: Vec<u8>,
}

/// Recorded output for one relay, behind a briefly-held
/// synchronous mutex outside the async relay mutex so the
/// UI snapshot never waits on a chunk offer suspended on
/// a full relay queue (#624).
#[derive(Default)]
struct RecordedOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_bytes: u64,
    stderr_bytes: u64,
    last_output_notify: Option<Instant>,
}

struct PendingStream {
    receiver: StreamReceiver,
    sender: mpsc::Sender<StreamEvent>,
}

/// The cloned handles one offer works with: admission
/// session, registration stamp, recorded-output cell, and
/// the relay itself.
type EntryParts = (
    Option<RelaySession>,
    Instant,
    Arc<Mutex<RecordedOutput>>,
    Arc<tokio::sync::Mutex<PendingStream>>,
);

/// One registry entry: the relay queue plus the session it
/// was admitted under, kept outside the async mutex so
/// revocation can match it without waiting on a chunk offer.
struct StreamEntry {
    session: Option<RelaySession>,
    /// Registration stamp, immediately before dispatch, for
    /// the coordinator-measured audit duration (#622).
    started: Instant,
    info: Option<RunningCommandInfo>,
    recorded: Arc<Mutex<RecordedOutput>>,
    pending: Arc<tokio::sync::Mutex<PendingStream>>,
}

/// Relay queues by command identifier. Interior locking
/// keeps registration synchronous while offering a chunk may
/// suspend on a full queue without holding the registry.
#[derive(Default)]
pub struct PendingStreams {
    entries: Mutex<HashMap<String, StreamEntry>>,
    /// Next-UI invalidation hub bumped on running-list
    /// changes (#624); `None` in tests that do not watch
    /// the feed, where bumps are simply dropped.
    ui_events: Option<Arc<crate::ui_events::UiEvents>>,
    /// Commands whose relay was cancelled as stalled, so
    /// the relay task ending their client body can name
    /// `relay_stalled` instead of `session_revoked` (#547).
    /// Taken by that task on every exit path.
    stalled: Mutex<HashSet<String>>,
    /// Commands whose relay was cancelled because their
    /// executor instance disconnected and did not reconnect
    /// within the grace period, so the relay task ending
    /// their client body can name `executor_disconnected`
    /// instead of `session_revoked` (#599). Taken by that
    /// task on every exit path.
    disconnected: Mutex<HashSet<String>>,
}

impl PendingStreams {
    /// A registry whose running-list changes bump the
    /// next-UI invalidation feed (#624). Production wiring
    /// shares the one hub the feed serves.
    #[must_use]
    pub fn with_ui_events(ui_events: Arc<crate::ui_events::UiEvents>) -> Self {
        Self {
            ui_events: Some(ui_events),
            ..Self::default()
        }
    }

    /// Tell watching tabs the running list or its output
    /// changed. Never blocks: the broadcast send drops the
    /// event when no tab is connected, and a lagging tab
    /// resyncs from the snapshot.
    fn notify_running(&self) {
        if let Some(events) = &self.ui_events {
            events.bump(&[crate::ui_events::UiEventKind::Running]);
        }
    }

    /// Register a relay for `command_id` with the default
    /// queue capacity.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Duplicate`] when a relay is already
    /// registered for the command, [`RegisterError::Full`]
    /// at the live-relay cap.
    pub fn register(&self, command_id: &str) -> Result<mpsc::Receiver<StreamEvent>, RegisterError> {
        self.register_with_capacity(command_id, STREAM_RELAY_QUEUE_CAPACITY)
    }

    /// Register a relay admitted under an approved session,
    /// so session revocation can cancel it (#428).
    ///
    /// # Errors
    ///
    /// Same refusals as [`PendingStreams::register`].
    pub fn register_for_session(
        &self,
        command_id: &str,
        session: RelaySession,
        info: RunningCommandInfo,
    ) -> Result<mpsc::Receiver<StreamEvent>, RegisterError> {
        self.register_inner(
            command_id,
            STREAM_RELAY_QUEUE_CAPACITY,
            Some(session),
            Some(info),
        )
    }

    /// Register a relay with an explicit queue capacity.
    /// A capacity of zero is treated as one, matching the
    /// bounded-channel minimum.
    ///
    ///
    /// # Errors
    ///
    /// Same refusals as [`PendingStreams::register`].
    pub fn register_with_capacity(
        &self,
        command_id: &str,
        capacity: usize,
    ) -> Result<mpsc::Receiver<StreamEvent>, RegisterError> {
        self.register_inner(command_id, capacity, None, None)
    }

    fn register_inner(
        &self,
        command_id: &str,
        capacity: usize,
        session: Option<RelaySession>,
        info: Option<RunningCommandInfo>,
    ) -> Result<mpsc::Receiver<StreamEvent>, RegisterError> {
        let (sender, receiver) = mpsc::channel(capacity.max(1));
        let visible = info.is_some();
        let entry = StreamEntry {
            session,
            started: Instant::now(),
            info,
            recorded: Arc::new(Mutex::new(RecordedOutput::default())),
            pending: Arc::new(tokio::sync::Mutex::new(PendingStream {
                receiver: StreamReceiver::default(),
                sender,
            })),
        };
        let mut entries = crate::lock_unpoisoned(&self.entries);
        if entries.contains_key(command_id) {
            return Err(RegisterError::Duplicate);
        }
        if entries.len() >= MAX_PENDING_STREAMS {
            return Err(RegisterError::Full);
        }
        entries.insert(command_id.to_owned(), entry);
        drop(entries);
        if visible {
            self.notify_running();
        }
        Ok(receiver)
    }

    /// Every in-flight command with display metadata,
    /// oldest first, for the next-UI running snapshot
    /// (#624). Sessionless test relays carry no metadata
    /// and never appear. Reads only briefly-held
    /// synchronous locks, so a chunk offer suspended on a
    /// full relay queue cannot stall the snapshot.
    #[must_use]
    pub fn running_snapshot(&self) -> Vec<RunningCommand> {
        let entries = crate::lock_unpoisoned(&self.entries);
        let mut running: Vec<RunningCommand> = entries
            .iter()
            .filter_map(|(command_id, entry)| {
                let (session, info) = (entry.session.as_ref()?, entry.info.as_ref()?);
                let recorded = crate::lock_unpoisoned(&entry.recorded);
                Some(RunningCommand {
                    command_id: command_id.clone(),
                    jti: session.jti.clone(),
                    machine: session.machine.clone(),
                    user: session.user.clone(),
                    info: info.clone(),
                    stdout_bytes: recorded.stdout_bytes,
                    recorded_stdout: recorded.stdout.clone(),
                    stderr_bytes: recorded.stderr_bytes,
                    recorded_stderr: recorded.stderr.clone(),
                })
            })
            .collect();
        running.sort_by(|a, b| {
            a.info
                .started_at
                .cmp(&b.info.started_at)
                .then_with(|| a.command_id.cmp(&b.command_id))
        });
        running
    }

    /// Drop the relay for `command_id`, closing its event
    /// queue. Returns whether one existed. The consumer
    /// sees the queue end without a final event.
    ///
    pub fn cancel(&self, command_id: &str) -> bool {
        let removed = crate::lock_unpoisoned(&self.entries).remove(command_id);
        if removed.as_ref().is_some_and(|entry| entry.info.is_some()) {
            self.notify_running();
        }
        removed.is_some()
    }

    /// Drop every relay admitted under session `jti`,
    /// closing their event queues, and return each dropped
    /// relay's `(command_id, session)` so the caller can
    /// dispatch a cancel frame to its executor (#428).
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

    /// Whether `command_id`'s relay was cancelled as
    /// stalled, clearing the mark (#547). The relay task
    /// calls this when its event queue ends and again on
    /// exit, so marks never accumulate.
    pub fn take_stalled(&self, command_id: &str) -> bool {
        crate::lock_unpoisoned(&self.stalled).remove(command_id)
    }

    /// Drop every relay dispatched to executor instance
    /// `(machine, user)`, closing their event queues and
    /// marking each `executor_disconnected` for its relay
    /// task (#599). Called only after the instance's channel
    /// closed and no reconnect arrived within the grace
    /// period, so a transient channel drop still resumes
    /// (#68) while a dead executor fails its in-flight
    /// commands promptly instead of at the relay deadline.
    /// Returns the dropped command identifiers.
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
        let mut disconnected = crate::lock_unpoisoned(&self.disconnected);
        for id in &ids {
            entries.remove(id);
            disconnected.insert(id.clone());
        }
        drop(disconnected);
        drop(entries);
        if !ids.is_empty() {
            self.notify_running();
        }
        ids
    }

    /// Whether `command_id`'s relay was cancelled for
    /// executor disconnect, clearing the mark (#599).
    pub fn take_disconnected(&self, command_id: &str) -> bool {
        crate::lock_unpoisoned(&self.disconnected).remove(command_id)
    }

    fn mark_stalled(&self, command_id: &str) {
        crate::lock_unpoisoned(&self.stalled).insert(command_id.to_owned());
    }

    fn entry(&self, command_id: &str) -> Option<EntryParts> {
        crate::lock_unpoisoned(&self.entries)
            .get(command_id)
            .map(|entry| {
                (
                    entry.session.clone(),
                    entry.started,
                    Arc::clone(&entry.recorded),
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
    /// following; final-frame removals pass `false` because
    /// the channel handler bumps `audit` and `running`
    /// together once the audit row lands, so the card never
    /// flickers out before its audit entry appears (#624).
    fn remove_if_same(
        &self,
        command_id: &str,
        entry: &Arc<tokio::sync::Mutex<PendingStream>>,
        notify: bool,
    ) {
        let mut entries = crate::lock_unpoisoned(&self.entries);
        let removed = entries
            .get(command_id)
            .is_some_and(|current| Arc::ptr_eq(&current.pending, entry))
            .then(|| entries.remove(command_id))
            .flatten();
        drop(entries);
        if notify && removed.as_ref().is_some_and(|entry| entry.info.is_some()) {
            self.notify_running();
        }
    }

    /// Offer one chunk from the executor. Only the next
    /// expected chunk per stream is queued; queueing
    /// suspends while the bounded relay queue is full, and
    /// the receiver state advances only once queue space is
    /// reserved, so a consumer disappearing mid-wait does
    /// not acknowledge bytes nobody received.
    pub async fn offer_chunk(
        &self,
        source: &FrameSource,
        command_id: &str,
        chunk: StreamChunk,
    ) -> RelayOutcome {
        self.offer_chunk_with_deadline(source, command_id, chunk, RELAY_OFFER_DEADLINE)
            .await
    }

    async fn offer_chunk_with_deadline(
        &self,
        source: &FrameSource,
        command_id: &str,
        chunk: StreamChunk,
        deadline: Duration,
    ) -> RelayOutcome {
        let Some((session, _started, recorded, entry)) = self.entry(command_id) else {
            return RelayOutcome::UnknownCommand;
        };
        if !Self::source_admitted(session.as_ref(), source) {
            return RelayOutcome::WrongInstance;
        }
        let mut pending = entry.lock().await;
        let ack = pending.receiver.ack(chunk.stream);
        match pending.receiver.classify(&chunk) {
            ChunkOutcome::Duplicate => RelayOutcome::Duplicate { ack },
            ChunkOutcome::Gap { .. } => RelayOutcome::Gap { ack },
            ChunkOutcome::Malformed => RelayOutcome::Malformed { ack },
            ChunkOutcome::Accepted => {
                // Clone the sender so the permit does not borrow
                // `pending` while the receiver state advances.
                let sender = pending.sender.clone();
                let permit = match tokio::time::timeout(deadline, sender.reserve()).await {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        drop(pending);
                        self.remove_if_same(command_id, &entry, true);
                        return RelayOutcome::ReceiverGone;
                    }
                    Err(_elapsed) => {
                        drop(pending);
                        self.remove_if_same(command_id, &entry, true);
                        self.mark_stalled(command_id);
                        return RelayOutcome::ReceiverStalled;
                    }
                };
                let outcome = pending.receiver.accept(&chunk);
                debug_assert_eq!(outcome, ChunkOutcome::Accepted);
                // Record the capped prefix for coordinator
                // audit (#405) and the live UI view (#624)
                // from accepted chunks only, so duplicates
                // and gaps never double-record. The UI bump
                // is coalesced and non-blocking; the relay
                // never waits on a watching tab.
                let notify = {
                    let mut recorded = crate::lock_unpoisoned(&recorded);
                    match chunk.stream {
                        OutputStream::Stdout => {
                            recorded.stdout_bytes =
                                pending.receiver.next_offset(OutputStream::Stdout);
                        }
                        OutputStream::Stderr => {
                            recorded.stderr_bytes =
                                pending.receiver.next_offset(OutputStream::Stderr);
                        }
                    }
                    if let Ok(bytes) = chunk.data_bytes() {
                        let prefix = match chunk.stream {
                            OutputStream::Stdout => &mut recorded.stdout,
                            OutputStream::Stderr => &mut recorded.stderr,
                        };
                        let room = AUDIT_OUTPUT_CAP_BYTES.saturating_sub(prefix.len());
                        prefix.extend_from_slice(&bytes[..bytes.len().min(room)]);
                    }
                    let now = Instant::now();
                    let due = recorded
                        .last_output_notify
                        .is_none_or(|last| now.duration_since(last) >= OUTPUT_NOTIFY_INTERVAL);
                    if due {
                        recorded.last_output_notify = Some(now);
                    }
                    due
                };
                let ack = pending.receiver.ack(chunk.stream);
                permit.send(StreamEvent::Chunk(chunk));
                drop(pending);
                if notify {
                    self.notify_running();
                }
                RelayOutcome::Queued { ack }
            }
        }
    }

    /// Offer the final frame. The final event is queued
    /// after every accepted chunk and the entry is removed;
    /// queueing suspends while the relay queue is full.
    pub async fn offer_final(
        &self,
        source: &FrameSource,
        command_id: &str,
        stream_final: StreamFinal,
        audit: AuditReport,
    ) -> FinalOutcome {
        self.offer_final_with_deadline(
            source,
            command_id,
            stream_final,
            audit,
            RELAY_OFFER_DEADLINE,
        )
        .await
    }

    async fn offer_final_with_deadline(
        &self,
        source: &FrameSource,
        command_id: &str,
        stream_final: StreamFinal,
        audit: AuditReport,
        deadline: Duration,
    ) -> FinalOutcome {
        let Some((session, started, recorded, entry)) = self.entry(command_id) else {
            return FinalOutcome::UnknownCommand;
        };
        // The audit report must name the sending instance and,
        // for a session relay, the session it was admitted
        // under; anything else is a forged final (#542).
        let audit_admitted = audit.machine == source.machine
            && audit.user == source.user
            && session
                .as_ref()
                .is_none_or(|session| session.jti == audit.jti);
        if !Self::source_admitted(session.as_ref(), source) || !audit_admitted {
            return FinalOutcome::WrongInstance;
        }
        // Coordinator-measured runtime (#622): registration
        // (immediately before dispatch) to final receipt,
        // stamped before the queue-space wait below so a
        // stalled client cannot inflate the recorded time.
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let pending = entry.lock().await;
        let complete = pending.receiver.next_offset(OutputStream::Stdout)
            == stream_final.stdout_bytes
            && pending.receiver.next_offset(OutputStream::Stderr) == stream_final.stderr_bytes;
        let sender = pending.sender.clone();
        let permit = match tokio::time::timeout(deadline, sender.reserve()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                drop(pending);
                self.remove_if_same(command_id, &entry, false);
                return FinalOutcome::ReceiverGone { duration_ms };
            }
            Err(_elapsed) => {
                drop(pending);
                self.remove_if_same(command_id, &entry, false);
                self.mark_stalled(command_id);
                return FinalOutcome::ReceiverStalled { duration_ms };
            }
        };
        permit.send(StreamEvent::Final {
            stream_final,
            audit: Box::new(audit),
            complete,
        });
        let (recorded_stdout, recorded_stderr) = {
            let mut recorded = crate::lock_unpoisoned(&recorded);
            (
                std::mem::take(&mut recorded.stdout),
                std::mem::take(&mut recorded.stderr),
            )
        };
        drop(pending);
        self.remove_if_same(command_id, &entry, false);
        FinalOutcome::Queued {
            complete,
            recorded_stdout,
            recorded_stderr,
            duration_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::AuditReport;
    use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

    use crate::channel_registry::FrameSource;

    use super::{
        FinalOutcome, MAX_PENDING_STREAMS, PendingStreams, RegisterError, RelayOutcome,
        RelaySession, RunningCommandInfo, StreamEvent,
    };

    fn info() -> RunningCommandInfo {
        RunningCommandInfo {
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            argv: Some(vec!["true".to_owned()]),
            elevated: false,
            started_at: 0,
        }
    }

    fn source() -> FrameSource {
        FrameSource {
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

    fn audit() -> AuditReport {
        AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            argv: Some(vec!["true".to_owned()]),
            at: 0,
            rejection_reason: None,
        }
    }

    fn final_frame(stdout_bytes: u64, stderr_bytes: u64) -> StreamFinal {
        StreamFinal {
            exit_code: Some(0),
            timed_out: false,
            cancelled: false,
            signal: None,
            stdout_bytes,
            stderr_bytes,
            stdout_sha384_hex: "ab".to_owned(),
            stderr_sha384_hex: "cd".to_owned(),
        }
    }

    #[tokio::test]
    async fn chunks_dedup_gap_and_ack_per_stream() {
        let pending = PendingStreams::default();
        let mut events = pending.register("c1").unwrap();
        assert_eq!(pending.register("c1").err(), Some(RegisterError::Duplicate));

        let first = StreamChunk::new(OutputStream::Stdout, 0, b"hello");
        let RelayOutcome::Queued { ack } =
            pending.offer_chunk(&source(), "c1", first.clone()).await
        else {
            panic!("first chunk queued");
        };
        assert_eq!(ack.next_offset, 5);
        // Resend after reconnect: dropped, re-acknowledged.
        let RelayOutcome::Duplicate { ack } = pending.offer_chunk(&source(), "c1", first).await
        else {
            panic!("duplicate chunk");
        };
        assert_eq!(ack.next_offset, 5);
        let gap = StreamChunk::new(OutputStream::Stdout, 10, b"world");
        let RelayOutcome::Gap { ack } = pending.offer_chunk(&source(), "c1", gap).await else {
            panic!("gap chunk");
        };
        assert_eq!(ack.next_offset, 5);
        let overlap = StreamChunk::new(OutputStream::Stdout, 3, b"lo wo");
        assert!(matches!(
            pending.offer_chunk(&source(), "c1", overlap).await,
            RelayOutcome::Malformed { .. }
        ));
        // Stderr advances independently.
        let err = StreamChunk::new(OutputStream::Stderr, 0, b"e");
        assert!(matches!(
            pending.offer_chunk(&source(), "c1", err).await,
            RelayOutcome::Queued { .. }
        ));
        assert_eq!(
            pending
                .offer_chunk(
                    &source(),
                    "nope",
                    StreamChunk::new(OutputStream::Stdout, 0, b"x")
                )
                .await,
            RelayOutcome::UnknownCommand
        );

        // Only accepted chunks were queued, in arrival order.
        assert!(matches!(events.recv().await, Some(StreamEvent::Chunk(_))));
        assert!(matches!(events.recv().await, Some(StreamEvent::Chunk(_))));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn final_reports_completeness_and_removes_entry() {
        let pending = PendingStreams::default();
        let mut events = pending.register("c1").unwrap();
        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stdout, 0, b"hello"),
            )
            .await;
        let FinalOutcome::Queued {
            complete,
            recorded_stdout,
            recorded_stderr,
            duration_ms,
        } = pending
            .offer_final(&source(), "c1", final_frame(5, 0), audit())
            .await
        else {
            panic!("final queued");
        };
        assert!(complete);
        assert_eq!(recorded_stdout, b"hello".to_vec());
        assert_eq!(recorded_stderr, [] as [u8; 0]);
        assert!(duration_ms < 60_000, "duration {duration_ms}ms implausible");
        assert!(matches!(events.recv().await, Some(StreamEvent::Chunk(_))));
        let Some(StreamEvent::Final { complete, .. }) = events.recv().await else {
            panic!("final event");
        };
        assert!(complete);
        // Entry removed: a resent final is unknown, and the
        // queue closes after the final event.
        assert_eq!(
            pending
                .offer_final(&source(), "c1", final_frame(5, 0), audit())
                .await,
            FinalOutcome::UnknownCommand
        );
        assert!(events.recv().await.is_none());

        // Totals beyond received bytes declare the loss.
        let mut events = pending.register("c2").unwrap();
        pending
            .offer_chunk(
                &source(),
                "c2",
                StreamChunk::new(OutputStream::Stdout, 0, b"hi"),
            )
            .await;
        let FinalOutcome::Queued {
            complete,
            recorded_stdout,
            recorded_stderr,
            ..
        } = pending
            .offer_final(&source(), "c2", final_frame(9, 0), audit())
            .await
        else {
            panic!("final queued");
        };
        assert!(!complete);
        assert_eq!(recorded_stdout, b"hi".to_vec());
        assert_eq!(recorded_stderr, [] as [u8; 0]);
        events.recv().await;
        let Some(StreamEvent::Final { complete, .. }) = events.recv().await else {
            panic!("final event");
        };
        assert!(!complete);
    }

    #[tokio::test]
    async fn final_reports_coordinator_measured_duration() {
        // #622: duration is registration-to-final on the
        // coordinator, so time between registering the relay
        // (immediately before dispatch) and the final frame
        // arriving is what the audit records.
        let pending = PendingStreams::default();
        let _events = pending.register("c1").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        let outcome = pending
            .offer_final(&source(), "c1", final_frame(0, 0), audit())
            .await;
        let duration_ms = outcome.duration_ms().expect("duration measured");
        assert!(duration_ms >= 20, "duration {duration_ms}ms < sleep");
        assert!(duration_ms < 10_000, "duration {duration_ms}ms implausible");
        // No completed relay, no duration to record.
        assert_eq!(FinalOutcome::UnknownCommand.duration_ms(), None);
        assert_eq!(FinalOutcome::WrongInstance.duration_ms(), None);
    }

    #[tokio::test]
    async fn full_queue_suspends_until_drained() {
        let pending = std::sync::Arc::new(PendingStreams::default());
        let mut events = pending.register_with_capacity("c1", 1).unwrap();
        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stdout, 0, b"a"),
            )
            .await;
        // A duplicate is answered without queue space.
        assert!(matches!(
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 0, b"a")
                )
                .await,
            RelayOutcome::Duplicate { .. }
        ));
        let offering = {
            let pending = std::sync::Arc::clone(&pending);
            tokio::spawn(async move {
                pending
                    .offer_chunk(
                        &source(),
                        "c1",
                        StreamChunk::new(OutputStream::Stdout, 1, b"b"),
                    )
                    .await
            })
        };
        tokio::task::yield_now().await;
        assert!(!offering.is_finished());
        events.recv().await;
        assert!(matches!(
            offering.await.unwrap(),
            RelayOutcome::Queued { .. }
        ));
        let Some(StreamEvent::Chunk(chunk)) = events.recv().await else {
            panic!("second chunk");
        };
        assert_eq!(chunk.offset, 1);
    }

    #[tokio::test]
    async fn receiver_gone_and_cancel_close_the_relay() {
        let pending = PendingStreams::default();
        let events = pending.register("c1").unwrap();
        drop(events);
        assert_eq!(
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 0, b"x")
                )
                .await,
            RelayOutcome::ReceiverGone
        );
        // Entry removed with the gone receiver.
        assert_eq!(
            pending
                .offer_final(&source(), "c1", final_frame(0, 0), audit())
                .await,
            FinalOutcome::UnknownCommand
        );

        let mut events = pending.register("c2").unwrap();
        assert!(pending.cancel("c2"));
        assert!(!pending.cancel("c2"));
        assert!(events.recv().await.is_none());
    }

    #[tokio::test]
    async fn stalled_relay_is_cancelled_and_others_unaffected() {
        // #547: a non-reading client fills its relay queue;
        // the next offer must time out and cancel only that
        // relay instead of suspending the channel pump
        // behind it, while a concurrent command still relays.
        let pending = PendingStreams::default();
        let mut stalled_events = pending.register_with_capacity("c1", 1).unwrap();
        let mut other_events = pending.register("c2").unwrap();
        let short = std::time::Duration::from_millis(50);
        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stdout, 0, b"a"),
            )
            .await;
        assert_eq!(
            pending
                .offer_chunk_with_deadline(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 1, b"b"),
                    short,
                )
                .await,
            RelayOutcome::ReceiverStalled
        );
        assert!(pending.take_stalled("c1"));
        assert!(!pending.take_stalled("c1"));
        // Buffered events still drain, then the queue closes
        // so the client body ends instead of hanging.
        assert!(matches!(
            stalled_events.recv().await,
            Some(StreamEvent::Chunk(_))
        ));
        assert!(stalled_events.recv().await.is_none());
        // The entry is gone: later frames are unknown, never
        // acknowledged.
        assert_eq!(
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 1, b"b")
                )
                .await,
            RelayOutcome::UnknownCommand
        );
        // A concurrent command relays normally.
        assert!(matches!(
            pending
                .offer_chunk(
                    &source(),
                    "c2",
                    StreamChunk::new(OutputStream::Stdout, 0, b"x")
                )
                .await,
            RelayOutcome::Queued { .. }
        ));
        assert!(matches!(
            other_events.recv().await,
            Some(StreamEvent::Chunk(_))
        ));
        // A final offered to a full queue stalls the same way.
        let mut final_events = pending.register_with_capacity("c3", 1).unwrap();
        pending
            .offer_chunk(
                &source(),
                "c3",
                StreamChunk::new(OutputStream::Stdout, 0, b"a"),
            )
            .await;
        assert!(matches!(
            pending
                .offer_final_with_deadline(&source(), "c3", final_frame(1, 0), audit(), short)
                .await,
            FinalOutcome::ReceiverStalled { .. }
        ));
        assert!(matches!(
            final_events.recv().await,
            Some(StreamEvent::Chunk(_))
        ));
        assert!(final_events.recv().await.is_none());
    }

    #[tokio::test]
    async fn cancel_instance_drops_only_that_instances_relays() {
        // #599: executor disconnect past the reconnect grace
        // fails only that instance's in-flight relays, each
        // marked so its client body names
        // `executor_disconnected`.
        let pending = PendingStreams::default();
        let session = |machine: &str| RelaySession {
            jti: "j".to_owned(),
            machine: machine.to_owned(),
            user: "carol".to_owned(),
        };
        let mut dead = pending
            .register_for_session("c1", session("host-a"), info())
            .unwrap();
        let mut live = pending
            .register_for_session("c2", session("host-b"), info())
            .unwrap();
        assert_eq!(pending.cancel_instance("host-a", "carol"), vec!["c1"]);
        assert!(dead.recv().await.is_none());
        assert!(pending.take_disconnected("c1"));
        assert!(!pending.take_disconnected("c1"));
        assert!(!pending.take_disconnected("c2"));
        // The other instance's relay still completes.
        assert!(matches!(
            pending
                .offer_chunk(
                    &FrameSource {
                        machine: "host-b".to_owned(),
                        user: "carol".to_owned(),
                        generation: 1,
                    },
                    "c2",
                    StreamChunk::new(OutputStream::Stdout, 0, b"x"),
                )
                .await,
            RelayOutcome::Queued { .. }
        ));
        assert!(matches!(live.recv().await, Some(StreamEvent::Chunk(_))));
        // Cancelling again is a no-op.
        assert_eq!(
            pending.cancel_instance("host-a", "carol"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn registration_refuses_past_the_live_relay_cap() {
        let pending = PendingStreams::default();
        let mut held = Vec::new();
        for index in 0..MAX_PENDING_STREAMS {
            held.push(pending.register(&format!("c{index}")).unwrap());
        }
        assert_eq!(
            pending.register("one-too-many").err(),
            Some(RegisterError::Full)
        );
        // A duplicate at the cap still reports as duplicate,
        // and freeing one entry admits a new relay.
        assert_eq!(pending.register("c0").err(), Some(RegisterError::Duplicate));
        assert!(pending.cancel("c0"));
        held.push(pending.register("one-too-many").unwrap());
    }

    #[tokio::test]
    async fn running_snapshot_tracks_output_and_notifies_coalesced() {
        // #624: the registry is the UI's in-flight list.
        // Registration and the first chunk bump the running
        // invalidation; a burst inside the coalescing window
        // does not, and the snapshot still carries every
        // accepted byte up to the audit cap.
        let events = std::sync::Arc::new(crate::ui_events::UiEvents::new());
        let pending = PendingStreams::with_ui_events(std::sync::Arc::clone(&events));
        let mut relay = pending
            .register_for_session(
                "c1",
                RelaySession {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                RunningCommandInfo {
                    purpose: "Watch the fictional log.".to_owned(),
                    command: "tail -f fictional.log".to_owned(),
                    argv: Some(vec![
                        "tail".to_owned(),
                        "-f".to_owned(),
                        "fictional.log".to_owned(),
                    ]),
                    elevated: false,
                    started_at: 42,
                },
            )
            .unwrap();
        assert_eq!(events.revision(), 1, "registration bumps running");
        let running = pending.running_snapshot();
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].command_id, "c1");
        assert_eq!(running[0].info.started_at, 42);
        assert_eq!(running[0].stdout_bytes, 0);

        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stdout, 0, b"tick 1\n"),
            )
            .await;
        assert_eq!(events.revision(), 2, "first chunk bumps running");
        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stdout, 7, b"tick 2\n"),
            )
            .await;
        pending
            .offer_chunk(
                &source(),
                "c1",
                StreamChunk::new(OutputStream::Stderr, 0, b"warn\n"),
            )
            .await;
        assert_eq!(events.revision(), 2, "burst coalesces inside the window");
        let running = pending.running_snapshot();
        assert_eq!(running[0].stdout_bytes, 14);
        assert_eq!(running[0].recorded_stdout, b"tick 1\ntick 2\n");
        assert_eq!(running[0].stderr_bytes, 5);
        assert_eq!(running[0].recorded_stderr, b"warn\n");
        while relay.try_recv().is_ok() {}

        // Past the audit cap the prefix stops growing while
        // the received total keeps counting.
        let big = vec![b'x'; super::AUDIT_OUTPUT_CAP_BYTES + 10];
        // Offered in cap-sized pieces: one chunk past the raw
        // chunk cap is not constructible (#708).
        let mut offset = 14_u64;
        for piece in big.chunks(musecutor_protocol::chunking::CHUNK_RAW_BYTES) {
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, offset, piece),
                )
                .await;
            offset += u64::try_from(piece.len()).unwrap();
            while relay.try_recv().is_ok() {}
        }
        let running = pending.running_snapshot();
        assert_eq!(
            running[0].recorded_stdout.len(),
            super::AUDIT_OUTPUT_CAP_BYTES
        );
        assert_eq!(
            running[0].stdout_bytes,
            14 + u64::try_from(big.len()).unwrap()
        );
        while relay.try_recv().is_ok() {}

        assert!(pending.cancel("c1"));
        assert_eq!(events.revision(), 3, "removal bumps running");
        assert!(pending.running_snapshot().is_empty());
    }

    #[tokio::test]
    async fn cross_instance_frames_are_refused_and_relay_untouched() {
        // #542: a relay admitted for host-a/carol refuses
        // chunks and finals from another allowlisted instance,
        // and a final whose audit report names another
        // session; the legitimate instance still completes it.
        let pending = PendingStreams::default();
        let mut events = pending
            .register_for_session(
                "c1",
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
                .offer_chunk(
                    &intruder,
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 0, b"evil"),
                )
                .await,
            RelayOutcome::WrongInstance
        );
        assert_eq!(
            pending
                .offer_final(&intruder, "c1", final_frame(4, 0), audit())
                .await,
            FinalOutcome::WrongInstance
        );
        // Right instance, wrong session in the audit report.
        let mut forged = audit();
        forged.jti = "other-session".to_owned();
        assert_eq!(
            pending
                .offer_final(&source(), "c1", final_frame(0, 0), forged)
                .await,
            FinalOutcome::WrongInstance
        );
        assert!(events.try_recv().is_err());
        // The admitted instance completes normally afterwards.
        assert!(matches!(
            pending
                .offer_chunk(
                    &source(),
                    "c1",
                    StreamChunk::new(OutputStream::Stdout, 0, b"hello"),
                )
                .await,
            RelayOutcome::Queued { .. }
        ));
        assert!(matches!(
            pending
                .offer_final(&source(), "c1", final_frame(5, 0), audit())
                .await,
            FinalOutcome::Queued { complete: true, .. }
        ));
    }
}
