//! Live executor channel registry.
//!
//! One live connection per executor instance `(machine, user)`;
//! a reconnect supersedes only that instance's previous
//! connection, which is audit-logged by the caller.
//! Dispatch fails fast when the executor is offline: no stale
//! queued commands.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError};

use musecutor_protocol::channel::ChannelMessage;
use tokio::sync::Notify;

struct Connection {
    generation: u64,
    elevation_available: bool,
    protocol_version: u32,
    package_version: String,
    connected_at: i64,
    last_seen_at: i64,
    sender: SyncSender<ChannelMessage>,
    notify: Arc<Notify>,
    close: Arc<Notify>,
}

/// Authenticated source of an inbound channel frame: the
/// allowlisted `(machine, user)` instance the connection
/// proved in the handshake, plus its connection generation.
/// Relay registries check the identity against the session a
/// relay was admitted under (#542); the pump checks the
/// generation is still current, so a superseded connection
/// cannot inject frames even before its close signal lands.
/// Generation is a currency check, not a dispatch binding:
/// buffered chunks and finals legitimately resend from the
/// reconnected generation of the same instance (#181).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrameSource {
    /// Machine name of the sending instance.
    pub machine: String,
    /// User the sending instance executes as.
    pub user: String,
    /// Connection generation the frame arrived on.
    pub generation: u64,
}

/// One connected executor instance, for display.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectedExecutor {
    /// Machine name of the instance.
    pub machine: String,
    /// User the instance executes as.
    pub user: String,
    /// Whether the instance advertises a root helper.
    pub elevation_available: bool,
    /// Wire protocol version the instance announced (#539).
    pub protocol_version: u32,
    /// Package version the instance announced (#539).
    pub package_version: String,
    /// When this connection registered, Unix seconds.
    pub connected_at: i64,
    /// When a frame was last received on this connection,
    /// Unix seconds; registration counts as seen.
    pub last_seen_at: i64,
}

/// Cap on messages queued for one executor instance in the
/// dispatch channel, and separately in the pump's outbound
/// priority backlog (#707): a stalled executor accumulates at
/// most twice this many messages, and dispatch past the cap
/// refuses `dispatch_queue_full` instead of growing without
/// bound. Relay registries cap at 64 streams plus 64
/// transfers, so 256 leaves room for every admitted relay's
/// start plus control frames. A queued binary upload piece
/// holds at most a 65,519-byte plaintext (#830), so a
/// backlog of pieces alone buffers at most about 32 MiB
/// across both queues (512 messages).
pub const DISPATCH_QUEUE_CAP: usize = 256;

/// Why dispatching a frame to an executor instance failed.
#[derive(Debug)]
pub enum DispatchError {
    /// No matching instance is connected, or its channel is
    /// closed. Carries the message back.
    Offline(Box<ChannelMessage>),
    /// The instance's bounded dispatch queue is full (#707).
    /// Carries the message back.
    QueueFull(Box<ChannelMessage>),
}

/// Connected executors by `(machine, user)` identity.
#[derive(Default)]
pub struct ChannelRegistry {
    connections: HashMap<(String, String), Connection>,
    /// Generation whose disconnect started the instance's
    /// current absence (#607). The reconnect-grace timer for a
    /// disconnect may fail the instance's relays only while
    /// this still names its own generation: a reconnect clears
    /// it, and a later disconnect replaces it with the newer
    /// generation, so a recovered drop's timer can never
    /// truncate a later absence's resume window.
    absent_since_generation: HashMap<(String, String), u64>,
    next_generation: u64,
}

impl ChannelRegistry {
    /// Register a connection. Returns the new generation, this
    /// connection's close signal (the caller's frame pump waits
    /// on it and exits when signalled), and the superseded
    /// connection's close signal if this instance was already
    /// connected: the caller signals it so the superseded pump
    /// terminates actively instead of lingering as a zombie
    /// that can still inject frames (#542). The caller keeps a
    /// clone of `notify` and waits on it in its frame pump;
    /// [`Self::dispatch`] signals it after queueing a frame, so
    /// the pump needs no polling timeout.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        machine: &str,
        user: &str,
        elevation_available: bool,
        protocol_version: u32,
        package_version: &str,
        now: i64,
        sender: SyncSender<ChannelMessage>,
        notify: Arc<Notify>,
    ) -> (u64, Arc<Notify>, Option<Arc<Notify>>) {
        self.next_generation += 1;
        let generation = self.next_generation;
        // A live connection ends any absence: grace timers
        // from earlier disconnects are stale from here (#607).
        self.absent_since_generation
            .remove(&(machine.to_owned(), user.to_owned()));
        let close = Arc::new(Notify::new());
        let previous = self
            .connections
            .insert(
                (machine.to_owned(), user.to_owned()),
                Connection {
                    generation,
                    elevation_available,
                    protocol_version,
                    package_version: package_version.to_owned(),
                    connected_at: now,
                    last_seen_at: now,
                    sender,
                    notify,
                    close: Arc::clone(&close),
                },
            )
            .map(|connection| connection.close);
        (generation, close, previous)
    }

    /// Whether `generation` is still the live connection for
    /// the instance. Frames from a superseded generation are
    /// refused even if its pump has not exited yet (#542).
    #[must_use]
    pub fn is_current(&self, machine: &str, user: &str, generation: u64) -> bool {
        self.connections
            .get(&(machine.to_owned(), user.to_owned()))
            .is_some_and(|connection| connection.generation == generation)
    }

    /// Remove a connection only if it is still the current one
    /// for the instance. Returns whether it was removed. A
    /// removal records `generation` as the disconnect that
    /// started the absence, tagging the caller's grace timer
    /// (#607).
    pub fn unregister(&mut self, machine: &str, user: &str, generation: u64) -> bool {
        let key = (machine.to_owned(), user.to_owned());
        let current = self
            .connections
            .get(&key)
            .is_some_and(|connection| connection.generation == generation);
        if current {
            self.connections.remove(&key);
            self.absent_since_generation.insert(key, generation);
        }
        current
    }

    /// Whether the instance's current absence is still the one
    /// `generation`'s disconnect started: no reconnect since,
    /// and no later disconnect replaced it (#607). The grace
    /// timer for that disconnect fails relays only then.
    #[must_use]
    pub fn absence_started_by(&self, machine: &str, user: &str, generation: u64) -> bool {
        let key = (machine.to_owned(), user.to_owned());
        !self.connections.contains_key(&key)
            && self.absent_since_generation.get(&key) == Some(&generation)
    }

    /// Send a message to a connected executor instance: a
    /// JSON frame or a binary upload piece (#830). Fails fast
    /// when no matching instance is connected: no stale queue.
    /// The queue is bounded ([`DISPATCH_QUEUE_CAP`], #707):
    /// dispatch never blocks and never grows it past the cap.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError::Offline`] when the instance is
    /// not connected or its channel is closed, and
    /// [`DispatchError::QueueFull`] when its dispatch queue is
    /// at the cap; both carry the message back.
    pub fn dispatch(
        &self,
        machine: &str,
        user: &str,
        message: impl Into<ChannelMessage>,
    ) -> Result<(), DispatchError> {
        let message = message.into();
        match self.connections.get(&(machine.to_owned(), user.to_owned())) {
            Some(connection) => {
                connection
                    .sender
                    .try_send(message)
                    .map_err(|err| match err {
                        TrySendError::Full(message) => DispatchError::QueueFull(Box::new(message)),
                        TrySendError::Disconnected(message) => {
                            DispatchError::Offline(Box::new(message))
                        }
                    })?;
                // Wake the frame pump. `notify_one` stores a
                // permit when the pump is not waiting yet, so a
                // dispatch racing the pump's drain is not lost;
                // several dispatches coalesce into one wakeup
                // and the pump drains the whole queue.
                connection.notify.notify_one();
                Ok(())
            }
            None => Err(DispatchError::Offline(Box::new(message))),
        }
    }

    /// Record a received frame on the current connection,
    /// advancing its last-seen time. Stale generations and
    /// unknown instances are ignored.
    pub fn touch(&mut self, machine: &str, user: &str, generation: u64, now: i64) {
        if let Some(connection) = self
            .connections
            .get_mut(&(machine.to_owned(), user.to_owned()))
            && connection.generation == generation
        {
            connection.last_seen_at = now;
        }
    }

    /// Snapshot of connected instances, sorted by machine
    /// then user for stable display.
    #[must_use]
    pub fn connected(&self) -> Vec<ConnectedExecutor> {
        let mut executors: Vec<ConnectedExecutor> = self
            .connections
            .iter()
            .map(|((machine, user), connection)| ConnectedExecutor {
                machine: machine.clone(),
                user: user.clone(),
                elevation_available: connection.elevation_available,
                protocol_version: connection.protocol_version,
                package_version: connection.package_version.clone(),
                connected_at: connection.connected_at,
                last_seen_at: connection.last_seen_at,
            })
            .collect();
        executors.sort_by(|a, b| (&a.machine, &a.user).cmp(&(&b.machine, &b.user)));
        executors
    }

    /// Whether an instance currently has a live connection.
    #[must_use]
    pub fn is_connected(&self, machine: &str, user: &str) -> bool {
        self.connections
            .contains_key(&(machine.to_owned(), user.to_owned()))
    }

    /// Whether the connected instance advertises a root helper.
    /// Offline instances advertise nothing.
    #[must_use]
    pub fn elevation_available(&self, machine: &str, user: &str) -> bool {
        self.connections
            .get(&(machine.to_owned(), user.to_owned()))
            .is_some_and(|connection| connection.elevation_available)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, mpsc};

    use musecutor_protocol::channel::{ChannelFrame, ChannelMessage};
    use tokio::sync::Notify;

    use super::ChannelRegistry;

    #[test]
    fn register_supersede_dispatch_unregister() {
        let mut registry = ChannelRegistry::default();
        let (tx1, rx1) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        let (gen1, _close1, previous) = registry.register(
            "host-a",
            "alice",
            true,
            1,
            "0.1.0",
            100,
            tx1,
            Arc::new(Notify::new()),
        );
        assert!(previous.is_none());
        assert!(registry.is_connected("host-a", "alice"));
        registry
            .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 1 })
            .unwrap();
        assert!(matches!(
            rx1.recv().unwrap(),
            ChannelMessage::Json(frame)
                if matches!(*frame, ChannelFrame::Ping { .. })
        ));

        let (tx2, _rx2) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        let (gen2, _close2, previous) = registry.register(
            "host-a",
            "alice",
            false,
            1,
            "0.1.0",
            100,
            tx2,
            Arc::new(Notify::new()),
        );
        assert!(previous.is_some());
        // Stale unregister must not remove the new connection.
        assert!(!registry.unregister("host-a", "alice", gen1));
        assert!(registry.is_connected("host-a", "alice"));
        assert!(registry.unregister("host-a", "alice", gen2));
        assert!(!registry.is_connected("host-a", "alice"));
        assert!(
            registry
                .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 2 })
                .is_err()
        );
    }

    #[test]
    fn instances_on_one_machine_are_distinct() {
        let mut registry = ChannelRegistry::default();
        let (tx_alice, rx_alice) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        let (tx_bob, _rx_bob) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        registry.register(
            "host-a",
            "alice",
            true,
            1,
            "0.1.0",
            100,
            tx_alice,
            Arc::new(Notify::new()),
        );
        // Bob connecting does not supersede alice.
        let (_, _close, previous) = registry.register(
            "host-a",
            "bob",
            false,
            1,
            "0.1.0",
            100,
            tx_bob,
            Arc::new(Notify::new()),
        );
        assert!(previous.is_none());
        assert!(registry.is_connected("host-a", "alice"));
        assert!(registry.elevation_available("host-a", "alice"));
        assert!(!registry.elevation_available("host-a", "bob"));
        assert!(!registry.elevation_available("host-a", "carol"));
        registry
            .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 3 })
            .unwrap();
        assert!(matches!(
            rx_alice.recv().unwrap(),
            ChannelMessage::Json(frame)
                if matches!(*frame, ChannelFrame::Ping { .. })
        ));
        // No instance for carol: dispatch fails fast.
        assert!(
            registry
                .dispatch("host-a", "carol", ChannelFrame::Ping { sequence: 4 })
                .is_err()
        );
    }

    #[tokio::test]
    async fn dispatch_notifies_only_the_current_connection() {
        let mut registry = ChannelRegistry::default();
        let (tx1, _rx1) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        let notify1 = Arc::new(Notify::new());
        registry.register(
            "host-a",
            "alice",
            true,
            1,
            "0.1.0",
            100,
            tx1,
            Arc::clone(&notify1),
        );

        // No dispatch yet: no permit, the pump would wait.
        let waiting = notify1.notified();
        tokio::pin!(waiting);
        assert!(!waiting.as_mut().enable());
        // Dispatch wakes the already-waiting pump.
        registry
            .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 1 })
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
            .await
            .unwrap();
        // Dispatch before the pump waits stores a permit, so
        // the next wait completes immediately instead of
        // sleeping until some later frame.
        registry
            .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 2 })
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), notify1.notified())
            .await
            .unwrap();

        // After supersede, dispatch wakes the new connection's
        // pump, not the superseded one.
        let (tx2, _rx2) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        let notify2 = Arc::new(Notify::new());
        let (gen2, _close2, previous) = registry.register(
            "host-a",
            "alice",
            true,
            1,
            "0.1.0",
            100,
            tx2,
            Arc::clone(&notify2),
        );
        assert!(previous.is_some());
        registry
            .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 3 })
            .unwrap();
        let superseded = notify1.notified();
        tokio::pin!(superseded);
        assert!(!superseded.as_mut().enable());
        tokio::time::timeout(std::time::Duration::from_secs(1), notify2.notified())
            .await
            .unwrap();

        // A failed dispatch (offline) signals nothing.
        assert!(registry.unregister("host-a", "alice", gen2));
        assert!(
            registry
                .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 4 })
                .is_err()
        );
        let offline = notify2.notified();
        tokio::pin!(offline);
        assert!(!offline.as_mut().enable());
    }
    #[test]
    fn connected_snapshot_tracks_since_and_last_seen() {
        let mut registry = ChannelRegistry::default();
        assert_eq!(registry.connected().len(), 0);
        let (tx_bob, _rx_bob) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        registry.register(
            "host-b",
            "bob",
            false,
            1,
            "0.1.0",
            200,
            tx_bob,
            Arc::new(Notify::new()),
        );
        let (tx_alice, _rx_alice) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        let (generation, _close, _) = registry.register(
            "host-a",
            "alice",
            true,
            1,
            "0.1.0",
            100,
            tx_alice,
            Arc::new(Notify::new()),
        );
        // Sorted by machine then user; registration counts as seen.
        let snapshot = registry.connected();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].machine, "host-a");
        assert_eq!(snapshot[0].connected_at, 100);
        assert_eq!(snapshot[0].last_seen_at, 100);
        assert!(snapshot[0].elevation_available);
        assert_eq!(snapshot[0].protocol_version, 1);
        assert_eq!(snapshot[0].package_version, "0.1.0");
        assert_eq!(snapshot[1].machine, "host-b");
        // Received frames advance last-seen only for the
        // current generation.
        registry.touch("host-a", "alice", generation + 99, 300);
        assert_eq!(registry.connected()[0].last_seen_at, 100);
        registry.touch("host-a", "alice", generation, 300);
        let snapshot = registry.connected();
        assert_eq!(snapshot[0].connected_at, 100);
        assert_eq!(snapshot[0].last_seen_at, 300);
        // Unregister removes the instance from the snapshot.
        assert!(registry.unregister("host-a", "alice", generation));
        assert_eq!(registry.connected().len(), 1);
    }

    #[tokio::test]
    async fn supersede_signals_close_and_stale_generation_is_not_current() {
        // #542: the superseded connection's pump is actively
        // terminated via its close signal, and its generation
        // stops being current immediately.
        let mut registry = ChannelRegistry::default();
        let (tx1, _rx1) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        let (gen1, close1, previous) = registry.register(
            "host-a",
            "alice",
            true,
            1,
            "0.1.0",
            100,
            tx1,
            Arc::new(Notify::new()),
        );
        assert!(previous.is_none());
        assert!(registry.is_current("host-a", "alice", gen1));

        let (tx2, _rx2) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
        let (gen2, _close2, previous) = registry.register(
            "host-a",
            "alice",
            true,
            1,
            "0.1.0",
            100,
            tx2,
            Arc::new(Notify::new()),
        );
        let superseded_close = previous.expect("superseded close signal");
        assert!(!registry.is_current("host-a", "alice", gen1));
        assert!(registry.is_current("host-a", "alice", gen2));
        // The caller signals the superseded close; the old
        // pump's wait completes even though it starts waiting
        // after the signal (stored permit).
        superseded_close.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(1), close1.notified())
            .await
            .unwrap();
    }

    #[test]
    fn absence_is_tagged_by_disconnect_generation() {
        // #607: a recovered drop's grace timer must not fire
        // during a later absence. The absence is tagged with
        // the generation whose disconnect started it; a
        // reconnect clears the tag and a later disconnect
        // replaces it.
        let mut registry = ChannelRegistry::default();
        let register = |registry: &mut ChannelRegistry| {
            let (tx, _rx) = mpsc::sync_channel(super::DISPATCH_QUEUE_CAP);
            registry
                .register(
                    "host-a",
                    "alice",
                    true,
                    1,
                    "0.1.0",
                    100,
                    tx,
                    Arc::new(Notify::new()),
                )
                .0
        };
        let gen1 = register(&mut registry);
        assert!(!registry.absence_started_by("host-a", "alice", gen1));
        // First drop: absence belongs to gen1's timer.
        assert!(registry.unregister("host-a", "alice", gen1));
        assert!(registry.absence_started_by("host-a", "alice", gen1));
        // Reconnect inside the grace clears the tag: gen1's
        // timer is stale even though it has not fired yet.
        let gen2 = register(&mut registry);
        assert!(!registry.absence_started_by("host-a", "alice", gen1));
        assert!(!registry.absence_started_by("host-a", "alice", gen2));
        // Second disconnect: only gen2's timer may fail relays;
        // gen1's timer firing now must be a no-op.
        assert!(registry.unregister("host-a", "alice", gen2));
        assert!(!registry.absence_started_by("host-a", "alice", gen1));
        assert!(registry.absence_started_by("host-a", "alice", gen2));
        // A superseded generation's late unregister changes
        // nothing.
        let gen3 = register(&mut registry);
        assert!(!registry.unregister("host-a", "alice", gen2));
        assert!(!registry.absence_started_by("host-a", "alice", gen2));
        assert!(registry.unregister("host-a", "alice", gen3));
        assert!(registry.absence_started_by("host-a", "alice", gen3));
    }

    #[test]
    fn dispatch_queue_is_bounded_and_refuses_full() {
        // #707: filling the bounded dispatch queue refuses the
        // next frame as QueueFull, distinct from Offline, and
        // draining frees space again.
        let mut registry = ChannelRegistry::default();
        let (tx, rx) = mpsc::sync_channel(2);
        registry.register(
            "host-a",
            "alice",
            false,
            1,
            "test",
            100,
            tx,
            Arc::new(Notify::new()),
        );
        for sequence in 1..=2 {
            registry
                .dispatch("host-a", "alice", ChannelFrame::Ping { sequence })
                .unwrap();
        }
        assert!(matches!(
            registry.dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 3 }),
            Err(super::DispatchError::QueueFull(_))
        ));
        assert!(matches!(
            registry.dispatch("host-a", "carol", ChannelFrame::Ping { sequence: 4 }),
            Err(super::DispatchError::Offline(_))
        ));
        assert!(rx.try_recv().is_ok());
        registry
            .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 5 })
            .unwrap();
    }
}
