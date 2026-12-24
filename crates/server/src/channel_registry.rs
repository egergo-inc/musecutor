//! Live executor channel registry.
//!
//! One live connection per executor instance `(machine, user)`;
//! a reconnect supersedes only that instance's previous
//! connection, which is audit-logged by the caller.
//! Dispatch fails fast when the executor is offline: no stale
//! queued commands.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::Sender;

use musecutor_protocol::channel::ChannelFrame;
use tokio::sync::Notify;

struct Connection {
    generation: u64,
    elevation_available: bool,
    sender: Sender<ChannelFrame>,
    notify: Arc<Notify>,
}

/// Connected executors by `(machine, user)` identity.
#[derive(Default)]
pub struct ChannelRegistry {
    connections: HashMap<(String, String), Connection>,
    next_generation: u64,
}

impl ChannelRegistry {
    /// Register a connection, returning the superseded sender if
    /// this instance was already connected. The caller keeps a
    /// clone of `notify` and waits on it in its frame pump;
    /// [`Self::dispatch`] signals it after queueing a frame, so
    /// the pump needs no polling timeout.
    pub fn register(
        &mut self,
        machine: &str,
        user: &str,
        elevation_available: bool,
        sender: Sender<ChannelFrame>,
        notify: Arc<Notify>,
    ) -> (u64, Option<Sender<ChannelFrame>>) {
        self.next_generation += 1;
        let generation = self.next_generation;
        let previous = self
            .connections
            .insert(
                (machine.to_owned(), user.to_owned()),
                Connection {
                    generation,
                    elevation_available,
                    sender,
                    notify,
                },
            )
            .map(|connection| connection.sender);
        (generation, previous)
    }

    /// Remove a connection only if it is still the current one
    /// for the instance. Returns whether it was removed.
    pub fn unregister(&mut self, machine: &str, user: &str, generation: u64) -> bool {
        let key = (machine.to_owned(), user.to_owned());
        let current = self
            .connections
            .get(&key)
            .is_some_and(|connection| connection.generation == generation);
        if current {
            self.connections.remove(&key);
        }
        current
    }

    /// Send a frame to a connected executor instance. Fails fast
    /// when no matching instance is connected: no stale queue.
    ///
    /// # Errors
    ///
    /// Returns the frame back when the instance is not connected
    /// or its channel is closed.
    pub fn dispatch(
        &self,
        machine: &str,
        user: &str,
        frame: ChannelFrame,
    ) -> Result<(), Box<ChannelFrame>> {
        match self.connections.get(&(machine.to_owned(), user.to_owned())) {
            Some(connection) => {
                connection
                    .sender
                    .send(frame)
                    .map_err(|err| Box::new(err.0))?;
                // Wake the frame pump. `notify_one` stores a
                // permit when the pump is not waiting yet, so a
                // dispatch racing the pump's drain is not lost;
                // several dispatches coalesce into one wakeup
                // and the pump drains the whole queue.
                connection.notify.notify_one();
                Ok(())
            }
            None => Err(Box::new(frame)),
        }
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

    use musecutor_protocol::channel::ChannelFrame;
    use tokio::sync::Notify;

    use super::ChannelRegistry;

    #[test]
    fn register_supersede_dispatch_unregister() {
        let mut registry = ChannelRegistry::default();
        let (tx1, rx1) = mpsc::channel();
        let (gen1, previous) =
            registry.register("host-a", "alice", true, tx1, Arc::new(Notify::new()));
        assert!(previous.is_none());
        assert!(registry.is_connected("host-a", "alice"));
        registry
            .dispatch("host-a", "alice", ChannelFrame::Ping { sequence: 1 })
            .unwrap();
        assert!(matches!(rx1.recv().unwrap(), ChannelFrame::Ping { .. }));

        let (tx2, _rx2) = mpsc::channel();
        let (gen2, previous) =
            registry.register("host-a", "alice", false, tx2, Arc::new(Notify::new()));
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
        let (tx_alice, rx_alice) = mpsc::channel();
        let (tx_bob, _rx_bob) = mpsc::channel();
        registry.register("host-a", "alice", true, tx_alice, Arc::new(Notify::new()));
        // Bob connecting does not supersede alice.
        let (_, previous) =
            registry.register("host-a", "bob", false, tx_bob, Arc::new(Notify::new()));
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
            ChannelFrame::Ping { .. }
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
        let (tx1, _rx1) = mpsc::channel();
        let notify1 = Arc::new(Notify::new());
        registry.register("host-a", "alice", true, tx1, Arc::clone(&notify1));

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
        let (tx2, _rx2) = mpsc::channel();
        let notify2 = Arc::new(Notify::new());
        let (gen2, previous) =
            registry.register("host-a", "alice", true, tx2, Arc::clone(&notify2));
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
}
