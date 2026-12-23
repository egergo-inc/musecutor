//! Live executor channel registry.
//!
//! One live connection per machine; a reconnect supersedes the
//! previous connection, which is audit-logged by the caller.
//! Dispatch fails fast when the executor is offline: no stale
//! queued commands.

use std::collections::HashMap;
use std::sync::mpsc::Sender;

use musecutor_protocol::channel::ChannelFrame;

/// Connected executors by machine name.
#[derive(Default)]
pub struct ChannelRegistry {
    connections: HashMap<String, (u64, Sender<ChannelFrame>)>,
    next_generation: u64,
}

impl ChannelRegistry {
    /// Register a connection, returning the superseded sender if
    /// this machine was already connected.
    pub fn register(
        &mut self,
        machine: &str,
        sender: Sender<ChannelFrame>,
    ) -> (u64, Option<Sender<ChannelFrame>>) {
        self.next_generation += 1;
        let generation = self.next_generation;
        let previous = self
            .connections
            .insert(machine.to_owned(), (generation, sender))
            .map(|(_, sender)| sender);
        (generation, previous)
    }

    /// Remove a connection only if it is still the current one
    /// for the machine. Returns whether it was removed.
    pub fn unregister(&mut self, machine: &str, generation: u64) -> bool {
        let current = self
            .connections
            .get(machine)
            .is_some_and(|(existing, _)| *existing == generation);
        if current {
            self.connections.remove(machine);
        }
        current
    }

    /// Send a frame to a connected executor. Fails fast offline.
    ///
    /// # Errors
    ///
    /// Returns the frame back when the machine is not connected
    /// or its channel is closed.
    pub fn dispatch(&self, machine: &str, frame: ChannelFrame) -> Result<(), Box<ChannelFrame>> {
        match self.connections.get(machine) {
            Some((_, sender)) => sender.send(frame).map_err(|err| Box::new(err.0)),
            None => Err(Box::new(frame)),
        }
    }

    /// Whether a machine currently has a live connection.
    #[must_use]
    pub fn is_connected(&self, machine: &str) -> bool {
        self.connections.contains_key(machine)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use musecutor_protocol::channel::ChannelFrame;

    use super::ChannelRegistry;

    #[test]
    fn register_supersede_dispatch_unregister() {
        let mut registry = ChannelRegistry::default();
        let (tx1, rx1) = mpsc::channel();
        let (gen1, previous) = registry.register("host-a", tx1);
        assert!(previous.is_none());
        assert!(registry.is_connected("host-a"));
        registry
            .dispatch("host-a", ChannelFrame::Ping { sequence: 1 })
            .unwrap();
        assert!(matches!(rx1.recv().unwrap(), ChannelFrame::Ping { .. }));

        let (tx2, _rx2) = mpsc::channel();
        let (gen2, previous) = registry.register("host-a", tx2);
        assert!(previous.is_some());
        // Stale unregister must not remove the new connection.
        assert!(!registry.unregister("host-a", gen1));
        assert!(registry.is_connected("host-a"));
        assert!(registry.unregister("host-a", gen2));
        assert!(!registry.is_connected("host-a"));
        assert!(
            registry
                .dispatch("host-a", ChannelFrame::Ping { sequence: 2 })
                .is_err()
        );
    }
}
