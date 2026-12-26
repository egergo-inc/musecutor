//! Executor static-key allowlist for the Noise channel.
//!
//! The coordinator maps executor identity `(machine, user)` to
//! pinned X25519 static public keys. Rotation is add-new,
//! overlap, remove-old, so an instance may list several keys;
//! revocation deletes them, per instance.

use std::collections::HashMap;

/// Executor identity `(machine, user)` to pinned static keys.
#[derive(Clone, Debug, Default)]
pub struct ExecutorAllowlist {
    keys: HashMap<(String, String), Vec<[u8; 32]>>,
}

impl ExecutorAllowlist {
    /// Parse `machine/user=hexkey,hexkey;machine2/user2=hexkey`.
    /// Keys are 64 hex characters (32 bytes).
    ///
    /// # Errors
    ///
    /// Returns the offending entry on malformed input.
    pub fn parse(config: &str) -> Result<Self, String> {
        let mut keys: HashMap<(String, String), Vec<[u8; 32]>> = HashMap::new();
        for entry in config.split(';').filter(|e| !e.trim().is_empty()) {
            let (identity, list) = entry
                .split_once('=')
                .ok_or_else(|| entry.trim().to_owned())?;
            let (machine, user) = identity
                .trim()
                .split_once('/')
                .ok_or_else(|| entry.trim().to_owned())?;
            let (machine, user) = (machine.trim(), user.trim());
            if machine.is_empty() || user.is_empty() || user.contains('/') {
                return Err(entry.trim().to_owned());
            }
            // Fail closed on an entry naming no key at all:
            // silently dropping it would start the coordinator
            // with an instance the operator believes is pinned
            // but that can never connect, hiding the typo.
            let mut entry_keys: Vec<[u8; 32]> = Vec::new();
            for hex in list.split(',').filter(|h| !h.trim().is_empty()) {
                let key = parse_hex_key(hex.trim()).ok_or_else(|| hex.trim().to_owned())?;
                // A low-order pin authenticates nobody: anyone
                // can complete the XK handshake against it
                // without a private key (#544). Refuse at
                // startup instead of pinning a placeholder.
                if crate::noise_channel::is_low_order_x25519(&key) {
                    return Err(hex.trim().to_owned());
                }
                // One static key names one instance. The same
                // key pinned twice for this instance is a
                // config typo, and the same key pinned for a
                // second instance would let that instance's
                // executor authenticate as either identity,
                // breaking per-instance separation; both fail
                // startup instead of being silently accepted.
                // Distinct keys for one instance stay allowed:
                // that is rotation overlap.
                let pinned_elsewhere = keys.iter().any(|(identity, pinned)| {
                    pinned.contains(&key) && identity != &(machine.to_owned(), user.to_owned())
                });
                if entry_keys.contains(&key)
                    || keys
                        .get(&(machine.to_owned(), user.to_owned()))
                        .is_some_and(|pinned| pinned.contains(&key))
                    || pinned_elsewhere
                {
                    return Err(entry.trim().to_owned());
                }
                entry_keys.push(key);
            }
            if entry_keys.is_empty() {
                return Err(entry.trim().to_owned());
            }
            keys.entry((machine.to_owned(), user.to_owned()))
                .or_default()
                .extend(entry_keys);
        }
        Ok(Self { keys })
    }

    /// Whether `key` is pinned for the `(machine, user)` instance.
    #[must_use]
    pub fn allows(&self, machine: &str, user: &str, key: &[u8; 32]) -> bool {
        self.keys
            .get(&(machine.to_owned(), user.to_owned()))
            .is_some_and(|list| list.iter().any(|pinned| pinned == key))
    }

    /// Instances with at least one pinned key.
    #[must_use]
    pub fn instances(&self) -> Vec<(&str, &str)> {
        self.keys
            .keys()
            .map(|(machine, user)| (machine.as_str(), user.as_str()))
            .collect()
    }
}

fn parse_hex_key(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut key = [0_u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::ExecutorAllowlist;

    #[test]
    fn parse_and_check() {
        let key = "ab".repeat(32);
        let other = "cd".repeat(32);
        let bob_key = "ef".repeat(32);
        let host_b_key = "12".repeat(32);
        let list = ExecutorAllowlist::parse(&format!(
            "host-a/alice={key},{other};host-a/bob={bob_key};host-b/alice={host_b_key}"
        ))
        .unwrap();
        assert!(list.allows("host-a", "alice", &[0xab; 32]));
        assert!(list.allows("host-a", "alice", &[0xcd; 32]));
        // Same machine, different user instance: distinct pin.
        assert!(list.allows("host-a", "bob", &[0xef; 32]));
        assert!(!list.allows("host-a", "bob", &[0xab; 32]));
        assert!(!list.allows("host-b", "alice", &[0xab; 32]));
        assert!(!list.allows("nope", "alice", &[0xab; 32]));
        assert!(ExecutorAllowlist::parse("host-a/alice=xyz").is_err());
        // An entry naming no key fails closed instead of
        // silently pinning nothing for that instance.
        assert!(ExecutorAllowlist::parse("host-a/alice=").is_err());
        assert!(ExecutorAllowlist::parse("host-a/alice=,,").is_err());
        assert!(ExecutorAllowlist::parse(&format!("host-a/alice={key};host-a/bob=")).is_err());
        // The same key twice for one instance is a typo, not
        // rotation overlap; distinct keys above still parse.
        assert!(ExecutorAllowlist::parse(&format!("host-a/alice={key},{key}")).is_err());
        assert!(
            ExecutorAllowlist::parse(&format!("host-a/alice={key};host-a/alice={key}")).is_err()
        );
        // One static key pinned for two instances would let
        // either executor authenticate as both identities.
        assert!(ExecutorAllowlist::parse(&format!("host-a/alice={key};host-a/bob={key}")).is_err());
        assert!(
            ExecutorAllowlist::parse(&format!("host-a/alice={key};host-b/alice={key}")).is_err()
        );
        // Low-order pins (all-zero placeholder, u=1) fail
        // startup: anyone could handshake as that instance.
        assert!(ExecutorAllowlist::parse(&format!("host-a/alice={}", "00".repeat(32))).is_err());
        assert!(ExecutorAllowlist::parse(&format!("host-a/alice=01{}", "00".repeat(31))).is_err());
        assert!(ExecutorAllowlist::parse("host-a").is_err());
        // Machine-only identity is no longer accepted.
        assert!(ExecutorAllowlist::parse(&format!("host-a={key}")).is_err());
    }
}
