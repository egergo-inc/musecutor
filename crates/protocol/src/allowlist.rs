//! Executor static-key allowlist for the Noise channel.
//!
//! The coordinator maps machine name to pinned X25519 static
//! public keys. Rotation is add-new, overlap, remove-old, so a
//! machine may list several keys; revocation deletes them.

use std::collections::HashMap;

/// Machine name to pinned executor static public keys.
#[derive(Clone, Debug, Default)]
pub struct ExecutorAllowlist {
    keys: HashMap<String, Vec<[u8; 32]>>,
}

impl ExecutorAllowlist {
    /// Parse `machine=hexkey,hexkey;machine2=hexkey` config.
    /// Keys are 64 hex characters (32 bytes).
    ///
    /// # Errors
    ///
    /// Returns the offending entry on malformed input.
    pub fn parse(config: &str) -> Result<Self, String> {
        let mut keys: HashMap<String, Vec<[u8; 32]>> = HashMap::new();
        for entry in config.split(';').filter(|e| !e.trim().is_empty()) {
            let (machine, list) = entry
                .split_once('=')
                .ok_or_else(|| entry.trim().to_owned())?;
            let machine = machine.trim();
            if machine.is_empty() {
                return Err(entry.trim().to_owned());
            }
            for hex in list.split(',').filter(|h| !h.trim().is_empty()) {
                let key = parse_hex_key(hex.trim()).ok_or_else(|| hex.trim().to_owned())?;
                keys.entry(machine.to_owned()).or_default().push(key);
            }
        }
        Ok(Self { keys })
    }

    /// Whether `key` is pinned for `machine`.
    #[must_use]
    pub fn allows(&self, machine: &str, key: &[u8; 32]) -> bool {
        self.keys
            .get(machine)
            .is_some_and(|list| list.iter().any(|pinned| pinned == key))
    }

    /// Machines with at least one pinned key.
    #[must_use]
    pub fn machines(&self) -> Vec<&str> {
        self.keys.keys().map(String::as_str).collect()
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
        let list =
            ExecutorAllowlist::parse(&format!("taipei={key},{other};moshke={other}")).unwrap();
        assert!(list.allows("taipei", &[0xab; 32]));
        assert!(list.allows("taipei", &[0xcd; 32]));
        assert!(!list.allows("moshke", &[0xab; 32]));
        assert!(!list.allows("nope", &[0xab; 32]));
        assert!(ExecutorAllowlist::parse("taipei=xyz").is_err());
        assert!(ExecutorAllowlist::parse("taipei").is_err());
    }
}
