//! Resolve Unix user to uid/gid via NSS (`getpwnam_r`).
//!
//! Uses the `nix` wrapper over libc `getpwnam_r`, so LDAP/SSSD
//! users resolve too, without spawning a process.

/// Uid/gid pair for a user.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserIds {
    /// User id.
    pub uid: u32,
    /// Primary group id.
    pub gid: u32,
}

/// Look up `user` via NSS.
#[must_use]
pub fn lookup(user: &str) -> Option<UserIds> {
    let entry = nix::unistd::User::from_name(user).ok()??;
    Some(UserIds {
        uid: entry.uid.as_raw(),
        gid: entry.gid.as_raw(),
    })
}

#[cfg(test)]
mod tests {
    use super::{UserIds, lookup};

    #[test]
    fn root_resolves() {
        assert_eq!(lookup("root"), Some(UserIds { uid: 0, gid: 0 }));
        assert_eq!(lookup("musecutor-no-such-user"), None);
    }
}
