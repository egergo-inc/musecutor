//! Build identity reported by every executable's `--version`.
//!
//! The string is assembled at build time by this crate's build
//! script from the package version plus the
//! `MUSECUTOR_GIT_HASH` and `MUSECUTOR_GIT_COMMIT_DATE`
//! environment variables; either variable missing or empty at
//! build time reports as `unknown`.

/// Package version shared by every musecutor binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Git hash the binary was built from, or `unknown` when the
/// build did not supply `MUSECUTOR_GIT_HASH`.
pub const GIT_HASH: &str = env!("MUSECUTOR_GIT_HASH");

/// Commit date of [`GIT_HASH`], or `unknown` when the build did
/// not supply `MUSECUTOR_GIT_COMMIT_DATE`.
pub const GIT_COMMIT_DATE: &str = env!("MUSECUTOR_GIT_COMMIT_DATE");

/// Version string clap prints after the binary name:
/// `<package version> (<git hash> <commit date>)`.
pub const VERSION_STRING: &str = env!("MUSECUTOR_VERSION_STRING");

/// Full `--version` line for a binary that prints its own name:
/// `<name> <package version> (<git hash> <commit date>)`.
#[must_use]
pub fn version_line(name: &str) -> String {
    format!("{name} {VERSION_STRING}")
}

#[cfg(test)]
mod tests {
    use super::{GIT_COMMIT_DATE, GIT_HASH, VERSION, VERSION_STRING, version_line};

    #[test]
    fn version_string_carries_version_hash_and_date() {
        assert_eq!(
            VERSION_STRING,
            format!("{VERSION} ({GIT_HASH} {GIT_COMMIT_DATE})")
        );
        assert_ne!(GIT_HASH, "");
        assert_ne!(GIT_COMMIT_DATE, "");
        assert_eq!(
            version_line("musecutor-client"),
            format!("musecutor-client {VERSION_STRING}")
        );
    }
}
