//! Emits the build-time version string every binary reports for
//! `--version`: package version, git hash, and that commit's date.
//!
//! The hash and date come from the `MUSECUTOR_GIT_HASH` and
//! `MUSECUTOR_GIT_COMMIT_DATE` environment variables at build time
//! (release CI sets them from the commit being built). A build
//! without them reports `unknown` for both rather than inventing
//! values or probing a checkout that may not match the source.

fn main() {
    println!("cargo:rerun-if-env-changed=MUSECUTOR_GIT_HASH");
    println!("cargo:rerun-if-env-changed=MUSECUTOR_GIT_COMMIT_DATE");
    let hash = std::env::var("MUSECUTOR_GIT_HASH")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let date = std::env::var("MUSECUTOR_GIT_COMMIT_DATE")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=MUSECUTOR_GIT_HASH={}", hash.trim());
    println!("cargo:rustc-env=MUSECUTOR_GIT_COMMIT_DATE={}", date.trim());
    println!(
        "cargo:rustc-env=MUSECUTOR_VERSION_STRING={} ({} {})",
        std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "unknown".to_owned()),
        hash.trim(),
        date.trim()
    );
}
