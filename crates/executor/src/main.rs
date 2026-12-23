//! Per-host executor binary: configuration loading.
//!
//! Environment: `MUSECUTOR_MACHINE`, `MUSECUTOR_ALLOWED_USERS`
//! (comma-separated), `MUSECUTOR_ALLOW_SUDO` (`1` to allow),
//! `MUSECUTOR_ISSUER_KID`, `MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE`,
//! `MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE`, and
//! `MUSECUTOR_AUDIT_LOG`. The authenticated server channel lands
//! with issue #15; until then this validates configuration and exits.

use std::collections::HashSet;
use std::process::ExitCode;

use musecutor_executor::{Policy, issuer_verifying_key};

fn main() -> ExitCode {
    let Ok(machine) = std::env::var("MUSECUTOR_MACHINE") else {
        eprintln!("MUSECUTOR_MACHINE must be set");
        return ExitCode::FAILURE;
    };
    let allowed_users: HashSet<String> = std::env::var("MUSECUTOR_ALLOWED_USERS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();
    let policy = Policy {
        machine,
        allowed_users,
        allow_sudo: std::env::var("MUSECUTOR_ALLOW_SUDO").is_ok_and(|v| v == "1"),
    };
    let (Ok(kid), Ok(ed_path), Ok(ml_path)) = (
        std::env::var("MUSECUTOR_ISSUER_KID"),
        std::env::var("MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE"),
        std::env::var("MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE"),
    ) else {
        eprintln!("issuer key configuration must be set");
        return ExitCode::FAILURE;
    };
    let (Ok(ed_key), Ok(ml_key)) = (std::fs::read(&ed_path), std::fs::read(&ml_path)) else {
        eprintln!("cannot read issuer public key files");
        return ExitCode::FAILURE;
    };
    if issuer_verifying_key(&kid, &ed_key, &ml_key).is_err() {
        eprintln!("invalid issuer public keys");
        return ExitCode::FAILURE;
    }
    eprintln!(
        "executor configured for {} ({} users, sudo={}); channel pending issue #15",
        policy.machine,
        policy.allowed_users.len(),
        policy.allow_sudo
    );
    ExitCode::SUCCESS
}
