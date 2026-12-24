//! Per-host executor binary: reverse-connects to coordinator.
//!
//! No listening port. Environment: `MUSECUTOR_MACHINE`,
//! `MUSECUTOR_ALLOWED_USERS`, `MUSECUTOR_ALLOW_SUDO`,
//! issuer public key files, `MUSECUTOR_AUDIT_LOG`,
//! `MUSECUTOR_CHANNEL_URL`, `MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE`,
//! `MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX`, optional
//! `MUSECUTOR_HELPER_SOCKET` (required for elevated commands).

use std::collections::HashSet;
use std::process::ExitCode;
use std::sync::Arc;

use musecutor_executor::{Policy, issuer_verifying_key};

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
        machine: machine.clone(),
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
    let Ok(issuer) = issuer_verifying_key(&kid, &ed_key, &ml_key) else {
        eprintln!("invalid issuer public keys");
        return ExitCode::FAILURE;
    };
    let audit_log =
        std::env::var("MUSECUTOR_AUDIT_LOG").unwrap_or_else(|_| "musecutor-audit.jsonl".to_owned());
    let (Ok(url), Ok(key_path), Ok(hex)) = (
        std::env::var("MUSECUTOR_CHANNEL_URL"),
        std::env::var("MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE"),
        std::env::var("MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX"),
    ) else {
        eprintln!("channel configuration must be set");
        return ExitCode::FAILURE;
    };
    let Some(private_key) = std::fs::read(&key_path)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    else {
        eprintln!("cannot read channel private key");
        return ExitCode::FAILURE;
    };
    let Some(coordinator) = parse_hex_key(&hex) else {
        eprintln!("invalid coordinator public key hex");
        return ExitCode::FAILURE;
    };
    eprintln!(
        "executor for {} ({} users, sudo={}) dialing {url}",
        policy.machine,
        policy.allowed_users.len(),
        policy.allow_sudo
    );
    let config = musecutor_executor::dial_out::DialOutConfig {
        url,
        machine,
        private_key,
        coordinator_keys: vec![coordinator],
        policy: Arc::new(policy),
        issuer: Arc::new(issuer),
        audit_log: Arc::new(std::path::PathBuf::from(audit_log)),
        helper_socket: std::env::var_os("MUSECUTOR_HELPER_SOCKET").map(std::path::PathBuf::from),
    };
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    runtime.block_on(musecutor_executor::dial_out::run(config));
    ExitCode::SUCCESS
}
