//! Per-host executor binary: reverse-connects to coordinator.
//!
//! No listening port. One instance serves one `(machine, user)`
//! identity and must run as that user. Environment:
//! `MUSECUTOR_MACHINE`, `MUSECUTOR_USER`, issuer public key
//! files, `MUSECUTOR_AUDIT_LOG`, `MUSECUTOR_CHANNEL_URL`,
//! `MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE`,
//! `MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX`, optional
//! `MUSECUTOR_HELPER_SOCKET`, optional `MUSECUTOR_NONCE_STORE`
//! (persistent nonce-store file, default
//! `musecutor-executor-nonces.log` in the working directory; set
//! it to a per-instance path on persistent storage). Without a
//! helper socket the instance refuses `sudo: true` sessions.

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
    let Ok(user) = std::env::var("MUSECUTOR_USER") else {
        eprintln!("MUSECUTOR_USER must be set");
        return ExitCode::FAILURE;
    };
    // Fail at startup, not at first command, if this instance
    // was started as the wrong user.
    if musecutor_executor::user_lookup::lookup(&user) != Some(musecutor_executor::current_ids()) {
        eprintln!("executor process user does not match MUSECUTOR_USER={user}");
        return ExitCode::FAILURE;
    }
    let helper_socket = std::env::var_os("MUSECUTOR_HELPER_SOCKET").map(std::path::PathBuf::from);
    let policy = Policy {
        machine: machine.clone(),
        user: Some(user),
        sudo_allowed_users: std::collections::HashSet::new(),
        allow_sudo: helper_socket.is_some(),
        require_elevate: false,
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
        "executor for ({}, {}) elevation={} dialing {url}",
        policy.machine,
        policy.user.as_deref().unwrap_or_default(),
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
        helper_socket,
    };
    let nonce_store_path = std::env::var_os("MUSECUTOR_NONCE_STORE").map_or_else(
        || std::path::PathBuf::from("musecutor-executor-nonces.log"),
        std::path::PathBuf::from,
    );
    // Fail at startup, not at first command, if seen nonces cannot
    // be persisted across a restart.
    let nonces = match musecutor_executor::nonce_store::FileNonceStore::open(&nonce_store_path) {
        Ok(nonces) => nonces,
        Err(err) => {
            eprintln!(
                "cannot open nonce store {}: {err}",
                nonce_store_path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    runtime.block_on(musecutor_executor::dial_out::run(config, nonces));
    ExitCode::SUCCESS
}
