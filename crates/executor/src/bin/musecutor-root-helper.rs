//! Root helper: re-verifies elevated commands over Unix socket.
//!
//! Optional per host; only elevate-flagged commands reach it.
//! No network. Owns nonce store and authoritative audit log, and
//! enforces the root-owned sudo allowlist itself: both issuer
//! signatures, proof of possession, nonce, expiry, `sudo: true`,
//! elevate flag, and `claims.user` in
//! `MUSECUTOR_SUDO_ALLOWED_USERS` are all required. Environment:
//! machine, sudo allowlist, issuer public keys, audit log, plus
//! `MUSECUTOR_HELPER_SOCKET`.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::ExitCode;

use musecutor_executor::{Policy, handle_command, issuer_verifying_key};
use musecutor_protocol::helper::{HelperReply, HelperRequest};
use musecutor_protocol::pop::MemoryNonceStore;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn main() -> ExitCode {
    let Ok(machine) = std::env::var("MUSECUTOR_MACHINE") else {
        eprintln!("MUSECUTOR_MACHINE must be set");
        return ExitCode::FAILURE;
    };
    let sudo_allowed_users: HashSet<String> = std::env::var("MUSECUTOR_SUDO_ALLOWED_USERS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();
    if sudo_allowed_users.is_empty() {
        eprintln!("MUSECUTOR_SUDO_ALLOWED_USERS must name at least one user");
        return ExitCode::FAILURE;
    }
    let policy = Policy {
        machine,
        user: None,
        sudo_allowed_users,
        allow_sudo: true,
        require_elevate: true,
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
    let audit_log = std::path::PathBuf::from(
        std::env::var("MUSECUTOR_AUDIT_LOG").unwrap_or_else(|_| "musecutor-audit.jsonl".to_owned()),
    );
    let socket_path = std::env::var("MUSECUTOR_HELPER_SOCKET")
        .unwrap_or_else(|_| "/run/musecutor/helper.sock".to_owned());
    let _ = std::fs::remove_file(&socket_path);
    let Ok(listener) = UnixListener::bind(&socket_path) else {
        eprintln!("cannot bind helper socket");
        return ExitCode::FAILURE;
    };
    let mut nonces = MemoryNonceStore::default();
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(clone) => clone,
            Err(_) => continue,
        });
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            continue;
        }
        let reply = match serde_json::from_str::<HelperRequest>(&line) {
            Ok(HelperRequest::Ping) => HelperReply::Pong,
            Ok(HelperRequest::Execute { request }) => {
                match handle_command(&policy, &issuer, &audit_log, &request, now(), &mut nonces) {
                    Ok((response, audit)) => HelperReply::Done { response, audit },
                    Err(_) => HelperReply::Rejected {
                        reason: "rejected".to_owned(),
                    },
                }
            }
            Err(_) => HelperReply::Rejected {
                reason: "malformed".to_owned(),
            },
        };
        let mut writer = stream;
        if let Ok(json) = serde_json::to_string(&reply) {
            let _ = writeln!(writer, "{json}");
        }
    }
    ExitCode::SUCCESS
}
