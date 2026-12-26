//! Root helper: re-verifies elevated commands over Unix socket.
//!
//! Optional per host; only elevate-flagged commands reach it.
//! No network. Owns nonce store and authoritative audit log, and
//! enforces the root-owned sudo allowlist itself: both issuer
//! signatures, proof of possession, nonce, expiry, `sudo: true`,
//! elevate flag, and `claims.user` in
//! `MUSECUTOR_SUDO_ALLOWED_USERS` are all required.
//! Configuration is one clap derive struct: CLI flag overrides
//! environment variable overrides default. Environment:
//! machine, sudo allowlist, issuer public keys, audit log, plus
//! `MUSECUTOR_HELPER_SOCKET`. No configuration value is a
//! secret: issuer keys are public and only paths are configured.

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use musecutor_executor::helper_loop::{HelperConnection, HelperLoop, HelperLoopConfig};
use musecutor_executor::{Policy, handle_command_streaming_sync, load_issuer_verifying_key};
use musecutor_protocol::helper::{HelperReply, HelperRequest};
use musecutor_protocol::jws::IssuerVerifyingKey;
use musecutor_protocol::pop::MemoryNonceStore;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Root helper configuration.
#[derive(Debug, Parser)]
#[command(name = "musecutor-root-helper", version = musecutor_protocol::version::VERSION_STRING, about = "Root helper: re-verifies elevated commands")]
struct Args {
    /// Machine this helper serves.
    #[arg(long, env = "MUSECUTOR_MACHINE")]
    machine: String,
    /// Users permitted to elevate, comma-separated.
    #[arg(long, env = "MUSECUTOR_SUDO_ALLOWED_USERS", value_delimiter = ',')]
    sudo_allowed_users: Vec<String>,
    /// Issuer key identifier.
    #[arg(long, env = "MUSECUTOR_ISSUER_KID")]
    issuer_kid: String,
    /// Issuer Ed25519 public key file.
    #[arg(long, env = "MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE")]
    issuer_ed25519_public_key_file: PathBuf,
    /// Issuer ML-DSA-65 public key file.
    #[arg(long, env = "MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE")]
    issuer_ml_dsa_65_public_key_file: PathBuf,
    /// Previous issuer key identifier, trusted only during
    /// planned rotation overlap; set with both previous
    /// public key files, or not at all.
    #[arg(long, env = "MUSECUTOR_PREVIOUS_ISSUER_KID")]
    previous_issuer_kid: Option<String>,
    /// Previous issuer Ed25519 public key file.
    #[arg(long, env = "MUSECUTOR_PREVIOUS_ISSUER_ED25519_PUBLIC_KEY_FILE")]
    previous_issuer_ed25519_public_key_file: Option<PathBuf>,
    /// Previous issuer ML-DSA-65 public key file.
    #[arg(long, env = "MUSECUTOR_PREVIOUS_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE")]
    previous_issuer_ml_dsa_65_public_key_file: Option<PathBuf>,
    /// Audit log path, appended as JSON lines.
    #[arg(
        long,
        env = "MUSECUTOR_AUDIT_LOG",
        default_value = "musecutor-audit.jsonl"
    )]
    audit_log: PathBuf,
    /// Unix socket path to bind.
    #[arg(
        long,
        env = "MUSECUTOR_HELPER_SOCKET",
        default_value = "/run/musecutor/helper.sock"
    )]
    helper_socket: PathBuf,
    /// Group granted connect access to the helper socket;
    /// the socket is mode 0660 with this group, else 0600.
    /// The executor user must be in this group when the
    /// helper runs as root.
    #[arg(long, env = "MUSECUTOR_HELPER_SOCKET_GROUP")]
    helper_socket_group: Option<String>,
}

/// Answer one helper request on its connection: ping, or
/// streaming execution whose chunk replies go out as output
/// is produced (closing the connection cancels the command)
/// followed by one final reply unless the connection is
/// already gone. Rejection reasons stay coarse.
fn handle_request(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    audit_log: &std::path::Path,
    nonces: &mut MemoryNonceStore,
    request: HelperRequest,
    connection: &mut HelperConnection,
) {
    match request {
        HelperRequest::Ping => {
            connection.send(&HelperReply::Pong);
        }
        HelperRequest::ExecuteStreaming { request } => {
            match handle_command_streaming_sync(
                policy,
                issuer,
                audit_log,
                &request,
                now(),
                nonces,
                connection.peer(),
                connection.reply_timeout(),
            ) {
                Ok((outcome, audit)) => {
                    if !outcome.peer_gone {
                        connection.send(&HelperReply::StreamFinal {
                            stream_final: outcome.stream_final,
                            audit,
                        });
                    }
                }
                Err(_) => {
                    connection.send(&HelperReply::Rejected {
                        reason: "rejected".to_owned(),
                    });
                }
            }
        }
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let sudo_allowed_users: HashSet<String> = args
        .sudo_allowed_users
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();
    if sudo_allowed_users.is_empty() {
        eprintln!("MUSECUTOR_SUDO_ALLOWED_USERS must name at least one user");
        return ExitCode::FAILURE;
    }
    let issuer = match load_issuer_verifying_key(
        &args.issuer_kid,
        &args.issuer_ed25519_public_key_file,
        &args.issuer_ml_dsa_65_public_key_file,
        args.previous_issuer_kid.as_deref(),
        args.previous_issuer_ed25519_public_key_file.as_deref(),
        args.previous_issuer_ml_dsa_65_public_key_file.as_deref(),
    ) {
        Ok(issuer) => issuer,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };
    let policy = Policy {
        machine: args.machine,
        user: None,
        sudo_allowed_users,
        allow_sudo: true,
        require_elevate: true,
    };
    let audit_log = args.audit_log;
    let socket_path = args.helper_socket;
    let _ = std::fs::remove_file(&socket_path);
    let Ok(listener) = UnixListener::bind(&socket_path) else {
        eprintln!("cannot bind helper socket");
        return ExitCode::FAILURE;
    };
    // A root-owned socket at the default mode is not
    // connectable by the unprivileged executor (connect
    // needs write permission), so set ownership and mode
    // explicitly: 0660 with the configured group, else
    // owner-only 0600.
    let mode = if let Some(group) = &args.helper_socket_group {
        let Ok(Some(entry)) = nix::unistd::Group::from_name(group) else {
            eprintln!("unknown helper socket group");
            return ExitCode::FAILURE;
        };
        if nix::unistd::chown(&socket_path, None, Some(entry.gid)).is_err() {
            eprintln!("cannot chgrp helper socket");
            return ExitCode::FAILURE;
        }
        0o660
    } else {
        0o600
    };
    if std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(mode)).is_err() {
        eprintln!("cannot chmod helper socket");
        return ExitCode::FAILURE;
    }
    let mut nonces = MemoryNonceStore::default();
    // Synchronous poll(2) loop, no runtime (#223): pending
    // clients are read without blocking each other, completed
    // requests execute sequentially.
    let Ok(mut helper) = HelperLoop::new(
        listener,
        HelperLoopConfig::default(),
        |request, connection| {
            handle_request(
                &policy,
                &issuer,
                &audit_log,
                &mut nonces,
                request,
                connection,
            );
        },
    ) else {
        eprintln!("cannot set helper socket nonblocking");
        return ExitCode::FAILURE;
    };
    loop {
        if helper.step(Duration::from_secs(1)).is_err() {
            eprintln!("helper poll loop failed");
            return ExitCode::FAILURE;
        }
    }
}
