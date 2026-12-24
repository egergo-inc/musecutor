//! Per-host executor binary: reverse-connects to coordinator.
//!
//! No listening port. One instance serves one `(machine, user)`
//! identity and must run as that user. Configuration is one
//! clap derive struct: CLI flag overrides environment variable
//! overrides default. Environment: `MUSECUTOR_MACHINE`,
//! `MUSECUTOR_USER`, issuer public key files,
//! `MUSECUTOR_AUDIT_LOG`, `MUSECUTOR_CHANNEL_URL`,
//! `MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE`,
//! `MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX`, optional
//! `MUSECUTOR_HELPER_SOCKET`. No configuration value is a
//! secret: the channel private key stays in its file and only
//! the path is configured, and the coordinator key is public.
//! Without a helper socket the instance refuses `sudo: true`
//! sessions.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use musecutor_executor::{Policy, issuer_verifying_key};

fn parse_hex_key(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err("expected 64 hex digits (32 bytes)".to_owned());
    }
    let mut key = [0_u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(i * 2..i * 2 + 2).unwrap_or_default(), 16)
            .map_err(|_| "expected 64 hex digits (32 bytes)".to_owned())?;
    }
    Ok(key)
}

/// Per-host executor configuration.
#[derive(Debug, Parser)]
#[command(
    version,
    about = "Per-host executor: reverse-connects to the coordinator"
)]
struct Args {
    /// Machine this instance serves.
    #[arg(long, env = "MUSECUTOR_MACHINE")]
    machine: String,
    /// Unix user this instance serves and must run as.
    #[arg(long, env = "MUSECUTOR_USER")]
    user: String,
    /// Root helper Unix socket; without it sudo sessions are refused.
    #[arg(long, env = "MUSECUTOR_HELPER_SOCKET")]
    helper_socket: Option<PathBuf>,
    /// Issuer key identifier.
    #[arg(long, env = "MUSECUTOR_ISSUER_KID")]
    issuer_kid: String,
    /// Issuer Ed25519 public key file.
    #[arg(long, env = "MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE")]
    issuer_ed25519_public_key_file: PathBuf,
    /// Issuer ML-DSA-65 public key file.
    #[arg(long, env = "MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE")]
    issuer_ml_dsa_65_public_key_file: PathBuf,
    /// Audit log path, appended as JSON lines.
    #[arg(
        long,
        env = "MUSECUTOR_AUDIT_LOG",
        default_value = "musecutor-audit.jsonl"
    )]
    audit_log: PathBuf,
    /// Coordinator channel WebSocket URL.
    #[arg(long, env = "MUSECUTOR_CHANNEL_URL")]
    channel_url: String,
    /// Channel Noise private key file (32 raw bytes).
    #[arg(long, env = "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE")]
    channel_private_key_file: PathBuf,
    /// Pinned coordinator Noise public key, 64 hex digits.
    #[arg(
        long = "coordinator-public-key-hex",
        env = "MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX",
        value_parser = parse_hex_key
    )]
    coordinator_public_key: [u8; 32],
}

fn main() -> ExitCode {
    // Both aws-lc-rs and ring rustls providers are enabled through
    // dependency feature unification, so rustls cannot pick a
    // process default itself and panics on first TLS use. Install
    // aws-lc-rs explicitly; its default key-exchange groups include
    // X25519MLKEM768.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = Args::parse();
    // Fail at startup, not at first command, if this instance
    // was started as the wrong user.
    if musecutor_executor::user_lookup::lookup(&args.user)
        != Some(musecutor_executor::current_ids())
    {
        eprintln!(
            "executor process user does not match MUSECUTOR_USER={}",
            args.user
        );
        return ExitCode::FAILURE;
    }
    let policy = Policy {
        machine: args.machine.clone(),
        user: Some(args.user),
        sudo_allowed_users: std::collections::HashSet::new(),
        allow_sudo: args.helper_socket.is_some(),
        require_elevate: false,
    };
    let (Ok(ed_key), Ok(ml_key)) = (
        std::fs::read(&args.issuer_ed25519_public_key_file),
        std::fs::read(&args.issuer_ml_dsa_65_public_key_file),
    ) else {
        eprintln!("cannot read issuer public key files");
        return ExitCode::FAILURE;
    };
    let Ok(issuer) = issuer_verifying_key(&args.issuer_kid, &ed_key, &ml_key) else {
        eprintln!("invalid issuer public keys");
        return ExitCode::FAILURE;
    };
    let Some(private_key) = std::fs::read(&args.channel_private_key_file)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    else {
        eprintln!("cannot read channel private key");
        return ExitCode::FAILURE;
    };
    eprintln!(
        "executor for ({}, {}) elevation={} dialing {}",
        policy.machine,
        policy.user.as_deref().unwrap_or_default(),
        policy.allow_sudo,
        args.channel_url
    );
    let config = musecutor_executor::dial_out::DialOutConfig {
        url: args.channel_url,
        machine: args.machine,
        private_key,
        coordinator_keys: vec![args.coordinator_public_key],
        policy: Arc::new(policy),
        issuer: Arc::new(issuer),
        audit_log: Arc::new(args.audit_log),
        helper_socket: args.helper_socket,
    };
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    runtime.block_on(musecutor_executor::dial_out::run(config));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::Args;

    fn required() -> Vec<String> {
        [
            "musecutor-executor",
            "--machine",
            "taipei",
            "--user",
            "egergo",
            "--issuer-kid",
            "2026-12-24",
            "--issuer-ed25519-public-key-file",
            "issuer-ed25519.pub",
            "--issuer-ml-dsa-65-public-key-file",
            "issuer-ml-dsa-65.pub",
            "--channel-url",
            "wss://example.invalid/v1/channel",
            "--channel-private-key-file",
            "channel.key",
            "--coordinator-public-key-hex",
            &"ab".repeat(32),
        ]
        .iter()
        .map(ToString::to_string)
        .collect()
    }

    #[test]
    fn parses_required_flags_and_defaults() {
        let args = Args::try_parse_from(required()).expect("required flags parse");
        assert_eq!(args.machine, "taipei");
        assert_eq!(args.user, "egergo");
        assert_eq!(args.helper_socket, None);
        assert_eq!(
            args.audit_log,
            std::path::PathBuf::from("musecutor-audit.jsonl")
        );
        assert_eq!(args.coordinator_public_key, [0xab; 32]);
    }

    #[test]
    fn optional_helper_socket_and_audit_log_override() {
        let mut command_line = required();
        command_line.extend(
            [
                "--helper-socket",
                "/run/musecutor-helper.sock",
                "--audit-log",
                "/var/log/musecutor.jsonl",
            ]
            .iter()
            .map(ToString::to_string),
        );
        let args = Args::try_parse_from(command_line).expect("optional flags parse");
        assert_eq!(
            args.helper_socket,
            Some(std::path::PathBuf::from("/run/musecutor-helper.sock"))
        );
        assert_eq!(
            args.audit_log,
            std::path::PathBuf::from("/var/log/musecutor.jsonl")
        );
    }

    #[test]
    fn rejects_invalid_coordinator_hex() {
        for hex in ["ab".repeat(31), "ab".repeat(33), "zz".repeat(32)] {
            let mut command_line = required();
            *command_line.last_mut().expect("hex is last") = hex;
            assert!(Args::try_parse_from(command_line).is_err());
        }
    }

    #[test]
    fn help_lists_environment_names() {
        let help = Args::command().render_long_help().to_string();
        for name in [
            "MUSECUTOR_MACHINE",
            "MUSECUTOR_USER",
            "MUSECUTOR_HELPER_SOCKET",
            "MUSECUTOR_ISSUER_KID",
            "MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE",
            "MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE",
            "MUSECUTOR_AUDIT_LOG",
            "MUSECUTOR_CHANNEL_URL",
            "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE",
            "MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX",
        ] {
            assert!(help.contains(name), "help missing {name}");
        }
    }
}
