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
//! `MUSECUTOR_COORDINATOR_BACKUP_PUBLIC_KEY_HEX` (a second
//! pinned coordinator key accepted for failover), optional
//! `MUSECUTOR_HELPER_SOCKET`, the command concurrency limit
//! `MUSECUTOR_COMMAND_MAX_CONCURRENT` (default 16), and the
//! file-transfer limits `MUSECUTOR_TRANSFER_MAX_FILE_BYTES`
//! (no default; without it transfers are refused) plus
//! `MUSECUTOR_TRANSFER_MAX_CONCURRENT` (default 8). No
//! configuration value is a
//! secret: the channel private key stays in its file and only
//! the path is configured, and the coordinator key is public.
//! Without a helper socket the instance refuses `sudo: true`
//! sessions.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use musecutor_executor::{Policy, load_issuer_verifying_key};
use musecutor_protocol::key_file::read_owner_only;

fn parse_hex_key(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err("expected 64 hex digits (32 bytes)".to_owned());
    }
    let mut key = [0_u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(i * 2..i * 2 + 2).unwrap_or_default(), 16)
            .map_err(|_| "expected 64 hex digits (32 bytes)".to_owned())?;
    }
    // A low-order coordinator pin authenticates nobody: anyone
    // can complete the XK handshake against it (#544).
    if musecutor_protocol::noise_channel::is_low_order_x25519(&key) {
        return Err("coordinator public key is a low-order X25519 point".to_owned());
    }
    Ok(key)
}

/// Parse one concurrency limit (#810): at least 1 (zero
/// would refuse everything and can only be a configuration
/// mistake) and at most 1024, so a typo cannot turn the
/// bound into an unbounded spawn queue. Invalid values
/// fail startup at argument parsing.
fn parse_concurrency_limit(value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|limit| (1..=1024).contains(limit))
        .ok_or_else(|| "concurrency limit must be between 1 and 1024".to_owned())
}

/// Per-host executor configuration.
#[derive(Debug, Parser)]
#[command(
    version = musecutor_protocol::version::VERSION_STRING,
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
    /// Coordinator channel WebSocket URL: `wss://`, or `ws://`
    /// to a loopback host for local testing.
    #[arg(long, env = "MUSECUTOR_CHANNEL_URL", value_parser = parse_channel_url)]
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
    /// Backup pinned coordinator Noise public key, 64 hex
    /// digits; accepted alongside the primary pin so a
    /// coordinator key failover needs no executor change.
    #[arg(
        long = "coordinator-backup-public-key-hex",
        env = "MUSECUTOR_COORDINATOR_BACKUP_PUBLIC_KEY_HEX",
        value_parser = parse_hex_key
    )]
    coordinator_backup_public_key: Option<[u8; 32]>,
    /// Most commands executing at once on this instance.
    #[arg(
        long,
        env = "MUSECUTOR_COMMAND_MAX_CONCURRENT",
        default_value_t = musecutor_executor::dial_out::DEFAULT_COMMAND_MAX_CONCURRENT,
        value_parser = parse_concurrency_limit
    )]
    command_max_concurrent: usize,
    /// Largest single transferred file, in bytes. No
    /// default is invented; without it transfers are
    /// refused.
    #[arg(long, env = "MUSECUTOR_TRANSFER_MAX_FILE_BYTES")]
    transfer_max_file_bytes: Option<u64>,
    /// Most file transfers active at once; defaults to 8
    /// when the file-size cap is configured.
    #[arg(
        long,
        env = "MUSECUTOR_TRANSFER_MAX_CONCURRENT",
        requires = "transfer_max_file_bytes",
        value_parser = parse_concurrency_limit
    )]
    transfer_max_concurrent: Option<usize>,
}

/// Validate the coordinator channel URL at argument parsing, so a
/// misconfigured executor fails startup instead of silently
/// downgrading: the outer TLS layer is part of the deployment
/// invariant, and plaintext `ws://` is accepted only to a loopback
/// host (`localhost` or a loopback IP literal; resolution is not
/// consulted), which local testing uses. Userinfo, query, and
/// fragment are refused, and the refusal never echoes the URL,
/// which the startup log line would otherwise carry.
fn parse_channel_url(value: &str) -> Result<String, String> {
    let refuse = || {
        "channel URL must be wss:// (ws:// only to a loopback host),          without userinfo, query, or fragment"
            .to_owned()
    };
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) || value.contains(['?', '#']) {
        return Err(refuse());
    }
    let (scheme, rest) = value.split_once("://").ok_or_else(refuse)?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(refuse());
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').ok_or_else(refuse)?;
        if !tail.is_empty() && !valid_port(tail) {
            return Err(refuse());
        }
        host
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if !valid_port(&format!(":{port}")) {
                    return Err(refuse());
                }
                host
            }
            None => authority,
        }
    };
    if host.is_empty() {
        return Err(refuse());
    }
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match scheme {
        "wss" => Ok(value.to_owned()),
        "ws" if loopback => Ok(value.to_owned()),
        _ => Err(refuse()),
    }
}

/// A `:port` authority tail naming a usable TCP port.
fn valid_port(tail: &str) -> bool {
    tail.strip_prefix(':')
        .and_then(|port| port.parse::<u16>().ok())
        .is_some_and(|port| port != 0)
}

/// Pinned coordinator keys for dial-out: the primary pin plus
/// the backup pin when configured. A backup pin equal to the
/// primary is refused: it would silently provide no failover,
/// which is exactly the misconfiguration pinning a backup is
/// meant to prevent.
fn coordinator_keys(args: &Args) -> Option<Vec<[u8; 32]>> {
    match args.coordinator_backup_public_key {
        Some(backup) if backup == args.coordinator_public_key => None,
        Some(backup) => Some(vec![args.coordinator_public_key, backup]),
        None => Some(vec![args.coordinator_public_key]),
    }
}

fn main() -> ExitCode {
    // Both aws-lc-rs and ring rustls providers are enabled through
    // dependency feature unification, so rustls cannot pick a
    // process default itself and panics on first TLS use. Install
    // aws-lc-rs explicitly; its default key-exchange groups include
    // X25519MLKEM768.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = Args::parse();
    let Some(coordinator_keys) = coordinator_keys(&args) else {
        eprintln!("coordinator backup public key must differ from the primary pin");
        return ExitCode::FAILURE;
    };
    // Fail at startup, not at first command, if this instance
    // was started as the wrong user, or as root: a plain
    // executor instance is never root, because root execution
    // is reachable only through the root helper's elevate path.
    if musecutor_executor::current_ids().uid == 0 {
        eprintln!("executor must not run as root; root execution goes through the root helper");
        return ExitCode::FAILURE;
    }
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
    let Some(private_key) = read_owner_only(&args.channel_private_key_file)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    else {
        eprintln!("cannot read channel private key (owner-only 0600 file required)");
        return ExitCode::FAILURE;
    };
    if musecutor_protocol::noise_channel::validate_channel_private_key(&private_key).is_err() {
        eprintln!("channel private key is all-zero or low-order; refusing to start");
        return ExitCode::FAILURE;
    }
    eprintln!(
        "executor for ({}, {}) elevation={} dialing {}",
        policy.machine,
        policy.user.as_deref().unwrap_or_default(),
        policy.allow_sudo,
        args.channel_url
    );
    let transfer_policy = if let Some(max_file_bytes) = args.transfer_max_file_bytes {
        let max_concurrent = args
            .transfer_max_concurrent
            .unwrap_or(musecutor_executor::transfer_policy::DEFAULT_TRANSFER_MAX_CONCURRENT);
        let Ok(policy) = musecutor_executor::transfer_policy::TransferPolicy::new(
            musecutor_executor::transfer_policy::TransferLimits {
                max_file_bytes,
                max_concurrent,
            },
        ) else {
            eprintln!("invalid transfer limits");
            return ExitCode::FAILURE;
        };
        Some(policy)
    } else {
        None
    };
    let config = musecutor_executor::dial_out::DialOutConfig {
        url: args.channel_url,
        machine: args.machine,
        private_key,
        coordinator_keys,
        policy: Arc::new(policy),
        issuer: Arc::new(issuer),
        audit_log: Arc::new(args.audit_log),
        helper_socket: args.helper_socket,
        transfer_policy,
        command_max_concurrent: args.command_max_concurrent,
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

    use super::{Args, coordinator_keys};

    fn required() -> Vec<String> {
        [
            "musecutor-executor",
            "--machine",
            "host-a",
            "--user",
            "carol",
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
        assert_eq!(args.machine, "host-a");
        assert_eq!(args.user, "carol");
        assert_eq!(args.helper_socket, None);
        assert_eq!(
            args.audit_log,
            std::path::PathBuf::from("musecutor-audit.jsonl")
        );
        assert_eq!(args.coordinator_public_key, [0xab; 32]);
        assert_eq!(args.coordinator_backup_public_key, None);
        assert_eq!(coordinator_keys(&args), Some(vec![[0xab; 32]]));
        assert_eq!(args.transfer_max_file_bytes, None);
        assert_eq!(args.transfer_max_concurrent, None);
        assert_eq!(args.command_max_concurrent, 16);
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
    fn backup_pin_is_accepted_alongside_primary_and_must_differ() {
        let mut command_line = required();
        command_line.extend(
            ["--coordinator-backup-public-key-hex", &"cd".repeat(32)]
                .iter()
                .map(ToString::to_string),
        );
        let args = Args::try_parse_from(command_line).expect("backup pin parses");
        assert_eq!(args.coordinator_backup_public_key, Some([0xcd; 32]));
        assert_eq!(coordinator_keys(&args), Some(vec![[0xab; 32], [0xcd; 32]]));
        let mut command_line = required();
        command_line.extend(
            ["--coordinator-backup-public-key-hex", &"ab".repeat(32)]
                .iter()
                .map(ToString::to_string),
        );
        let args = Args::try_parse_from(command_line).expect("duplicate pin parses");
        assert_eq!(coordinator_keys(&args), None);
    }

    #[test]
    fn rejects_invalid_coordinator_hex() {
        for hex in [
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
            // Low-order pins: all-zero placeholder and u=1.
            "00".repeat(32),
            format!("01{}", "00".repeat(31)),
        ] {
            let mut command_line = required();
            *command_line.last_mut().expect("hex is last") = hex;
            assert!(Args::try_parse_from(command_line).is_err());
        }
    }

    #[test]
    fn channel_url_requires_wss_except_loopback() {
        let url_index = required()
            .iter()
            .position(|arg| arg == "wss://example.invalid/v1/channel")
            .expect("channel url in required flags");
        for accepted in [
            "wss://example.invalid/v1/channel",
            "wss://127.0.0.1:8125/v1/channel",
            "ws://127.0.0.1:8125/v1/channel",
            "ws://localhost/v1/channel",
            "ws://[::1]:8125/v1/channel",
        ] {
            let mut command_line = required();
            command_line[url_index] = accepted.to_owned();
            assert!(
                Args::try_parse_from(command_line).is_ok(),
                "{accepted} should parse"
            );
        }
        for refused in [
            "ws://example.invalid/v1/channel",
            "ws://192.0.2.1/v1/channel",
            "http://127.0.0.1/v1/channel",
            "wss://user@example.invalid/v1/channel",
            "wss://example.invalid/v1/channel?token=x",
            "wss://example.invalid/v1/channel#frag",
            "wss:///v1/channel",
            "wss://example.invalid:0/v1/channel",
            "example.invalid/v1/channel",
        ] {
            let mut command_line = required();
            command_line[url_index] = refused.to_owned();
            assert!(
                Args::try_parse_from(command_line).is_err(),
                "{refused} should be refused"
            );
        }
    }

    #[test]
    fn concurrency_limits_default_override_and_refuse_invalid() {
        // File-size cap alone: transfer concurrency stays
        // unset here and defaults to 8 at wiring (#810).
        let mut command_line = required();
        command_line.extend(
            ["--transfer-max-file-bytes", "1048576"]
                .iter()
                .map(ToString::to_string),
        );
        let args = Args::try_parse_from(command_line).expect("file cap alone parses");
        assert_eq!(args.transfer_max_file_bytes, Some(1_048_576));
        assert_eq!(args.transfer_max_concurrent, None);
        assert_eq!(
            musecutor_executor::transfer_policy::DEFAULT_TRANSFER_MAX_CONCURRENT,
            8
        );
        // Explicit overrides win for both limits.
        let mut command_line = required();
        command_line.extend(
            [
                "--command-max-concurrent",
                "32",
                "--transfer-max-file-bytes",
                "1048576",
                "--transfer-max-concurrent",
                "2",
            ]
            .iter()
            .map(ToString::to_string),
        );
        let args = Args::try_parse_from(command_line).expect("overrides parse");
        assert_eq!(args.command_max_concurrent, 32);
        assert_eq!(args.transfer_max_concurrent, Some(2));
        // Transfer concurrency without the file-size cap,
        // zero, and absurd values refuse at startup.
        for extra in [
            vec!["--transfer-max-concurrent", "2"],
            vec!["--command-max-concurrent", "0"],
            vec!["--command-max-concurrent", "1025"],
            vec![
                "--transfer-max-file-bytes",
                "1048576",
                "--transfer-max-concurrent",
                "0",
            ],
        ] {
            let mut command_line = required();
            command_line.extend(extra.iter().map(ToString::to_string));
            assert!(
                Args::try_parse_from(command_line).is_err(),
                "{extra:?} should be refused"
            );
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
            "MUSECUTOR_COORDINATOR_BACKUP_PUBLIC_KEY_HEX",
            "MUSECUTOR_PREVIOUS_ISSUER_KID",
            "MUSECUTOR_PREVIOUS_ISSUER_ED25519_PUBLIC_KEY_FILE",
            "MUSECUTOR_PREVIOUS_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE",
            "MUSECUTOR_COMMAND_MAX_CONCURRENT",
            "MUSECUTOR_TRANSFER_MAX_FILE_BYTES",
            "MUSECUTOR_TRANSFER_MAX_CONCURRENT",
        ] {
            assert!(help.contains(name), "help missing {name}");
        }
    }
}
