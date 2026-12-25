//! Coordinator server binary: public session-request API.
//!
//! Configuration is the clap derive struct [`Args`]: a command-line
//! flag overrides the environment variable, which overrides the
//! default. Secret fields are environment-only and are rejected when
//! supplied as command-line arguments, because argv is
//! world-readable. Optional `MUSECUTOR_TRUSTED_PROXIES`
//! (comma-separated proxy addresses and CIDR ranges whose
//! `X-Forwarded-For` headers are honoured for requestor-IP
//! recording; unset trusts none) is a normal clap field.

use std::collections::HashSet;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{CommandFactory, FromArgMatches, Parser};
use musecutor_protocol::allowlist::ExecutorAllowlist;
use musecutor_protocol::key_file::read_owner_only;
use musecutor_server::http::{AppState, router};
use musecutor_server::notify::DiscordNotifier;
use musecutor_server::{Config, Store, issuer_signing_key};

/// Coordinator server: session requests, approval UI, registry, and
/// command proxy.
///
/// Every field can be set through its `MUSECUTOR_*` environment
/// variable; a flag overrides the environment. Secret values
/// (`MUSECUTOR_MASTER_TOKEN_SHA384_HEX`,
/// `MUSECUTOR_DISCORD_WEBHOOK_URL`, and
/// `MUSECUTOR_OIDC_CLIENT_SECRET`) are environment-only: they have
/// no flag and are rejected on the command line.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address to bind the public API listener to.
    #[arg(
        long,
        env = "MUSECUTOR_BIND",
        hide_env_values = true,
        default_value = "127.0.0.1:8125"
    )]
    bind: String,

    /// Path of the SQLite session-request store.
    #[arg(
        long,
        env = "MUSECUTOR_DB",
        hide_env_values = true,
        default_value = "musecutor.sqlite3"
    )]
    db: PathBuf,

    /// SHA-384 hash of the master token, exactly 96 hex digits.
    /// Environment only, never a command-line argument.
    #[arg(long, hide = true, env = "MUSECUTOR_MASTER_TOKEN_SHA384_HEX", hide_env_values = true, value_parser = parse_master_token_hash)]
    master_token_sha384: Option<[u8; 48]>,

    /// Comma-separated machine names session requests may name.
    #[arg(
        long,
        env = "MUSECUTOR_ALLOWED_MACHINES",
        hide_env_values = true,
        value_delimiter = ','
    )]
    allowed_machines: Vec<String>,

    /// Comma-separated user names session requests may name.
    #[arg(
        long,
        env = "MUSECUTOR_ALLOWED_USERS",
        hide_env_values = true,
        value_delimiter = ','
    )]
    allowed_users: Vec<String>,

    /// Discord webhook URL for request and mint pings. Environment
    /// only, never a command-line argument.
    #[arg(
        long,
        hide = true,
        env = "MUSECUTOR_DISCORD_WEBHOOK_URL",
        hide_env_values = true
    )]
    discord_webhook_url: Option<String>,

    /// Issuer key identifier. Issuer signing is enabled only when
    /// this and both issuer seed files are set.
    #[arg(long, env = "MUSECUTOR_ISSUER_KID", hide_env_values = true)]
    issuer_kid: Option<String>,

    /// Path of the raw 32-byte Ed25519 issuer seed file.
    #[arg(
        long,
        env = "MUSECUTOR_ISSUER_ED25519_SEED_FILE",
        hide_env_values = true
    )]
    issuer_ed25519_seed_file: Option<PathBuf>,

    /// Path of the raw 32-byte ML-DSA-65 issuer seed file.
    #[arg(
        long,
        env = "MUSECUTOR_ISSUER_ML_DSA_65_SEED_FILE",
        hide_env_values = true
    )]
    issuer_ml_dsa_65_seed_file: Option<PathBuf>,

    /// Base URL approval links are built from.
    #[arg(long, env = "MUSECUTOR_APPROVAL_BASE", hide_env_values = true)]
    approval_base: Option<String>,

    /// Issuer identifier (`iss` claim) for minted tokens.
    #[arg(
        long,
        env = "MUSECUTOR_ISS",
        hide_env_values = true,
        default_value = "musecutor"
    )]
    iss: String,

    /// OIDC issuer URL. The approval UI is enabled only when this,
    /// the client id, and the redirect URI are all set.
    #[arg(long, env = "MUSECUTOR_OIDC_ISSUER", hide_env_values = true)]
    oidc_issuer: Option<String>,

    /// OIDC confidential-client identifier.
    #[arg(long, env = "MUSECUTOR_OIDC_CLIENT_ID", hide_env_values = true)]
    oidc_client_id: Option<String>,

    /// OIDC redirect URI registered with the provider.
    #[arg(long, env = "MUSECUTOR_OIDC_REDIRECT_URI", hide_env_values = true)]
    oidc_redirect_uri: Option<String>,

    /// Authentication-context class reference that proves a fresh
    /// second factor for sudo approval.
    #[arg(long, env = "MUSECUTOR_OIDC_TWO_FACTOR_ACR", hide_env_values = true)]
    oidc_two_factor_acr: Option<String>,

    /// OIDC client secret. Environment only, never a command-line
    /// argument.
    #[arg(
        long,
        hide = true,
        env = "MUSECUTOR_OIDC_CLIENT_SECRET",
        hide_env_values = true
    )]
    oidc_client_secret: Option<String>,

    /// Path of the raw 32-byte X25519 channel private key file.
    #[arg(
        long,
        env = "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE",
        hide_env_values = true
    )]
    channel_private_key_file: Option<PathBuf>,

    /// Pinned executor channel keys in
    /// `machine/user=hexkey,hexkey;...` form.
    #[arg(long, env = "MUSECUTOR_EXECUTOR_ALLOWLIST", hide_env_values = true, value_parser = ExecutorAllowlist::parse)]
    executor_allowlist: Option<ExecutorAllowlist>,

    /// Trusted proxy addresses and CIDR ranges, comma-separated,
    /// whose `X-Forwarded-For` headers are honoured for
    /// requestor-IP recording. Unset trusts none.
    #[arg(
        long,
        env = "MUSECUTOR_TRUSTED_PROXIES",
        hide_env_values = true,
        default_value = ""
    )]
    trusted_proxies: String,
}

/// Secret argument ids paired with the environment variable that is
/// their only accepted source.
const SECRET_ARGS: [(&str, &str); 3] = [
    ("master_token_sha384", "MUSECUTOR_MASTER_TOKEN_SHA384_HEX"),
    ("discord_webhook_url", "MUSECUTOR_DISCORD_WEBHOOK_URL"),
    ("oidc_client_secret", "MUSECUTOR_OIDC_CLIENT_SECRET"),
];

fn parse_master_token_hash(text: &str) -> Result<[u8; 48], String> {
    // Exactly 96 hex digits: `u8::from_str_radix` alone would also
    // accept a leading `+` in a byte pair, which is not hex config.
    if text.len() != 96 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("must be exactly 96 hex characters".to_owned());
    }
    let mut out = [0_u8; 48];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2).unwrap_or_default(), 16)
            .map_err(|error| error.to_string())?;
    }
    Ok(out)
}

fn list_set(items: &[String]) -> HashSet<String> {
    items
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Replace a value-validation error for the master-token hash with
/// one that does not echo the rejected value: clap's default error
/// prints the invalid value, which would put secret configuration
/// into stderr and any log capturing it.
fn sanitize_error(error: clap::Error) -> clap::Error {
    let is_hash_value_error = error.kind() == ErrorKind::ValueValidation
        && matches!(
            error.get(ContextKind::InvalidArg),
            Some(ContextValue::String(arg)) if arg.contains("master-token-sha384")
        );
    if is_hash_value_error {
        clap::Error::raw(
            ErrorKind::ValueValidation,
            "invalid value for MUSECUTOR_MASTER_TOKEN_SHA384_HEX: \
             must be exactly 96 hex characters\n\n\
             For more information, try '--help'.\n",
        )
    } else {
        error
    }
}

/// Parse configuration, rejecting secret fields supplied on the
/// command line.
///
/// Clap has no environment-only argument: a field without a flag
/// becomes a positional argument, which would still accept the
/// secret through argv. Secret fields therefore carry a hidden flag
/// that exists only so the environment can fill them, and a value
/// whose source is the command line is refused here.
fn parse_args_from<I, T>(itr: I) -> Result<Args, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut command = Args::command();
    let matches = command
        .try_get_matches_from_mut(itr)
        .map_err(sanitize_error)?;
    for (id, env_name) in SECRET_ARGS {
        if matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine) {
            return Err(clap::Error::raw(
                ErrorKind::ArgumentConflict,
                format!(
                    "{env_name} must be set via the environment, \
                     not a command-line argument\n"
                ),
            ));
        }
    }
    Args::from_arg_matches(&matches).map_err(sanitize_error)
}

#[tokio::main]
async fn main() {
    // Both aws-lc-rs and ring rustls providers are enabled through
    // dependency feature unification, so rustls cannot pick a
    // process default itself and panics on first TLS use. Install
    // aws-lc-rs explicitly; its default key-exchange groups include
    // X25519MLKEM768.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = parse_args_from(std::env::args_os()).unwrap_or_else(|error| error.exit());
    let config = Config {
        master_token_sha384: args
            .master_token_sha384
            .expect("MUSECUTOR_MASTER_TOKEN_SHA384_HEX must be set"),
        allowed_machines: list_set(&args.allowed_machines),
        allowed_users: list_set(&args.allowed_users),
    };
    let store = Store::open(&args.db).expect("open session-request store");
    let notifier = args.discord_webhook_url.map(|webhook_url| {
        Arc::new(DiscordNotifier { webhook_url }) as Arc<dyn musecutor_server::notify::Notifier>
    });
    let issuer_signing = match (
        args.issuer_kid,
        args.issuer_ed25519_seed_file,
        args.issuer_ml_dsa_65_seed_file,
    ) {
        (Some(kid), Some(ed_path), Some(ml_path)) => {
            let ed_seed =
                read_owner_only(&ed_path).expect("read Ed25519 issuer seed (owner-only file)");
            let ml_seed =
                read_owner_only(&ml_path).expect("read ML-DSA-65 issuer seed (owner-only file)");
            Some(Arc::new(
                issuer_signing_key(&kid, &ed_seed, &ml_seed).expect("issuer seeds are 32 bytes"),
            ))
        }
        _ => None,
    };
    let app = router(AppState {
        config: Arc::new(config),
        store: Arc::new(Mutex::new(store)),
        notifier,
        approval_base: args.approval_base.unwrap_or_default(),
        issuer: issuer_signing
            .as_ref()
            .map(|key| Arc::new(key.verifying_key())),
        session_store: tower_sessions::MemoryStore::default(),
        issuer_signing,
        iss: args.iss,
        oidc: match (
            args.oidc_issuer,
            args.oidc_client_id,
            args.oidc_redirect_uri,
        ) {
            (Some(issuer), Some(client_id), Some(redirect_uri)) => {
                Some(musecutor_server::oidc::OidcConfig {
                    issuer,
                    client_id,
                    redirect_uri,
                    two_factor_acr: args.oidc_two_factor_acr,
                })
            }
            _ => None,
        },
        oidc_client_secret: args.oidc_client_secret,
        pending_auths: Arc::new(Mutex::new(musecutor_server::oidc::PendingAuths::default())),
        channel_private_key: args.channel_private_key_file.map(|path| {
            let bytes = read_owner_only(&path).expect("read channel private key (owner-only file)");
            Arc::new(<[u8; 32]>::try_from(bytes).expect("channel private key is 32 bytes"))
        }),
        executor_allowlist: Arc::new(args.executor_allowlist.unwrap_or_default()),
        channel_registry: Arc::new(Mutex::new(
            musecutor_server::channel_registry::ChannelRegistry::default(),
        )),
        pending_streams: Arc::new(musecutor_server::pending_streams::PendingStreams::default()),
        pending_transfers: Arc::new(
            musecutor_server::pending_transfers::PendingTransfers::default(),
        ),
        upload_sessions: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        trusted_proxies: Arc::new(
            musecutor_server::client_ip::TrustedProxies::parse(&args.trusted_proxies)
                .expect("parse MUSECUTOR_TRUSTED_PROXIES"),
        ),
    });
    let listener = tokio::net::TcpListener::bind(&args.bind)
        .await
        .expect("bind public API");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .expect("serve public API");
}

#[cfg(test)]
mod tests {
    use super::{Args, list_set, parse_args_from, parse_master_token_hash};
    use clap::CommandFactory;
    use std::collections::HashSet;

    #[test]
    fn parse_master_token_hash_accepts_96_hex_digits() {
        let hash = parse_master_token_hash(&"ab".repeat(48)).unwrap();
        assert_eq!(hash, [0xab; 48]);
        // Uppercase hex is the same hash.
        assert_eq!(parse_master_token_hash(&"AB".repeat(48)), Ok([0xab; 48]));
    }

    #[test]
    fn parse_master_token_hash_rejects_malformed_config() {
        // Empty, short, and long values.
        assert!(parse_master_token_hash("").is_err());
        assert!(parse_master_token_hash(&"ab".repeat(47)).is_err());
        assert!(parse_master_token_hash(&"ab".repeat(49)).is_err());
        // Non-hex characters, whitespace, and a `+` sign that
        // `u8::from_str_radix` would otherwise accept.
        assert!(parse_master_token_hash(&"zz".repeat(48)).is_err());
        assert!(parse_master_token_hash(&format!("{} ", "a".repeat(95))).is_err());
        assert!(parse_master_token_hash(&format!("+f{}", "ab".repeat(47))).is_err());
        // A plaintext token is not a hash.
        assert!(parse_master_token_hash("master-token-for-tests").is_err());
    }

    #[test]
    fn secret_flags_are_rejected_without_echoing_the_value() {
        for (flag, value, env_name) in [
            (
                "--master-token-sha384",
                "cd".repeat(48),
                "MUSECUTOR_MASTER_TOKEN_SHA384_HEX",
            ),
            (
                "--discord-webhook-url",
                "https://example.invalid/cli-webhook-value".to_owned(),
                "MUSECUTOR_DISCORD_WEBHOOK_URL",
            ),
            (
                "--oidc-client-secret",
                "cli-client-secret-value".to_owned(),
                "MUSECUTOR_OIDC_CLIENT_SECRET",
            ),
        ] {
            let error = parse_args_from(["musecutor-server", flag, &value])
                .err()
                .expect("secret on the command line is rejected");
            let rendered = error.to_string();
            assert!(rendered.contains(env_name), "{rendered}");
            assert!(!rendered.contains(&value), "{rendered}");
        }
    }

    #[test]
    fn malformed_master_token_hash_error_does_not_echo_the_value() {
        let error = parse_args_from([
            "musecutor-server",
            "--master-token-sha384",
            "deadbeefsecret",
        ])
        .err()
        .expect("malformed hash is rejected");
        let rendered = error.to_string();
        assert!(
            rendered.contains("MUSECUTOR_MASTER_TOKEN_SHA384_HEX"),
            "{rendered}"
        );
        assert!(!rendered.contains("deadbeefsecret"), "{rendered}");
    }

    #[test]
    fn help_hides_secret_flags_and_environment_values() {
        let help = Args::command().render_help().to_string();
        assert!(help.contains("--bind"), "{help}");
        // Environment names are documented, values are not shown.
        assert!(help.contains("[env: MUSECUTOR_BIND]"), "{help}");
        assert!(!help.contains("--master-token-sha384"), "{help}");
        assert!(!help.contains("--discord-webhook-url"), "{help}");
        assert!(!help.contains("--oidc-client-secret"), "{help}");
    }

    #[test]
    fn flags_parse_lists_and_trim_entries() {
        let args = parse_args_from([
            "musecutor-server",
            "--bind",
            "0.0.0.0:9",
            "--allowed-machines",
            "host-a, host-b,,host-c ",
            "--allowed-users",
            "alice",
        ])
        .unwrap_or_else(|error| panic!("flags parse: {error}"));
        assert_eq!(args.bind, "0.0.0.0:9");
        assert_eq!(
            list_set(&args.allowed_machines),
            HashSet::from([
                "host-a".to_owned(),
                "host-b".to_owned(),
                "host-c".to_owned()
            ])
        );
        assert_eq!(
            list_set(&args.allowed_users),
            HashSet::from(["alice".to_owned()])
        );
    }

    #[test]
    fn positional_arguments_are_rejected() {
        assert!(parse_args_from(["musecutor-server", "stray"]).is_err());
    }
}
