//! Coordinator server binary: public session-request API.
//!
//! Configuration comes from the environment:
//! `MUSECUTOR_BIND`, `MUSECUTOR_DB`, `MUSECUTOR_MASTER_TOKEN_SHA384_HEX`,
//! `MUSECUTOR_ALLOWED_MACHINES`, and `MUSECUTOR_ALLOWED_USERS`
//! (comma-separated allowlists), plus optional
//! `MUSECUTOR_TRUSTED_PROXIES` (comma-separated proxy addresses
//! and CIDR ranges whose `X-Forwarded-For` headers are honoured
//! for requestor-IP recording; unset trusts none).

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use musecutor_server::http::{AppState, router};
use musecutor_server::notify::DiscordNotifier;
use musecutor_server::{Config, Store, issuer_signing_key};

fn env_list(name: &str) -> HashSet<String> {
    std::env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_hash_hex(text: &str) -> Option<[u8; 48]> {
    // Exactly 96 hex digits: `u8::from_str_radix` alone would also
    // accept a leading `+` in a byte pair, which is not hex config.
    if text.len() != 96 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0_u8; 48];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[tokio::main]
async fn main() {
    let bind = std::env::var("MUSECUTOR_BIND").unwrap_or_else(|_| "127.0.0.1:8125".to_owned());
    let db = PathBuf::from(
        std::env::var("MUSECUTOR_DB").unwrap_or_else(|_| "musecutor.sqlite3".to_owned()),
    );
    let hash_hex = std::env::var("MUSECUTOR_MASTER_TOKEN_SHA384_HEX")
        .expect("MUSECUTOR_MASTER_TOKEN_SHA384_HEX must be set");
    let config = Config {
        master_token_sha384: parse_hash_hex(&hash_hex)
            .expect("master token hash must be 96 hex characters"),
        allowed_machines: env_list("MUSECUTOR_ALLOWED_MACHINES"),
        allowed_users: env_list("MUSECUTOR_ALLOWED_USERS"),
    };
    let store = Store::open(&db).expect("open session-request store");
    let notifier = std::env::var("MUSECUTOR_DISCORD_WEBHOOK_URL")
        .ok()
        .map(|webhook_url| {
            Arc::new(DiscordNotifier { webhook_url }) as Arc<dyn musecutor_server::notify::Notifier>
        });
    let issuer_signing = match (
        std::env::var("MUSECUTOR_ISSUER_KID"),
        std::env::var("MUSECUTOR_ISSUER_ED25519_SEED_FILE"),
        std::env::var("MUSECUTOR_ISSUER_ML_DSA_65_SEED_FILE"),
    ) {
        (Ok(kid), Ok(ed_path), Ok(ml_path)) => {
            let ed_seed = std::fs::read(&ed_path).expect("read Ed25519 issuer seed");
            let ml_seed = std::fs::read(&ml_path).expect("read ML-DSA-65 issuer seed");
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
        approval_base: std::env::var("MUSECUTOR_APPROVAL_BASE").unwrap_or_default(),
        issuer: issuer_signing
            .as_ref()
            .map(|key| Arc::new(key.verifying_key())),
        session_store: tower_sessions::MemoryStore::default(),
        issuer_signing,
        iss: std::env::var("MUSECUTOR_ISS").unwrap_or_else(|_| "musecutor".to_owned()),
        oidc: match (
            std::env::var("MUSECUTOR_OIDC_ISSUER"),
            std::env::var("MUSECUTOR_OIDC_CLIENT_ID"),
            std::env::var("MUSECUTOR_OIDC_REDIRECT_URI"),
        ) {
            (Ok(issuer), Ok(client_id), Ok(redirect_uri)) => {
                Some(musecutor_server::oidc::OidcConfig {
                    issuer,
                    client_id,
                    redirect_uri,
                    two_factor_acr: std::env::var("MUSECUTOR_OIDC_TWO_FACTOR_ACR").ok(),
                })
            }
            _ => None,
        },
        oidc_client_secret: std::env::var("MUSECUTOR_OIDC_CLIENT_SECRET").ok(),
        pending_auths: Arc::new(Mutex::new(musecutor_server::oidc::PendingAuths::default())),
        channel_private_key: std::env::var("MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE")
            .ok()
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(Arc::new),
        executor_allowlist: Arc::new(
            musecutor_protocol::allowlist::ExecutorAllowlist::parse(
                &std::env::var("MUSECUTOR_EXECUTOR_ALLOWLIST").unwrap_or_default(),
            )
            .expect("parse executor allowlist"),
        ),
        channel_registry: Arc::new(Mutex::new(
            musecutor_server::channel_registry::ChannelRegistry::default(),
        )),
        pending_results: Arc::new(Mutex::new(
            musecutor_server::pending_results::PendingResults::default(),
        )),
        trusted_proxies: Arc::new(
            musecutor_server::client_ip::TrustedProxies::parse(
                &std::env::var("MUSECUTOR_TRUSTED_PROXIES").unwrap_or_default(),
            )
            .expect("parse MUSECUTOR_TRUSTED_PROXIES"),
        ),
    });
    let listener = tokio::net::TcpListener::bind(&bind)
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
    use super::parse_hash_hex;

    #[test]
    fn parse_hash_hex_accepts_96_hex_digits() {
        let hash = parse_hash_hex(&"ab".repeat(48)).unwrap();
        assert_eq!(hash, [0xab; 48]);
        // Uppercase hex is the same hash.
        assert_eq!(parse_hash_hex(&"AB".repeat(48)), Some([0xab; 48]));
    }

    #[test]
    fn parse_hash_hex_rejects_malformed_config() {
        // Empty, short, and long values.
        assert_eq!(parse_hash_hex(""), None);
        assert_eq!(parse_hash_hex(&"ab".repeat(47)), None);
        assert_eq!(parse_hash_hex(&"ab".repeat(49)), None);
        // Non-hex characters, whitespace, and a `+` sign that
        // `u8::from_str_radix` would otherwise accept.
        assert_eq!(parse_hash_hex(&"zz".repeat(48)), None);
        assert_eq!(parse_hash_hex(&format!("{} ", "a".repeat(95))), None);
        assert_eq!(parse_hash_hex(&format!("+f{}", "ab".repeat(47))), None);
        // A plaintext token is not a hash.
        assert_eq!(parse_hash_hex("master-token-for-tests"), None);
    }
}
