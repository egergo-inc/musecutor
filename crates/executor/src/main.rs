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

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use musecutor_executor::{Policy, handle_command, issuer_verifying_key};
use musecutor_protocol::pop::MemoryNonceStore;

#[derive(Clone)]
struct AppState {
    policy: Arc<Policy>,
    issuer: Arc<musecutor_protocol::jws::IssuerVerifyingKey>,
    audit_log: Arc<std::path::PathBuf>,
    nonces: Arc<Mutex<MemoryNonceStore>>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn command(
    State(state): State<AppState>,
    axum::Json(request): axum::Json<musecutor_protocol::channel::CommandRequest>,
) -> axum::response::Response {
    let result = tokio::task::spawn_blocking(move || {
        let mut nonces = state.nonces.lock().expect("nonce mutex poisoned");
        handle_command(
            &state.policy,
            &state.issuer,
            &state.audit_log,
            &request,
            now(),
            &mut *nonces,
        )
    })
    .await;
    match result {
        Ok(Ok((response, audit))) => axum::Json(serde_json::json!({
            "response": response,
            "audit": audit,
        }))
        .into_response(),
        Ok(Err(_)) => (StatusCode::UNAUTHORIZED, "rejected").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "failed").into_response(),
    }
}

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
    let Ok(issuer) = issuer_verifying_key(&kid, &ed_key, &ml_key) else {
        eprintln!("invalid issuer public keys");
        return ExitCode::FAILURE;
    };
    let audit_log =
        std::env::var("MUSECUTOR_AUDIT_LOG").unwrap_or_else(|_| "musecutor-audit.jsonl".to_owned());
    let bind =
        std::env::var("MUSECUTOR_EXECUTOR_BIND").unwrap_or_else(|_| "127.0.0.1:8126".to_owned());
    eprintln!(
        "executor for {} ({} users, sudo={}) listening on {bind}",
        policy.machine,
        policy.allowed_users.len(),
        policy.allow_sudo
    );
    let machine_name = policy.machine.clone();
    let state = AppState {
        policy: Arc::new(policy),
        issuer: Arc::new(issuer),
        audit_log: Arc::new(std::path::PathBuf::from(audit_log)),
        nonces: Arc::new(Mutex::new(MemoryNonceStore::default())),
    };
    let dial_policy = state.policy.clone();
    let dial_issuer = state.issuer.clone();
    let dial_audit = state.audit_log.clone();
    let app = axum::Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/command", post(command))
        .with_state(state);
    let dial_out = match (
        std::env::var("MUSECUTOR_CHANNEL_URL"),
        std::env::var("MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE"),
        std::env::var("MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX"),
    ) {
        (Ok(url), Ok(key_path), Ok(hex)) => {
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
            Some(musecutor_executor::dial_out::DialOutConfig {
                url,
                machine: machine_name,
                private_key,
                coordinator_keys: vec![coordinator],
                policy: dial_policy,
                issuer: dial_issuer,
                audit_log: dial_audit,
            })
        }
        _ => None,
    };
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    if let Some(config) = dial_out {
        runtime.spawn(musecutor_executor::dial_out::run(config));
    }
    runtime.block_on(async move {
        match tokio::net::TcpListener::bind(&bind).await {
            Ok(listener) => match axum::serve(listener, app).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            },
            Err(_) => ExitCode::FAILURE,
        }
    })
}
