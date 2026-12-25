use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_csrf::CsrfToken;
use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::channel::ChannelFrame;
use musecutor_protocol::pop::ProofOfPossession;
use musecutor_protocol::priority::{PriorityQueue, frame_priority};
use serde::{Deserialize, Serialize};

use crate::{Config, PollOutcome, ServerError, SessionRequest, Store};

/// Shared HTTP state.
#[derive(Clone)]
pub struct AppState {
    /// Server configuration.
    pub config: Arc<Config>,
    /// Session-request store.
    pub store: Arc<Mutex<Store>>,
    /// Optional Discord notifier.
    pub notifier: Option<Arc<dyn crate::notify::Notifier>>,
    /// Base URL for approval links.
    pub approval_base: String,
    /// Issuer verifying key for command verification, once
    /// configured.
    pub issuer: Option<Arc<musecutor_protocol::jws::IssuerVerifyingKey>>,
    /// Approval UI session store (tower-sessions, in-memory).
    pub session_store: tower_sessions::MemoryStore,
    /// Issuer signing key for minting on approval, once configured.
    pub issuer_signing: Option<Arc<musecutor_protocol::jws::IssuerSigningKey>>,
    /// Issuer name stamped into minted tokens.
    pub iss: String,
    /// OIDC configuration for the approval UI login, once set.
    pub oidc: Option<crate::oidc::OidcConfig>,
    /// OIDC client secret, once configured. Never logged.
    pub oidc_client_secret: Option<String>,
    /// In-flight OIDC authorization requests.
    pub pending_auths: Arc<Mutex<crate::oidc::PendingAuths>>,
    /// Coordinator Noise static private key, once configured.
    pub channel_private_key: Option<Arc<[u8; 32]>>,
    /// Pinned executor static keys by machine.
    pub executor_allowlist: Arc<musecutor_protocol::allowlist::ExecutorAllowlist>,
    /// Live executor connections.
    pub channel_registry: Arc<Mutex<crate::channel_registry::ChannelRegistry>>,
    /// Pending command result waiters.
    pub pending_results: Arc<Mutex<crate::pending_results::PendingResults>>,
    /// Pending streamed-command relay queues (#68).
    pub pending_streams: Arc<crate::pending_streams::PendingStreams>,
    /// Trusted proxies whose forwarded-IP headers are honoured
    /// for requestor-IP recording; empty trusts none.
    pub trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
}

/// Poll request body: dual-signed proof against the stored keys.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollRequest {
    /// Dual-signed proof of possession.
    pub proof: ProofOfPossession,
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Mint a unique command identifier for one dispatch.
///
/// `command_id` is the application dedup key for pending-result
/// waiters, executor result buffering, and audit recording, so
/// two commands in one session must never share one. The `jti`
/// prefix keeps correlation with the session; 128 random bits
/// (same pattern as `jti` minting) make concurrent dispatches
/// in the same second distinct. Fails closed when randomness
/// is unavailable.
fn new_command_id(jti: &str) -> Result<String, ServerError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ServerError::Store)?;
    Ok(format!(
        "{jti}-{}",
        Base64UrlUnpadded::encode_string(&bytes)
    ))
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn error_response(err: ServerError) -> Response {
    let (status, error) = match err {
        ServerError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
        ServerError::Malformed => (StatusCode::BAD_REQUEST, "malformed"),
        ServerError::Policy => (StatusCode::FORBIDDEN, "policy"),
        ServerError::Ttl => (StatusCode::BAD_REQUEST, "ttl"),
        ServerError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        ServerError::Duplicate => (StatusCode::CONFLICT, "duplicate"),
        ServerError::Store => (StatusCode::INTERNAL_SERVER_ERROR, "store"),
    };
    (status, Json(ErrorBody { error })).into_response()
}

async fn create(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<SessionRequest>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return error_response(ServerError::Unauthorized);
    };
    // Resolve the client IP through the trusted-proxy list:
    // forwarded headers from an untrusted peer are ignored, so a
    // direct client cannot spoof its recorded requestor IP.
    let forwarded_for: Vec<Option<&str>> = headers
        .get_all("x-forwarded-for")
        .iter()
        .map(|value| value.to_str().ok())
        .collect();
    let resolved = state.trusted_proxies.resolve(addr.ip(), &forwarded_for);
    if resolved.malformed_forwarded_for {
        eprintln!(
            "malformed X-Forwarded-For from trusted peer {}; recording peer as requestor IP",
            resolved.peer_ip
        );
    }
    eprintln!(
        "session request from client_ip={} peer_ip={}",
        resolved.client_ip, resolved.peer_ip
    );
    let client_ip = resolved.client_ip.to_string();
    let peer_ip = resolved.peer_ip.to_string();
    let result = state
        .store
        .lock()
        .map_err(|_| ServerError::Store)
        .and_then(|mut store| {
            store.create_request(
                &state.config,
                token,
                &request,
                Some(&client_ip),
                Some(&peer_ip),
                now(),
            )
        });
    match result {
        Ok(stored) => {
            if let Some(notifier) = &state.notifier {
                let notifier = Arc::clone(notifier);
                let store = Arc::clone(&state.store);
                let message = crate::notify::session_request_message(&stored, &state.approval_base);
                let request_id = stored.request_id.clone();
                tokio::task::spawn_blocking(move || {
                    if let Ok(Some(message_id)) = notifier.send_with_id(&message)
                        && let Ok(mut store) = store.lock()
                    {
                        let _ = store.set_discord_message_id(&request_id, &message_id);
                    }
                });
            }
            (StatusCode::CREATED, Json(stored)).into_response()
        }
        Err(err) => error_response(err),
    }
}

async fn poll(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    headers: HeaderMap,
    Json(poll): Json<PollRequest>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return error_response(ServerError::Unauthorized);
    };
    let result: Result<PollOutcome, ServerError> = state
        .store
        .lock()
        .map_err(|_| ServerError::Store)
        .and_then(|mut store| {
            store.poll_request(&state.config, token, &request_id, &poll.proof, now())
        });
    match result {
        Ok(stored) => Json(stored).into_response(),
        Err(err) => error_response(err),
    }
}

/// Command request body: capability token, proof, and command.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandBody {
    /// Dual-signed capability token.
    pub token: String,
    /// Dual-signed proof of possession.
    pub proof: musecutor_protocol::pop::ProofOfPossession,
    /// Command payload, forwarded to the executor verbatim.
    pub command: serde_json::Value,
}

/// One timing log line for a command request: stage durations
/// and outcome only, never token, proof, purpose, or command
/// material. `proof_verify_ms` includes `nonce_ms`.
fn command_timing_line(
    outcome: &str,
    timing: crate::proxy::CommandTiming,
    dispatch_wait: Duration,
    total: Duration,
) -> String {
    format!(
        "command timing outcome={outcome} token_verify_ms={:.3} registry_ms={:.3} \
         proof_verify_ms={:.3} nonce_ms={:.3} dispatch_wait_ms={:.3} total_ms={:.3}",
        timing.token_verify.as_secs_f64() * 1000.0,
        timing.registry.as_secs_f64() * 1000.0,
        timing.proof_verify.as_secs_f64() * 1000.0,
        timing.nonce.as_secs_f64() * 1000.0,
        dispatch_wait.as_secs_f64() * 1000.0,
        total.as_secs_f64() * 1000.0,
    )
}

fn log_command_timing(
    outcome: &str,
    timing: crate::proxy::CommandTiming,
    dispatch_wait: Duration,
    started: Instant,
) {
    eprintln!(
        "{}",
        command_timing_line(outcome, timing, dispatch_wait, started.elapsed())
    );
}

#[allow(clippy::too_many_lines)]
/// Drain one registered stream relay into the captured
/// response shape the command route still returns (#68
/// interim): chunks assemble per stream in offset order
/// (the relay already deduped by offset), and the final
/// event completes with its exit/timeout state and audit
/// report. An incomplete final appends an explicit marker
/// naming the received and total byte counts instead of
/// silently presenting partial output as whole. Returns
/// `None` when the relay closes without a final event.
/// Incremental chunked-HTTP relay to the client replaces
/// this assembly in the #68 remainder.
async fn collect_stream(
    mut events: tokio::sync::mpsc::Receiver<crate::pending_streams::StreamEvent>,
) -> Option<(
    musecutor_protocol::channel::CommandResponse,
    musecutor_protocol::channel::AuditReport,
)> {
    use musecutor_protocol::stream::OutputStream;

    use crate::pending_streams::StreamEvent;

    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    while let Some(event) = events.recv().await {
        match event {
            StreamEvent::Chunk(chunk) => {
                let Ok(bytes) = chunk.data_bytes() else {
                    continue;
                };
                match chunk.stream {
                    OutputStream::Stdout => stdout.extend_from_slice(&bytes),
                    OutputStream::Stderr => stderr.extend_from_slice(&bytes),
                }
            }
            StreamEvent::Final {
                stream_final,
                audit,
                complete,
            } => {
                let mut stderr_text = String::from_utf8_lossy(&stderr).into_owned();
                if !complete {
                    use std::fmt::Write as _;
                    let _ = write!(
                        stderr_text,
                        "[musecutor: streamed output incomplete: received {} of {} stdout bytes and {} of {} stderr bytes]",
                        stdout.len(),
                        stream_final.stdout_bytes,
                        stderr.len(),
                        stream_final.stderr_bytes,
                    );
                }
                return Some((
                    musecutor_protocol::channel::CommandResponse {
                        jti: audit.jti.clone(),
                        exit_code: stream_final.exit_code,
                        stdout: String::from_utf8_lossy(&stdout).into_owned(),
                        stderr: stderr_text,
                        timed_out: stream_final.timed_out,
                    },
                    audit,
                ));
            }
        }
    }
    None
}

/// Wait for whichever completion the executor sends (#68):
/// a captured result, or streamed chunks plus a final frame
/// assembled by [`collect_stream`]. One 130-second deadline
/// covers both waits; `None` on expiry or when both queues
/// close without completing.
async fn wait_completion(
    receiver: Option<
        std::sync::mpsc::Receiver<(
            musecutor_protocol::channel::CommandResponse,
            musecutor_protocol::channel::AuditReport,
        )>,
    >,
    stream_events: Option<tokio::sync::mpsc::Receiver<crate::pending_streams::StreamEvent>>,
) -> Option<(
    musecutor_protocol::channel::CommandResponse,
    musecutor_protocol::channel::AuditReport,
)> {
    let result_wait = async move {
        match receiver {
            Some(receiver) => tokio::task::spawn_blocking(move || {
                receiver.recv_timeout(std::time::Duration::from_secs(130))
            })
            .await
            .ok()
            .and_then(Result::ok),
            None => None,
        }
    };
    let stream_wait = async move {
        match stream_events {
            Some(events) => collect_stream(events).await,
            None => None,
        }
    };
    tokio::pin!(result_wait);
    tokio::pin!(stream_wait);
    tokio::select! {
        result = &mut result_wait => result,
        streamed = &mut stream_wait => streamed,
        () = tokio::time::sleep(std::time::Duration::from_secs(130)) => None,
    }
}

/// Whether the client asked for the incremental NDJSON relay
/// (#68) instead of the interim assembled JSON response.
fn wants_ndjson(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value
                .split(',')
                .any(|part| part.trim().split(';').next() == Some("application/x-ndjson"))
        })
}

/// One NDJSON record line for the incremental relay. Chunk
/// data stays unpadded base64url inside the chunk object, so
/// the relay is binary-safe exactly like the channel frames.
fn ndjson_line(record: &serde_json::Value) -> Vec<u8> {
    let mut line = serde_json::to_vec(record).unwrap_or_default();
    line.push(b'\n');
    line
}

/// Drive one dispatched command's completion into NDJSON
/// records as they arrive (#68): stream chunks relay
/// incrementally in arrival order, then one terminal record
/// (`final`, captured `result`, or `accepted_no_result` on
/// deadline or relay closure). The bounded output queue is
/// the backpressure path: a slow client suspends this task,
/// which suspends the pending-stream relay, which suspends
/// chunk acknowledgement to the executor. A gone client
/// (output receiver dropped) cancels both registrations so
/// further chunks answer cancel on the channel.
#[allow(clippy::too_many_arguments)]
async fn relay_ndjson(
    receiver: Option<
        std::sync::mpsc::Receiver<(
            musecutor_protocol::channel::CommandResponse,
            musecutor_protocol::channel::AuditReport,
        )>,
    >,
    mut stream_events: Option<tokio::sync::mpsc::Receiver<crate::pending_streams::StreamEvent>>,
    pending_streams: Arc<crate::pending_streams::PendingStreams>,
    pending_results: Arc<Mutex<crate::pending_results::PendingResults>>,
    command_id: String,
    deadline: Duration,
    output: tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    use crate::pending_streams::StreamEvent;

    // Bridge the blocking captured-result waiter into tokio.
    let (result_tx, mut result_rx) = tokio::sync::mpsc::channel(1);
    if let Some(receiver) = receiver {
        tokio::task::spawn_blocking(move || {
            if let Ok(completed) = receiver.recv_timeout(deadline) {
                let _ = result_tx.blocking_send(completed);
            }
        });
    }
    let sleep = tokio::time::sleep(deadline);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            result = result_rx.recv() => {
                let record = match result {
                    Some((response, audit)) => {
                        serde_json::json!({"type": "result", "response": response, "audit": audit})
                    }
                    None => serde_json::json!({
                        "type": "accepted_no_result",
                        "command_id": command_id,
                    }),
                };
                let _ = output.send(ndjson_line(&record)).await;
                break;
            }
            event = async {
                match &mut stream_events {
                    Some(events) => events.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let (record, terminal) = match event {
                    Some(StreamEvent::Chunk(chunk)) => {
                        (serde_json::json!({"type": "chunk", "chunk": chunk}), false)
                    }
                    Some(StreamEvent::Final { stream_final, audit, complete }) => (
                        serde_json::json!({
                            "type": "final",
                            "stream_final": stream_final,
                            "audit": audit,
                            "complete": complete,
                        }),
                        true,
                    ),
                    None => (
                        serde_json::json!({
                            "type": "accepted_no_result",
                            "command_id": command_id,
                        }),
                        true,
                    ),
                };
                if output.send(ndjson_line(&record)).await.is_err() {
                    // Client disconnect: cancel both waiters so
                    // the next chunk answers cancel (#68).
                    pending_streams.cancel(&command_id);
                    if let Ok(mut pending) = pending_results.lock() {
                        pending.cancel(&command_id);
                    }
                    return;
                }
                if terminal {
                    break;
                }
            }
            () = &mut sleep => {
                let record = serde_json::json!({
                    "type": "accepted_no_result",
                    "command_id": command_id,
                });
                let _ = output.send(ndjson_line(&record)).await;
                break;
            }
        }
    }
    pending_streams.cancel(&command_id);
    if let Ok(mut pending) = pending_results.lock() {
        pending.cancel(&command_id);
    }
}

#[allow(clippy::too_many_lines)]
async fn command(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let started = Instant::now();
    let Some(issuer) = &state.issuer else {
        return error_response(ServerError::Store);
    };
    let Ok(parsed) = serde_json::from_slice::<CommandBody>(&body) else {
        return error_response(ServerError::Malformed);
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let Ok(command_json) = serde_json::to_vec(&parsed.command) else {
        return error_response(ServerError::Malformed);
    };
    let (result, timing) = {
        let mut store = state.store.lock().expect("store mutex poisoned");
        crate::proxy::verify_command_timed(
            &mut store,
            issuer,
            &crate::proxy::CommandRequest {
                token: &parsed.token,
                proof: &parsed.proof,
                method: "POST",
                path: "/v1/commands",
                body: &command_json,
            },
            now,
        )
    };
    let claims = match result {
        Ok(claims) => claims,
        Err(err) => {
            log_command_timing("verify_failed", timing, Duration::ZERO, started);
            return error_response(err);
        }
    };
    let record = {
        let store = state.store.lock().expect("store mutex poisoned");
        store.registry_record(&claims.jti)
    };
    let Ok(Some(record)) = record else {
        log_command_timing("registry_missing", timing, Duration::ZERO, started);
        return error_response(ServerError::Store);
    };
    let forward = musecutor_protocol::channel::CommandRequest {
        token: parsed.token.clone(),
        proof: parsed.proof.clone(),
        command: parsed.command.clone(),
        session_ed25519_public_key: Base64UrlUnpadded::encode_string(&record.ed25519_public_key),
        session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(
            &record.ml_dsa_65_public_key,
        ),
    };
    let command_id = match new_command_id(&claims.jti) {
        Ok(command_id) => command_id,
        Err(err) => return error_response(err),
    };
    let receiver = match state.pending_results.lock() {
        Ok(mut pending) => Some(pending.register(&command_id)),
        Err(_) => None,
    };
    // Register the stream relay before dispatch too (#68):
    // a streaming executor's chunks and final frame complete
    // this route exactly like a captured result, and chunk
    // acknowledgements flow from the channel handler. The
    // captured-result waiter stays for executors and the
    // root helper that still answer with a whole result.
    let stream_events = state.pending_streams.register(&command_id);
    let frame = musecutor_protocol::channel::ChannelFrame::Dispatch {
        command_id: command_id.clone(),
        request: Box::new(forward),
    };
    // Route by (machine, user); an elevate-flagged command
    // fails fast when the matching instance advertises no root
    // helper. Unflagged commands in a sudo session still run
    // as the executor user.
    let dispatched = match state.channel_registry.lock() {
        Ok(registry) => {
            (!parsed.proof.payload.elevate
                || registry.elevation_available(&claims.scope.machine, &claims.scope.user))
                && registry
                    .dispatch(&claims.scope.machine, &claims.scope.user, frame)
                    .is_ok()
        }
        Err(_) => false,
    };
    if dispatched {
        let dispatch_started = Instant::now();
        if wants_ndjson(&headers) {
            // Incremental relay (#68): records stream to the
            // client as chunks arrive over a chunked response;
            // the timing line logs at dispatch because the
            // completion now happens in the relay task.
            log_command_timing("dispatched_ndjson", timing, Duration::ZERO, started);
            let (output_tx, mut output_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
            tokio::spawn(relay_ndjson(
                receiver,
                stream_events,
                Arc::clone(&state.pending_streams),
                Arc::clone(&state.pending_results),
                command_id.clone(),
                Duration::from_secs(130),
                output_tx,
            ));
            let body = axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
                match output_rx.poll_recv(cx) {
                    std::task::Poll::Ready(Some(line)) => {
                        std::task::Poll::Ready(Some(Ok::<_, std::convert::Infallible>(line)))
                    }
                    std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            }));
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/x-ndjson")],
                body,
            )
                .into_response();
        }
        let completed = wait_completion(receiver, stream_events).await;
        if let Some((response, audit)) = completed {
            log_command_timing("completed", timing, dispatch_started.elapsed(), started);
            return (
                StatusCode::OK,
                Json(serde_json::json!({"response": response, "audit": audit})),
            )
                .into_response();
        }
        state.pending_streams.cancel(&command_id);
        log_command_timing(
            "accepted_no_result",
            timing,
            dispatch_started.elapsed(),
            started,
        );
        return (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "verified": true,
                "dispatched": true,
                "machine": claims.scope.machine,
                "jti": claims.jti,
                "command_id": command_id,
            })),
        )
            .into_response();
    }
    if let Ok(mut pending) = state.pending_results.lock() {
        pending.cancel(&command_id);
    }
    state.pending_streams.cancel(&command_id);
    log_command_timing("executor_offline", timing, Duration::ZERO, started);
    // Executor offline: fail fast, no stale queue.
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "verified": true,
            "executed": false,
            "error": "executor_offline",
            "machine": claims.scope.machine,
            "jti": claims.jti,
        })),
    )
        .into_response()
}

/// Authenticity token for forms, or empty on the (unreachable)
/// HMAC failure; verification will then fail closed.
fn csrf_form_token(token: &CsrfToken) -> String {
    token.authenticity_token().unwrap_or_default()
}

fn csrf_ok(token: &CsrfToken, presented: &str) -> bool {
    token.verify(presented).is_ok()
}

/// Unauthenticated UI requests go to the login route, which
/// starts the OIDC flow, instead of a plain 401 body a browser
/// cannot act on. `Redirect::to` is 303 See Other, so a POST
/// becomes a GET on `/ui/login`.
fn login_redirect() -> Response {
    axum::response::Redirect::to("/ui/login").into_response()
}

async fn ui_request_page(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let Ok(mut store) = state.store.lock() else {
        return error_response(ServerError::Store);
    };
    match store.get_request(&request_id, now()) {
        Ok(Some(request)) => (
            csrf.clone(),
            axum::response::Html(crate::ui::render_pending(&request, &csrf_form_token(&csrf))),
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "no such request").into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct ApproveForm {
    csrf: String,
    ttl_secs: i64,
    sudo: Option<String>,
}

#[derive(Deserialize)]
struct DenyForm {
    csrf: String,
}

async fn ui_approve(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Form(form): Form<ApproveForm>,
) -> Response {
    let Some(session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    if !csrf_ok(&csrf, &form.csrf) {
        return (StatusCode::UNAUTHORIZED, "bad csrf token").into_response();
    }
    let Some(issuer) = &state.issuer_signing else {
        return error_response(ServerError::Store);
    };
    let Ok(mut store) = state.store.lock() else {
        return error_response(ServerError::Store);
    };
    // Sudo approval fails fast when the matching executor
    // instance does not advertise elevation availability.
    if form.sudo.is_some() {
        let request = store.get_request(&request_id, now()).ok().flatten();
        let available = request.as_ref().is_some_and(|request| {
            state
                .channel_registry
                .lock()
                .is_ok_and(|registry| registry.elevation_available(&request.machine, &request.user))
        });
        if !available {
            return error_response(ServerError::Policy);
        }
    }
    let intent = match crate::ui::approve(
        &mut store,
        &session,
        &request_id,
        form.ttl_secs,
        form.sudo.is_some(),
        now(),
    ) {
        Ok(intent) => intent,
        Err(err) => return error_response(err),
    };
    match store.approve_and_mint(
        &intent,
        issuer,
        &state.iss,
        now(),
        state.notifier.as_deref(),
    ) {
        Ok(_) => (StatusCode::OK, "approved").into_response(),
        Err(err) => error_response(err),
    }
}

async fn ui_deny(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Form(form): Form<DenyForm>,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    if !csrf_ok(&csrf, &form.csrf) {
        return (StatusCode::UNAUTHORIZED, "bad csrf token").into_response();
    }
    let Ok(mut store) = state.store.lock() else {
        return error_response(ServerError::Store);
    };
    let request = store.get_request(&request_id, now()).ok().flatten();
    match crate::ui::deny(&mut store, &request_id, now()) {
        Ok(_) => {
            if let (Some(notifier), Some(request)) = (&state.notifier, request)
                && let Some(message_id) = &request.discord_message_id
            {
                let notifier = Arc::clone(notifier);
                let message_id = message_id.clone();
                let message = crate::notify::status_message(&request, "denied");
                tokio::task::spawn_blocking(move || {
                    let _ = notifier.edit(&message_id, &message);
                });
            }
            (StatusCode::OK, "denied").into_response()
        }
        Err(err) => error_response(err),
    }
}

async fn ui_login(State(state): State<AppState>) -> Response {
    let (Some(config), Some(secret)) = (&state.oidc, &state.oidc_client_secret) else {
        return error_response(ServerError::Store);
    };
    // Discovery is a blocking provider fetch, like the callback
    // token exchange.
    let config = config.clone();
    let secret = secret.clone();
    let request =
        tokio::task::spawn_blocking(move || crate::oidc::begin_auth(&config, &secret, false)).await;
    let Ok(Ok(request)) = request else {
        return error_response(ServerError::Store);
    };
    let url = request.authorize_url.clone();
    let Ok(mut pending) = state.pending_auths.lock() else {
        return error_response(ServerError::Store);
    };
    pending.insert(request, now());
    axum::response::Redirect::to(&url).into_response()
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

async fn ui_callback(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let (Some(config), Some(secret)) = (&state.oidc, &state.oidc_client_secret) else {
        return error_response(ServerError::Store);
    };
    let pending = {
        let Ok(mut pending) = state.pending_auths.lock() else {
            return error_response(ServerError::Store);
        };
        pending.take(&query.state, now())
    };
    let Some(pending) = pending else {
        return (StatusCode::UNAUTHORIZED, "unknown state").into_response();
    };
    let config = config.clone();
    let secret = secret.clone();
    let code = query.code.clone();
    let principal = tokio::task::spawn_blocking(move || {
        crate::oidc::exchange_code(&config, &secret, &pending, &code)
    })
    .await;
    let Ok(Ok(principal)) = principal else {
        return (StatusCode::UNAUTHORIZED, "login failed").into_response();
    };
    match crate::ui::store_session(&ui_session, principal, now()).await {
        Ok(()) => axum::response::Redirect::to("/ui/audit").into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct LogoutForm {
    csrf: String,
}

async fn ui_logout(
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Form(form): Form<LogoutForm>,
) -> Response {
    // Logout is state-changing: require the CSRF token like
    // every other UI POST.
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    if !csrf_ok(&csrf, &form.csrf) {
        return (StatusCode::UNAUTHORIZED, "bad csrf token").into_response();
    }
    // Flush deletes the record from the store; the layer then
    // removes the cookie.
    let _ = ui_session.flush().await;
    axum::response::Redirect::to("/ui/login").into_response()
}

async fn ui_pending(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let Ok(mut store) = state.store.lock() else {
        return error_response(ServerError::Store);
    };
    match store.list_pending(now()) {
        Ok(requests) => (
            csrf.clone(),
            axum::response::Html(crate::ui::render_pending_list(
                &requests,
                &csrf_form_token(&csrf),
            )),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

async fn ui_sessions(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let Ok(store) = state.store.lock() else {
        return error_response(ServerError::Store);
    };
    match store.list_sessions(200) {
        Ok(sessions) => (
            csrf.clone(),
            axum::response::Html(crate::ui::render_sessions(
                &sessions,
                &csrf_form_token(&csrf),
                now(),
            )),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct RevokeForm {
    csrf_token: String,
}

async fn ui_revoke(
    State(state): State<AppState>,
    Path(jti): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Form(form): Form<RevokeForm>,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    if !csrf_ok(&csrf, &form.csrf_token) {
        return (StatusCode::UNAUTHORIZED, "bad csrf token").into_response();
    }
    let Ok(mut store) = state.store.lock() else {
        return error_response(ServerError::Store);
    };
    match store.revoke(&jti) {
        Ok(_) => axum::response::Redirect::to("/ui/sessions").into_response(),
        Err(err) => error_response(err),
    }
}

async fn ui_audit(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let Ok(store) = state.store.lock() else {
        return error_response(ServerError::Store);
    };
    match store.recent_audit(200) {
        Ok(entries) => (
            csrf.clone(),
            axum::response::Html(crate::ui::render_audit(&entries, &csrf_form_token(&csrf))),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

async fn ui_executors(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let executors = match state.channel_registry.lock() {
        Ok(registry) => registry.connected(),
        Err(_) => return error_response(ServerError::Store),
    };
    (
        csrf.clone(),
        axum::response::Html(crate::ui::render_executors(
            &executors,
            &csrf_form_token(&csrf),
        )),
    )
        .into_response()
}

/// Move everything dispatch already queued into the priority
/// backlog. Called before choosing each frame to write and
/// again after every send, so a control frame (cancel, stream
/// ack, pong) that arrived while a bulk frame was being
/// written is chosen before bulk frames queued earlier (#223).
fn drain_dispatch(
    queue: &mut PriorityQueue<ChannelFrame>,
    receiver: &std::sync::mpsc::Receiver<ChannelFrame>,
) {
    while let Ok(frame) = receiver.try_recv() {
        queue.push(frame_priority(&frame), frame);
    }
}

/// Offer one executor stream frame to the pending-stream relay
/// and return the frame to send back, if any (#68/#181).
///
/// Queued, duplicate, gap, and malformed chunks are answered
/// with a stream ack at the receiver state, so the executor
/// drops duplicates and resumes from the gap after a channel
/// drop. An unknown command is never acknowledged. A relay
/// consumer that is gone (client disconnect) answers with the
/// highest-priority cancel frame. The final frame records the
/// audit report (deduped by `command_id`, like results) and
/// is answered with the result ack so the executor may drop
/// its buffer, whether or not a relay was still registered.
async fn handle_stream_frame(state: &AppState, frame: ChannelFrame) -> Option<ChannelFrame> {
    use crate::pending_streams::{FinalOutcome, RelayOutcome};

    match frame {
        ChannelFrame::Stream { command_id, chunk } => {
            match state.pending_streams.offer_chunk(&command_id, chunk).await {
                RelayOutcome::Queued { ack }
                | RelayOutcome::Duplicate { ack }
                | RelayOutcome::Gap { ack }
                | RelayOutcome::Malformed { ack } => {
                    Some(ChannelFrame::StreamAck { command_id, ack })
                }
                RelayOutcome::UnknownCommand => None,
                RelayOutcome::ReceiverGone => Some(ChannelFrame::Cancel { command_id }),
            }
        }
        ChannelFrame::StreamFinal {
            command_id,
            stream_final,
            audit,
        } => {
            let _outcome: FinalOutcome = state
                .pending_streams
                .offer_final(&command_id, stream_final, audit.clone())
                .await;
            if let Ok(mut store) = state.store.lock() {
                let _ = store.record_audit(
                    &command_id,
                    &audit.jti,
                    &audit.machine,
                    &audit.user,
                    audit.sudo,
                    &audit.purpose,
                    &audit.command,
                    audit.at,
                );
            }
            Some(ChannelFrame::Ack { command_id })
        }
        _ => None,
    }
}

/// Executor channel endpoint: WebSocket upgrade carrying Noise XK
/// handshake and encrypted frames. Handshake wiring lands next;
/// for now the socket accepts and closes cleanly.
async fn channel(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| handle_channel_socket(socket, state))
}

#[allow(clippy::too_many_lines)]
async fn handle_channel_socket(mut socket: WebSocket, state: AppState) {
    use musecutor_protocol::noise_channel as noise;

    let Some(private_key) = state.channel_private_key.clone() else {
        return;
    };
    let Ok(mut handshake) = noise::coordinator_handshake(&private_key) else {
        return;
    };
    // XK: read initiator hello, write responder, read initiator static.
    let mut buf = vec![0_u8; 4096];
    for step in 0..3 {
        if step % 2 == 0 {
            let Some(Ok(Message::Binary(data))) = socket.recv().await else {
                return;
            };
            if handshake.read_message(&data, &mut []).is_err() {
                return;
            }
        } else {
            let Ok(written) = handshake.write_message(&[], &mut buf) else {
                return;
            };
            if socket
                .send(Message::Binary(buf[..written].to_vec().into()))
                .await
                .is_err()
            {
                return;
            }
        }
    }
    if !handshake.is_handshake_finished() {
        return;
    }
    let Some(remote) = noise::remote_static(&handshake) else {
        return;
    };
    let Ok(mut transport) = noise::into_transport(handshake) else {
        return;
    };
    // First encrypted frame must be Hello naming an allowlisted
    // (machine, user) instance.
    let Some(Ok(Message::Binary(data))) = socket.recv().await else {
        return;
    };
    let Ok(plain) = noise::decrypt_frame(&mut transport, &data) else {
        return;
    };
    let Ok(ChannelFrame::Hello {
        machine,
        user,
        elevation_available,
        ..
    }) = serde_json::from_slice(&plain)
    else {
        return;
    };
    if !state.executor_allowlist.allows(&machine, &user, &remote) {
        return;
    }
    let welcome = ChannelFrame::Welcome { now: now() };
    let Ok(json) = serde_json::to_vec(&welcome) else {
        return;
    };
    let Ok(ciphertext) = noise::encrypt_frame(&mut transport, &json) else {
        return;
    };
    if socket
        .send(Message::Binary(ciphertext.into()))
        .await
        .is_err()
    {
        return;
    }
    let (sender, receiver) = std::sync::mpsc::channel::<ChannelFrame>();
    let notify = Arc::new(tokio::sync::Notify::new());
    let (generation, superseded) = match state.channel_registry.lock() {
        Ok(mut registry) => registry.register(
            &machine,
            &user,
            elevation_available,
            now(),
            sender,
            Arc::clone(&notify),
        ),
        Err(_) => (0, None),
    };
    if superseded.is_some()
        && let Ok(mut store) = state.store.lock()
    {
        let _ = store.record_audit(
            "",
            "",
            &machine,
            &user,
            false,
            "Executor channel reconnect superseded previous connection.",
            "channel-reconnect",
            now(),
        );
    }
    // Pump dispatched frames out and executor frames in. The
    // queue drains unconditionally at the top of every
    // iteration, then the pump waits in `select!` on either an
    // inbound socket frame or the dispatch `Notify`: no
    // polling timeout, and no lost wakeup, because a dispatch
    // during the drain or the inbound handling stores a
    // `Notify` permit that the next wait consumes immediately,
    // and a dispatch racing a ready socket frame is picked up
    // by the next drain either way. Cancelling `socket.recv()`
    // when the `Notify` wins is safe: it is a stream
    // `poll_next`, and the previous 100 ms timeout cancelled
    // it on every idle iteration.
    // Outbound frames wait in a priority backlog, mirroring
    // the executor writer: control first, then stream chunks,
    // results and stream finals, dispatch, file chunks, FIFO
    // within a class. The backlog re-drains after every send,
    // so control arriving mid-write jumps queued bulk; a frame
    // already being written is never preempted.
    let mut outbound = PriorityQueue::default();
    'pump: loop {
        drain_dispatch(&mut outbound, &receiver);
        while let Some(frame) = outbound.pop() {
            let Ok(json) = serde_json::to_vec(&frame) else {
                drain_dispatch(&mut outbound, &receiver);
                continue;
            };
            let Ok(ciphertext) = noise::encrypt_frame(&mut transport, &json) else {
                drain_dispatch(&mut outbound, &receiver);
                continue;
            };
            if socket
                .send(Message::Binary(ciphertext.into()))
                .await
                .is_err()
            {
                break 'pump;
            }
            drain_dispatch(&mut outbound, &receiver);
        }
        let message = tokio::select! {
            () = notify.notified() => continue 'pump,
            message = socket.recv() => message,
        };
        match message {
            Some(Ok(Message::Binary(data))) => {
                if let Ok(mut registry) = state.channel_registry.lock() {
                    registry.touch(&machine, &user, generation, now());
                }
                let Ok(plain) = noise::decrypt_frame(&mut transport, &data) else {
                    break;
                };
                let Ok(frame) = serde_json::from_slice::<ChannelFrame>(&plain) else {
                    break;
                };
                match frame {
                    ChannelFrame::Ping { sequence } => {
                        let pong = ChannelFrame::Pong { sequence };
                        outbound.push(frame_priority(&pong), pong);
                    }
                    ChannelFrame::Result {
                        command_id,
                        response,
                        audit,
                    } => {
                        if let Ok(mut pending) = state.pending_results.lock() {
                            pending.complete(&command_id, (response, audit.clone()));
                        }
                        if let Ok(mut store) = state.store.lock() {
                            // Duplicate resent results dedup by
                            // command_id; Ack is sent either way.
                            let _ = store.record_audit(
                                &command_id,
                                &audit.jti,
                                &audit.machine,
                                &audit.user,
                                audit.sudo,
                                &audit.purpose,
                                &audit.command,
                                audit.at,
                            );
                        }
                        let ack = ChannelFrame::Ack { command_id };
                        outbound.push(frame_priority(&ack), ack);
                    }
                    frame @ (ChannelFrame::Stream { .. } | ChannelFrame::StreamFinal { .. }) => {
                        if let Some(reply) = handle_stream_frame(&state, frame).await {
                            outbound.push(frame_priority(&reply), reply);
                        }
                    }
                    _ => {}
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                // Answer executor keepalive pings so neither
                // direction of the channel idles out at a
                // reverse proxy.
                if socket.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Some(Ok(Message::Close(_)) | Err(_)) | None => break,
            Some(Ok(_)) => {}
        }
    }
    if let Ok(mut registry) = state.channel_registry.lock() {
        registry.unregister(&machine, &user, generation);
    }
}

/// Drain newly expired session requests after each HTTP
/// request and edit their Discord messages to the expired
/// status (#288), mirroring the approval and denial edits.
/// Expiry is lazy, so the edit fires on the first request that
/// applies it; edit failure never affects the response.
async fn drain_expired_notifications(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let response = next.run(request).await;
    let expired = match state.store.lock() {
        Ok(mut store) => store.take_expired_unnotified(),
        Err(_) => Vec::new(),
    };
    if let Some(notifier) = &state.notifier
        && !expired.is_empty()
    {
        let notifier = Arc::clone(notifier);
        tokio::task::spawn_blocking(move || {
            for request in &expired {
                if let Some(message_id) = &request.discord_message_id {
                    let _ = notifier.edit(
                        message_id,
                        &crate::notify::status_message(request, "expired"),
                    );
                }
            }
        });
    }
    response
}

/// Build the public API router. No route can mint a token or assert
/// approval; approval and command routes land in later issues.
pub fn router(state: AppState) -> Router {
    let session_store = state.session_store.clone();
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/session-requests", post(create))
        .route("/v1/session-requests/{request_id}/poll", post(poll))
        .route("/v1/commands", post(command))
        .route("/v1/channel", get(channel))
        .route("/ui/requests/{request_id}", get(ui_request_page))
        .route("/ui/requests/{request_id}/approve", post(ui_approve))
        .route("/ui/requests/{request_id}/deny", post(ui_deny))
        .route("/ui/audit", get(ui_audit))
        .route("/ui/executors", get(ui_executors))
        .route("/ui/sessions", get(ui_sessions))
        .route("/ui/pending", get(ui_pending))
        .route("/ui/logout", post(ui_logout))
        .route("/ui/sessions/{jti}/revoke", post(ui_revoke))
        .route("/ui/login", get(ui_login))
        .route("/ui/callback", get(ui_callback))
        .layer(axum_csrf::CsrfLayer::new(
            axum_csrf::CsrfConfig::default()
                .with_cookie_name("musecutor_csrf")
                .with_cookie_path("/")
                .with_secure(true)
                .with_http_only(true)
                .with_cookie_same_site(axum_csrf::SameSite::Lax)
                .with_prefix_with_host(true),
        ))
        .layer(crate::ui::session_layer(session_store))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            drain_expired_notifications,
        ))
        .with_state(state)
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;
    use crate::tests::{TOKEN, config, request};

    #[test]
    fn concurrent_command_ids_in_one_session_are_unique() {
        // Same session, minted concurrently (the same-second
        // dispatch case): every identifier must be distinct,
        // or pending-result waiters and audit dedup cross-talk.
        let handles: Vec<_> = (0..64)
            .map(|_| {
                std::thread::spawn(|| {
                    (0..64)
                        .map(|_| new_command_id("session-jti").unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut seen = std::collections::HashSet::new();
        for handle in handles {
            for command_id in handle.join().unwrap() {
                assert!(command_id.starts_with("session-jti-"));
                assert!(seen.insert(command_id));
            }
        }
        assert_eq!(seen.len(), 64 * 64);
    }

    #[test]
    fn command_timing_line_carries_stages_and_no_secrets() {
        let line = super::command_timing_line(
            "completed",
            crate::proxy::CommandTiming {
                token_verify: std::time::Duration::from_micros(1500),
                registry: std::time::Duration::from_micros(250),
                proof_verify: std::time::Duration::from_micros(2000),
                nonce: std::time::Duration::from_micros(100),
            },
            std::time::Duration::from_millis(42),
            std::time::Duration::from_millis(50),
        );
        assert_eq!(
            line,
            "command timing outcome=completed token_verify_ms=1.500 registry_ms=0.250 \
             proof_verify_ms=2.000 nonce_ms=0.100 dispatch_wait_ms=42.000 total_ms=50.000"
        );
    }

    #[test]
    fn dispatch_drain_orders_control_before_bulk() {
        // Queued bulk-first, as a backlog behind a blocked send
        // would accumulate: the drain must hand the pump
        // control first, then stream, FIFO within a class.
        let (sender, receiver) = std::sync::mpsc::channel();
        sender
            .send(ChannelFrame::Stream {
                command_id: "c1".to_owned(),
                chunk: musecutor_protocol::stream::StreamChunk::new(
                    musecutor_protocol::stream::OutputStream::Stdout,
                    0,
                    b"x",
                ),
            })
            .unwrap();
        sender
            .send(ChannelFrame::Cancel {
                command_id: "c1".to_owned(),
            })
            .unwrap();
        sender.send(ChannelFrame::Ping { sequence: 7 }).unwrap();
        let mut queue = PriorityQueue::default();
        drain_dispatch(&mut queue, &receiver);
        assert!(matches!(queue.pop(), Some(ChannelFrame::Cancel { .. })));
        assert!(matches!(queue.pop(), Some(ChannelFrame::Ping { .. })));
        assert!(matches!(queue.pop(), Some(ChannelFrame::Stream { .. })));
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn stream_frames_relay_ack_and_final() {
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        let state = test_state(tower_sessions::MemoryStore::default());
        let mut events = state.pending_streams.register("c1").unwrap();
        let chunk = || ChannelFrame::Stream {
            command_id: "c1".to_owned(),
            chunk: StreamChunk::new(OutputStream::Stdout, 0, b"hello"),
        };
        // Queued chunk and its duplicate resend are both
        // acknowledged at the advanced offset; only one event
        // is relayed.
        for _ in 0..2 {
            let reply = handle_stream_frame(&state, chunk()).await;
            let Some(ChannelFrame::StreamAck { command_id, ack }) = reply else {
                panic!("stream ack expected");
            };
            assert_eq!(command_id, "c1");
            assert_eq!(ack.next_offset, 5);
        }
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_streams::StreamEvent::Chunk(_))
        ));
        // Unknown commands are never acknowledged.
        let unknown = ChannelFrame::Stream {
            command_id: "nope".to_owned(),
            chunk: StreamChunk::new(OutputStream::Stdout, 0, b"x"),
        };
        assert!(handle_stream_frame(&state, unknown).await.is_none());
        // The final frame relays, records audit, and is acked.
        let reply = handle_stream_frame(
            &state,
            ChannelFrame::StreamFinal {
                command_id: "c1".to_owned(),
                stream_final: StreamFinal {
                    exit_code: Some(0),
                    timed_out: false,
                    cancelled: false,
                    stdout_bytes: 5,
                    stderr_bytes: 0,
                    stdout_sha384_hex: "ab".to_owned(),
                    stderr_sha384_hex: "cd".to_owned(),
                },
                audit: AuditReport {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                    sudo: false,
                    purpose: "Test.".to_owned(),
                    command: "true".to_owned(),
                    at: 0,
                },
            },
        )
        .await;
        assert!(matches!(reply, Some(ChannelFrame::Ack { .. })));
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_streams::StreamEvent::Final { complete: true, .. })
        ));
    }

    #[tokio::test]
    async fn collect_stream_assembles_chunks_and_marks_incomplete() {
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        use crate::pending_streams::StreamEvent;

        let audit = || AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            at: 0,
        };
        let final_frame = |stdout_bytes, stderr_bytes| StreamFinal {
            exit_code: Some(3),
            timed_out: false,
            cancelled: false,
            stdout_bytes,
            stderr_bytes,
            stdout_sha384_hex: "ab".to_owned(),
            stderr_sha384_hex: "cd".to_owned(),
        };
        // Complete stream: chunks assemble per stream, final
        // exit state and audit carry through.
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tx.send(StreamEvent::Chunk(StreamChunk::new(
            OutputStream::Stdout,
            0,
            b"hel",
        )))
        .await
        .unwrap();
        tx.send(StreamEvent::Chunk(StreamChunk::new(
            OutputStream::Stderr,
            0,
            b"err",
        )))
        .await
        .unwrap();
        tx.send(StreamEvent::Chunk(StreamChunk::new(
            OutputStream::Stdout,
            3,
            b"lo",
        )))
        .await
        .unwrap();
        tx.send(StreamEvent::Final {
            stream_final: final_frame(5, 3),
            audit: audit(),
            complete: true,
        })
        .await
        .unwrap();
        let (response, report) = super::collect_stream(rx).await.expect("final completes");
        assert_eq!(response.stdout, "hello");
        assert_eq!(response.stderr, "err");
        assert_eq!(response.exit_code, Some(3));
        assert_eq!(report.jti, "j");
        // Incomplete final: partial output is marked with the
        // received and total counts, never presented as whole.
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tx.send(StreamEvent::Chunk(StreamChunk::new(
            OutputStream::Stdout,
            0,
            b"hel",
        )))
        .await
        .unwrap();
        tx.send(StreamEvent::Final {
            stream_final: final_frame(5, 0),
            audit: audit(),
            complete: false,
        })
        .await
        .unwrap();
        let (response, _) = super::collect_stream(rx).await.expect("final completes");
        assert_eq!(response.stdout, "hel");
        assert!(response.stderr.contains("streamed output incomplete"));
        assert!(response.stderr.contains("3 of 5 stdout bytes"));
        // Relay closing without a final completes nothing.
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        drop(tx);
        assert!(super::collect_stream(rx).await.is_none());
    }

    #[tokio::test]
    async fn ndjson_relay_streams_chunks_then_final() {
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        let pending_streams = Arc::new(crate::pending_streams::PendingStreams::default());
        let pending_results =
            Arc::new(Mutex::new(crate::pending_results::PendingResults::default()));
        let events = pending_streams.register("c1");
        let (output_tx, mut output_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let relay = tokio::spawn(super::relay_ndjson(
            None,
            events,
            Arc::clone(&pending_streams),
            Arc::clone(&pending_results),
            "c1".to_owned(),
            std::time::Duration::from_secs(30),
            output_tx,
        ));
        // Binary chunk relays before the final exists: the
        // record arrives while the command is still running.
        pending_streams
            .offer_chunk(
                "c1",
                StreamChunk::new(OutputStream::Stdout, 0, &[0, 159, 255]),
            )
            .await;
        let line = output_rx.recv().await.expect("chunk record");
        let record: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(record["type"], "chunk");
        assert_eq!(record["chunk"]["stream"], "stdout");
        assert_eq!(record["chunk"]["offset"], 0);
        pending_streams
            .offer_final(
                "c1",
                StreamFinal {
                    exit_code: Some(0),
                    timed_out: false,
                    cancelled: false,
                    stdout_bytes: 3,
                    stderr_bytes: 0,
                    stdout_sha384_hex: "ab".to_owned(),
                    stderr_sha384_hex: "cd".to_owned(),
                },
                AuditReport {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                    sudo: false,
                    purpose: "Test.".to_owned(),
                    command: "true".to_owned(),
                    at: 0,
                },
            )
            .await;
        let line = output_rx.recv().await.expect("final record");
        let record: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(record["type"], "final");
        assert_eq!(record["complete"], true);
        assert_eq!(record["stream_final"]["stdout_bytes"], 3);
        relay.await.unwrap();
        assert!(output_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn ndjson_relay_deadline_and_disconnect_cancel() {
        use musecutor_protocol::stream::{OutputStream, StreamChunk};

        // Deadline with no completion: one terminal record.
        let pending_streams = Arc::new(crate::pending_streams::PendingStreams::default());
        let pending_results =
            Arc::new(Mutex::new(crate::pending_results::PendingResults::default()));
        let events = pending_streams.register("c1");
        let (output_tx, mut output_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        super::relay_ndjson(
            None,
            events,
            Arc::clone(&pending_streams),
            Arc::clone(&pending_results),
            "c1".to_owned(),
            std::time::Duration::from_millis(10),
            output_tx,
        )
        .await;
        let line = output_rx.recv().await.expect("deadline record");
        let record: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(record["type"], "accepted_no_result");
        assert_eq!(record["command_id"], "c1");

        // Client disconnect: the next chunk's record cannot
        // be delivered, so the relay cancels the registration
        // and a later chunk is unknown (answered cancel by
        // the channel handler while it was registered).
        let events = pending_streams.register("c2");
        let (output_tx, output_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let relay = tokio::spawn(super::relay_ndjson(
            None,
            events,
            Arc::clone(&pending_streams),
            Arc::clone(&pending_results),
            "c2".to_owned(),
            std::time::Duration::from_secs(30),
            output_tx,
        ));
        drop(output_rx);
        pending_streams
            .offer_chunk("c2", StreamChunk::new(OutputStream::Stdout, 0, b"x"))
            .await;
        relay.await.unwrap();
        assert_eq!(
            pending_streams
                .offer_chunk("c2", StreamChunk::new(OutputStream::Stdout, 1, b"y"))
                .await,
            crate::pending_streams::RelayOutcome::UnknownCommand
        );
    }

    #[tokio::test]
    async fn create_requires_bearer_and_accepts_valid() {
        let state = AppState {
            config: Arc::new(config()),
            store: Arc::new(Mutex::new(Store::in_memory().unwrap())),
            notifier: None,
            approval_base: "https://musecutor.example".to_owned(),
            issuer: None,
            session_store: tower_sessions::MemoryStore::default(),
            issuer_signing: None,
            iss: "musecutor".to_owned(),
            oidc: None,
            oidc_client_secret: None,
            pending_auths: Arc::new(Mutex::new(crate::oidc::PendingAuths::default())),
            channel_private_key: None,
            executor_allowlist: Arc::new(
                musecutor_protocol::allowlist::ExecutorAllowlist::default(),
            ),
            channel_registry: Arc::new(Mutex::new(
                crate::channel_registry::ChannelRegistry::default(),
            )),
            pending_results: Arc::new(
                Mutex::new(crate::pending_results::PendingResults::default()),
            ),
            pending_streams: Arc::new(crate::pending_streams::PendingStreams::default()),
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
        };
        let app = router(state);
        let body = serde_json::to_string(&request(false, None)).unwrap();

        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/session-requests")
                    .header("content-type", "application/json")
                    .extension(ConnectInfo(
                        "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // The fixture proof is dated at the test epoch, so a valid
        // create is exercised at store level; here a stale proof
        // must be rejected, not stored.
        let response = app
            .oneshot(
                Request::post("/v1/session-requests")
                    .header("content-type", "application/json")
                    .extension(ConnectInfo(
                        "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn ui_csrf_double_submit() {
        let session_store = tower_sessions::MemoryStore::default();
        let seed = tower_sessions::Session::new(
            None,
            std::sync::Arc::new(session_store.clone()),
            Some(tower_sessions::Expiry::OnInactivity(
                time::Duration::seconds(crate::ui::SESSION_TTL_SECS),
            )),
        );
        crate::ui::store_session(
            &seed,
            crate::ui::Principal {
                subject: "admin".to_owned(),
                groups: std::collections::HashSet::from(["admins".to_owned()]),
                auth_time: now(),
                amr: std::collections::HashSet::from(["pwd".to_owned()]),
            },
            now(),
        )
        .await
        .unwrap();
        seed.save().await.unwrap();
        let session_cookie = seed.id().unwrap().to_string();
        let app = router(test_state(session_store));
        let session_header = format!("musecutor_session={session_cookie}");
        // GET page sets the __Host- CSRF cookie and embeds the
        // authenticity token in the logout form.
        let response = app
            .clone()
            .oneshot(
                Request::get("/ui/audit")
                    .header("cookie", &session_header)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let csrf_cookie = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with("__Host-musecutor_csrf="))
            .expect("csrf cookie set")
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        let form_token = html
            .split("name=csrf value='")
            .nth(1)
            .and_then(|rest| rest.split('\'').next())
            .expect("form token embedded")
            // minijinja HTML-escapes base64 punctuation in the
            // attribute; a browser submits the unescaped value.
            .replace("&#x2f;", "/")
            .replace("&#x2F;", "/")
            .replace("&#x2b;", "+")
            .replace("&#x2B;", "+");
        let logout = |cookie: String, form: String| {
            let app = app.clone();
            async move {
                app.oneshot(
                    Request::post("/ui/logout")
                        .header("cookie", cookie)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        };
        // Bad token rejected even with both cookies.
        assert_eq!(
            logout(
                format!("{session_header}; {csrf_cookie}"),
                "csrf=wrong".to_owned()
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        // Matching double-submit token logs out.
        assert_eq!(
            logout(
                format!("{session_header}; {csrf_cookie}"),
                format!("csrf={}", urlencoding(&form_token))
            )
            .await,
            StatusCode::SEE_OTHER
        );
    }

    #[tokio::test]
    async fn unauthenticated_ui_routes_redirect_to_login() {
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        for path in [
            "/ui/pending",
            "/ui/sessions",
            "/ui/audit",
            "/ui/executors",
            "/ui/requests/some-request",
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(
                response.headers().get(header::LOCATION).unwrap(),
                "/ui/login",
                "{path}"
            );
        }
        for (path, form) in [
            ("/ui/logout", "csrf=x"),
            ("/ui/requests/some-request/approve", "csrf=x&ttl_secs=60"),
            ("/ui/requests/some-request/deny", "csrf=x"),
            ("/ui/sessions/some-jti/revoke", "csrf_token=x"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(
                response.headers().get(header::LOCATION).unwrap(),
                "/ui/login",
                "{path}"
            );
        }
    }

    fn test_state(session_store: tower_sessions::MemoryStore) -> AppState {
        AppState {
            config: Arc::new(config()),
            store: Arc::new(Mutex::new(Store::in_memory().unwrap())),
            notifier: None,
            approval_base: "https://musecutor.example".to_owned(),
            issuer: None,
            session_store,
            issuer_signing: None,
            iss: "musecutor".to_owned(),
            oidc: None,
            oidc_client_secret: None,
            pending_auths: Arc::new(Mutex::new(crate::oidc::PendingAuths::default())),
            channel_private_key: None,
            executor_allowlist: Arc::new(
                musecutor_protocol::allowlist::ExecutorAllowlist::default(),
            ),
            channel_registry: Arc::new(Mutex::new(
                crate::channel_registry::ChannelRegistry::default(),
            )),
            pending_results: Arc::new(
                Mutex::new(crate::pending_results::PendingResults::default()),
            ),
            pending_streams: Arc::new(crate::pending_streams::PendingStreams::default()),
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
        }
    }

    #[derive(Default)]
    struct RecordingNotifier {
        edits: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl crate::notify::Notifier for RecordingNotifier {
        fn send(&self, _message: &str) -> Result<(), String> {
            Ok(())
        }

        fn edit(&self, message_id: &str, message: &str) -> Result<(), String> {
            self.edits
                .lock()
                .unwrap()
                .push((message_id.to_owned(), message.to_owned()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn expiry_edits_discord_message() {
        let notifier = Arc::new(RecordingNotifier::default());
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.notifier = Some(Arc::clone(&notifier) as Arc<dyn crate::notify::Notifier>);
        // Seed a pending request dated at the test epoch, long
        // past its pending expiry by wall-clock time, with a
        // recorded Discord message.
        {
            let mut store = state.store.lock().unwrap();
            store
                .create_request(
                    &config(),
                    TOKEN,
                    &request(false, None),
                    None,
                    None,
                    crate::tests::NOW,
                )
                .unwrap();
            store.set_discord_message_id("req-1", "msg-1").unwrap();
        }
        let app = router(state);
        // Polling applies lazy expiry; the proof is stale so the
        // poll itself is rejected, but the expiry edit must fire.
        let body = serde_json::json!({ "proof": request(false, None).proof }).to_string();
        let response = app
            .oneshot(
                Request::post("/v1/session-requests/req-1/poll")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        // The edit runs on a blocking task; wait for it.
        for _ in 0..100 {
            if !notifier.edits.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let edits = notifier.edits.lock().unwrap().clone();
        assert_eq!(edits.len(), 1);
        assert_eq!(edits[0].0, "msg-1");
        assert!(edits[0].1.contains("expired"), "{}", edits[0].1);
        assert!(edits[0].1.contains("carol@host-b"), "{}", edits[0].1);
    }

    fn urlencoding(value: &str) -> String {
        value
            .bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (byte as char).to_string()
                }
                _ => format!("%{byte:02X}"),
            })
            .collect()
    }
}
