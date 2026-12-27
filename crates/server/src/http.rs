use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_csrf::CsrfToken;
use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::channel::{ChannelFrame, PROTOCOL_VERSION};
use musecutor_protocol::pop::ProofOfPossession;
use musecutor_protocol::priority::{PriorityQueue, frame_priority};
use musecutor_protocol::version::{GIT_COMMIT_DATE, GIT_HASH, VERSION_LABEL};
use serde::{Deserialize, Serialize};

use crate::channel_registry::FrameSource;
use crate::{Config, PollOutcome, ServerError, SessionRequest, Store, lock_unpoisoned};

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
    /// Cached OIDC provider metadata + JWKS (#553).
    pub oidc_metadata: Arc<crate::oidc::ProviderMetadataCache>,
    /// Cap on concurrent login starts (#553).
    pub login_gate: Arc<LoginGate>,
    /// Coordinator Noise static private key, once configured.
    pub channel_private_key: Option<Arc<[u8; 32]>>,
    /// Pinned executor static keys by machine.
    pub executor_allowlist: Arc<musecutor_protocol::allowlist::ExecutorAllowlist>,
    /// Live executor connections.
    pub channel_registry: Arc<Mutex<crate::channel_registry::ChannelRegistry>>,
    /// Cap on concurrent pre-registration channel handshakes.
    pub channel_handshakes: Arc<ChannelHandshakeGate>,
    /// Pending streamed-command relay queues (#68).
    pub pending_streams: Arc<crate::pending_streams::PendingStreams>,
    /// Pending file-transfer relay queues (#58).
    pub pending_transfers: Arc<crate::pending_transfers::PendingTransfers>,
    /// Admitted uploads held between start and chunk
    /// batches (#58).
    pub upload_sessions: UploadSessions,
    /// Trusted proxies whose forwarded-IP headers are honoured
    /// for requestor-IP recording; empty trusts none.
    pub trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
    /// Live invalidation feed for the next UI (#612).
    pub ui_events: Arc<crate::ui_events::UiEvents>,
    /// VAPID keypair for web-push subscriptions (#674), once
    /// configured; without it push opt-in is unavailable.
    pub vapid: Option<Arc<crate::push_subscriptions::VapidKey>>,
}

/// Maximum concurrent pre-registration channel handshakes.
///
/// The channel endpoint is unauthenticated until the Noise XK
/// exchange and allowlist check complete, so without a cap a
/// peer can hold arbitrarily many upgraded sockets and
/// handshake tasks open inside the 15-second handshake
/// deadline (#365). Registered connections do not consume the
/// cap: they are already bounded by the allowlist identities
/// and supersede per identity. 32 concurrent handshakes is
/// already generous for a handful of executors reconnecting
/// at once.
pub const MAX_CONCURRENT_CHANNEL_HANDSHAKES: usize = 32;

/// Longest an upload route waits for one executor
/// acknowledgement: the start acknowledgement, each chunk
/// acknowledgement in a batch, and the completion
/// acknowledgement (#547). The wait holds the upload
/// session lock, so an unbounded wait would block
/// revocation, expiry sweep, and later batches for that
/// transfer forever when the executor goes silent without
/// closing the channel. Expiry answers an `ack_timeout`
/// error record, aborts the transfer on the executor, and
/// releases the held upload; the client resumes by
/// re-running the upload start, which re-admits at the
/// executor's retained offset.
pub const TRANSFER_ACK_DEADLINE: Duration = Duration::from_secs(30);

/// How long an executor instance may stay disconnected
/// before its in-flight command and transfer relays fail
/// with `executor_disconnected` (#599). A channel drop is
/// not executor death: a live executor reconnects after a
/// 1-second initial backoff and resumes unacknowledged
/// chunks (#68/#181), so failing relays on the drop itself
/// would break resume for every transient network blip.
/// Fifteen seconds covers that first reconnect plus its
/// handshake and a short coordinator-side outage (a
/// reverse-proxy restart, a network flap) during which
/// resume should still win; an instance still absent
/// after it is treated as dead and its clients fail
/// promptly instead of waiting out the 130-second relay
/// deadline.
pub const EXECUTOR_DISCONNECT_GRACE: Duration = Duration::from_secs(15);
/// Bound on one channel-pump socket send (#709): a dead peer
/// that stops reading cannot park the pump past this, and the
/// supersede close signal is observed during the send, not
/// only while the pump is idle.
pub const CHANNEL_SEND_DEADLINE: Duration = Duration::from_secs(30);

/// Fail every in-flight relay of an executor instance that
/// disconnected and did not reconnect within
/// [`EXECUTOR_DISCONNECT_GRACE`] (#599): command bodies end
/// with an `executor_disconnected` error record and
/// transfer bodies end through their closed relays. A
/// superseding reconnect registers before the old pump
/// exits, so it never reaches here; an instance that
/// reconnected inside the grace is connected again and
/// untouched. The timer is tagged with the disconnected
/// connection's `generation` and fires only while the
/// current absence is still that disconnect's (#607): a
/// drop that recovered and a later disconnect each own
/// their full grace, so no stale timer truncates a later
/// absence's resume window. Held uploads stay resumable
/// (#550).
fn fail_disconnected_instance(state: &AppState, machine: &str, user: &str, generation: u64) {
    if !lock_unpoisoned(&state.channel_registry).absence_started_by(machine, user, generation) {
        return;
    }
    let commands = state.pending_streams.cancel_instance(machine, user);
    let transfers = state.pending_transfers.cancel_instance(machine, user);
    if !commands.is_empty() || !transfers.is_empty() {
        eprintln!(
            "executor {machine}/{user} disconnected past grace:              failed {} command and {} transfer relays",
            commands.len(),
            transfers.len()
        );
    }
}

/// Receive one transfer relay event within `deadline`.
/// `None` is the deadline expiring with no event; the
/// inner `None` is the relay queue closing.
async fn recv_transfer_event(
    events: &mut tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
    deadline: Duration,
) -> Option<Option<crate::pending_transfers::TransferEvent>> {
    tokio::time::timeout(deadline, events.recv()).await.ok()
}

/// Maximum channel attempts queued waiting for a handshake slot
/// (#553). Bounded so the queue itself cannot grow without
/// limit; attempts past it are refused with 503 and the
/// executor's reconnect backoff retries.
pub const MAX_CHANNEL_HANDSHAKE_WAITERS: usize = 64;

/// How long a queued channel attempt waits for a handshake slot
/// before being refused (#553). Longer than the 15-second
/// handshake deadline, so a full gate of held handshakes drains
/// at least once inside the wait.
pub const CHANNEL_HANDSHAKE_QUEUE_WAIT: Duration = Duration::from_secs(20);

/// Admission gate for pre-registration channel handshakes
/// (#399, #553): a fixed semaphore acquired before the
/// WebSocket upgrade. When every slot is held, attempts queue
/// FIFO for up to [`CHANNEL_HANDSHAKE_QUEUE_WAIT`] instead of
/// being refused outright: refusal let 32 held unauthenticated
/// handshakes block a legitimate executor reconnect for as
/// long as the flood was sustained, while the fair queue puts
/// the reconnect ahead of every later flood attempt and the
/// 15-second handshake deadline guarantees slots keep freeing.
/// The permit is held through registration and released on
/// success, failure, and deadline expiry alike.
#[derive(Debug)]
pub struct ChannelHandshakeGate {
    semaphore: Arc<tokio::sync::Semaphore>,
    waiters: std::sync::atomic::AtomicUsize,
    max_waiters: usize,
    queue_wait: Duration,
}

impl Default for ChannelHandshakeGate {
    fn default() -> Self {
        Self::with_limits(
            MAX_CONCURRENT_CHANNEL_HANDSHAKES,
            MAX_CHANNEL_HANDSHAKE_WAITERS,
            CHANNEL_HANDSHAKE_QUEUE_WAIT,
        )
    }
}

impl ChannelHandshakeGate {
    fn with_limits(capacity: usize, max_waiters: usize, queue_wait: Duration) -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(capacity)),
            waiters: std::sync::atomic::AtomicUsize::new(0),
            max_waiters,
            queue_wait,
        }
    }

    /// Take one handshake slot without waiting, or `None` when
    /// the cap is already full of in-flight handshakes.
    #[must_use]
    pub fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.semaphore).try_acquire_owned().ok()
    }

    /// Take one handshake slot, queueing FIFO behind earlier
    /// attempts when the cap is full. `None` when the waiter
    /// queue is full or no slot frees within the queue wait;
    /// the caller refuses with 503 and executor backoff
    /// retries into a later queue position.
    pub async fn acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        use std::sync::atomic::Ordering;

        if let Some(permit) = self.try_acquire() {
            return Some(permit);
        }
        if self.waiters.fetch_add(1, Ordering::SeqCst) >= self.max_waiters {
            self.waiters.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let permit =
            tokio::time::timeout(self.queue_wait, Arc::clone(&self.semaphore).acquire_owned())
                .await;
        self.waiters.fetch_sub(1, Ordering::SeqCst);
        permit.ok().and_then(Result::ok)
    }
}

/// Maximum concurrent login starts. Each start runs on a
/// blocking thread; without a cap a login flood queues
/// unbounded blocking work even though provider metadata is
/// cached (#553). 16 is generous for a single-approver UI, and
/// a refused start is a retryable 503, not a lockout: slots
/// free as each start completes in milliseconds on a warm
/// metadata cache.
pub const MAX_CONCURRENT_LOGINS: usize = 16;

/// Admission gate for login starts (#553).
#[derive(Debug)]
pub struct LoginGate {
    semaphore: Arc<tokio::sync::Semaphore>,
}

impl Default for LoginGate {
    fn default() -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOGINS)),
        }
    }
}

impl LoginGate {
    /// Take one login-start slot, or `None` when the cap is
    /// already full of in-flight starts.
    #[must_use]
    pub fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.semaphore).try_acquire_owned().ok()
    }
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

/// Current Unix seconds, shared with the next-UI shell handler.
pub(crate) fn now_unix() -> i64 {
    now()
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Mint a unique command identifier for one dispatch.
///
/// `command_id` is the application dedup key for the pending
/// stream relay, executor final buffering, and audit recording, so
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
        ServerError::Store | ServerError::DatabaseTooNew { .. } => {
            (StatusCode::INTERNAL_SERVER_ERROR, "store")
        }
        ServerError::Coded(code) => (
            match code {
                "root_refused" => StatusCode::FORBIDDEN,
                "transfer_id_conflict" => StatusCode::CONFLICT,
                _ => StatusCode::BAD_REQUEST,
            },
            code,
        ),
    };
    (status, Json(ErrorBody { error })).into_response()
}

/// Fan one web-push payload out to every stored subscription
/// on a blocking task (#675, #771): subscriptions are listed
/// under the store lock, sends run outside it, and endpoints
/// the push service reports gone (404/410) are pruned.
/// Failure never blocks the caller — request creation,
/// approval, denial, and expiry all proceed regardless.
fn spawn_push(state: &AppState, payload: Vec<u8>, ttl_secs: i64) {
    let Some(vapid) = &state.vapid else {
        return;
    };
    let vapid = Arc::clone(vapid);
    let store = Arc::clone(&state.store);
    tokio::task::spawn_blocking(move || {
        let subscriptions = lock_unpoisoned(&store)
            .list_push_subscriptions()
            .unwrap_or_default();
        crate::push_send::deliver(
            &subscriptions,
            |subscription| {
                crate::push_send::send_one(&vapid, subscription, &payload, ttl_secs, now())
            },
            |endpoint| {
                let _ = lock_unpoisoned(&store).prune_push_subscription(endpoint);
            },
        );
    });
}

/// Resolve push (#771): tell every subscription the request
/// resolved so the service worker closes its pending
/// notification even with no tab open. The payload carries
/// only the request identifier and a resolved marker.
fn spawn_resolved_push(state: &AppState, request_id: &str) {
    spawn_push(
        state,
        crate::push_send::resolved_payload(request_id),
        crate::push_send::RESOLVED_PUSH_TTL_SECS,
    );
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
    // Nothing is logged before the master-token check inside
    // create_request passes (#553): this route is reachable
    // unauthenticated, and per-attempt log lines would give a
    // flood unbounded log volume. The requestor-IP line and
    // the malformed-forwarded-for warning are emitted on
    // success below.
    let client_ip = resolved.client_ip.to_string();
    let peer_ip = resolved.peer_ip.to_string();
    // Proof verification runs outside the store lock (#552):
    // prepare under the lock, verify dual signatures
    // lock-free, then record the nonce and insert under the
    // lock again.
    let prepared =
        lock_unpoisoned(&state.store).prepare_create(&state.config, token, &request, now());
    let result = prepared.and_then(|prepared| {
        crate::verify_prepared_create(&prepared, &request, now())?;
        lock_unpoisoned(&state.store).finish_create(
            &prepared,
            &request,
            Some(&client_ip),
            Some(&peer_ip),
            now(),
        )
    });
    match result {
        Ok(stored) => {
            state
                .ui_events
                .bump(&[crate::ui_events::UiEventKind::Pending]);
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
            if let Some(notifier) = &state.notifier {
                let notifier = Arc::clone(notifier);
                let store = Arc::clone(&state.store);
                let message = crate::notify::session_request_message(&stored, &state.approval_base);
                let request_id = stored.request_id.clone();
                tokio::task::spawn_blocking(move || {
                    if let Ok(Some(message_id)) = notifier.send_with_id(&message) {
                        let _ = lock_unpoisoned(&store)
                            .set_discord_message_id(&request_id, &message_id);
                    }
                });
            }
            // Web-push (#675) beside the Discord ping.
            spawn_push(
                &state,
                crate::push_send::pending_payload(&stored),
                crate::push_send::PUSH_TTL_SECS,
            );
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
    // Proof verification runs outside the store lock (#552),
    // like session-request creation.
    let prepared = lock_unpoisoned(&state.store).prepare_poll(
        &state.config,
        token,
        &request_id,
        &poll.proof,
        now(),
    );
    let result: Result<PollOutcome, ServerError> = prepared.and_then(|prepared| {
        crate::verify_prepared_poll(&prepared, &request_id, &poll.proof, now())?;
        lock_unpoisoned(&state.store).finish_poll(&request_id, &poll.proof, now())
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

/// One NDJSON relay line for a stream event (#68): chunk
/// records carry the protocol chunk unchanged (stream, byte
/// offset, base64url data, binary-safe), and the final record
/// carries the stream final, audit report, and whether every
/// counted byte was received.
fn stream_event_line(event: &crate::pending_streams::StreamEvent) -> axum::body::Bytes {
    use crate::pending_streams::StreamEvent;
    let value = match event {
        StreamEvent::Chunk(chunk) => serde_json::json!({"type": "chunk", "chunk": chunk}),
        StreamEvent::Final {
            stream_final,
            audit,
            complete,
        } => serde_json::json!({
            "type": "final",
            "stream_final": stream_final,
            "audit": audit,
            "complete": complete,
        }),
    };
    let mut line = serde_json::to_vec(&value).unwrap_or_default();
    line.push(b'\n');
    axum::body::Bytes::from(line)
}

/// Relay one dispatched command to the client incrementally
/// over chunked HTTP (#68): stream chunks are written as
/// NDJSON lines as they arrive, never assembled first, so a
/// slow command's output reaches the client while it runs
/// and the bounded relay queue backpressures the executor
/// when the client is slow. Streaming is the only output
/// mode: rejections arrive as a stderr marker chunk and a
/// final with no exit code, like any other command end. One
/// deadline of the 120-second command cap (#545) plus a
/// 10-second grace covers the wait; expiry ends the body
/// with an explicit error line. A client disconnect is
/// noticed through the line channel closing, even while the
/// command is silent. Disconnect and deadline both dispatch
/// an explicit `Cancel` frame to the executor (#546) and
/// cancel the relay registration, instead of waiting for a
/// next chunk that may never come; revocation dispatches its
/// own cancel and ends the body through the closed relay.
fn command_relay_response(
    state: &AppState,
    command_id: String,
    session: crate::pending_streams::RelaySession,
    stream_events: tokio::sync::mpsc::Receiver<crate::pending_streams::StreamEvent>,
    timing: crate::proxy::CommandTiming,
    dispatch_started: Instant,
    started: Instant,
) -> Response {
    let (line_tx, line_rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(8);
    let pending_streams = Arc::clone(&state.pending_streams);
    let channel_registry = Arc::clone(&state.channel_registry);
    tokio::spawn(async move {
        let mut stream_events = Some(stream_events);
        let deadline = tokio::time::sleep(Duration::from_secs(
            musecutor_protocol::types::MAX_COMMAND_TIMEOUT_SECS + 10,
        ));
        tokio::pin!(deadline);
        let outcome = loop {
            tokio::select! {
                event = async {
                    match &mut stream_events {
                        Some(events) => events.recv().await,
                        None => std::future::pending().await,
                    }
                } => match event {
                    Some(event @ crate::pending_streams::StreamEvent::Chunk(_)) => {
                        if line_tx.send(stream_event_line(&event)).await.is_err() {
                            break "client_disconnected";
                        }
                    }
                    Some(event @ crate::pending_streams::StreamEvent::Final { .. }) => {
                        let _ = line_tx.send(stream_event_line(&event)).await;
                        break "completed";
                    }
                    None => {
                        // The relay registration was dropped
                        // under the command: session revocation
                        // cancelled it (#428), or the relay
                        // queue stayed full past the offer
                        // deadline and the relay was cancelled
                        // as stalled (#547). End the body
                        // promptly with an explicit error
                        // instead of waiting out the deadline;
                        // the executor already got the cancel
                        // frame from the cancelling path.
                        let error = if pending_streams.take_disconnected(&command_id) {
                            "executor_disconnected"
                        } else if pending_streams.take_stalled(&command_id) {
                            "relay_stalled"
                        } else {
                            "session_revoked"
                        };
                        let mut line = serde_json::to_vec(&serde_json::json!({
                            "type": "error",
                            "error": error,
                            "command_id": command_id,
                        }))
                        .unwrap_or_default();
                        line.push(b'\n');
                        let _ = line_tx.send(axum::body::Bytes::from(line)).await;
                        break error;
                    }
                },
                () = line_tx.closed() => {
                    break "client_disconnected";
                }
                () = &mut deadline => {
                    let mut line = serde_json::to_vec(&serde_json::json!({
                        "type": "error",
                        "error": "accepted_no_result",
                        "command_id": command_id,
                    }))
                    .unwrap_or_default();
                    line.push(b'\n');
                    let _ = line_tx.send(axum::body::Bytes::from(line)).await;
                    break "accepted_no_result";
                }
            }
        };
        if outcome != "completed" {
            pending_streams.cancel(&command_id);
            // Revocation already dispatched its cancel; every
            // other early end (disconnect, deadline) must tell
            // the executor explicitly, or a silent command
            // runs on to its timeout (#546).
            if outcome != "session_revoked"
                && let Ok(registry) = channel_registry.lock()
            {
                let _ = registry.dispatch(
                    &session.machine,
                    &session.user,
                    ChannelFrame::Cancel {
                        command_id: command_id.clone(),
                    },
                );
            }
        }
        // Clear any stalled mark the body-ending path did
        // not consume, so marks never accumulate (#547).
        pending_streams.take_stalled(&command_id);
        pending_streams.take_disconnected(&command_id);
        log_command_timing(outcome, timing, dispatch_started.elapsed(), started);
    });
    ndjson_response(line_rx)
}

/// Chunked NDJSON response draining a bounded line channel:
/// lines reach the client as the relay produces them, and a
/// slow client backpressures the relay through the channel.
/// Shared by the command relay (#68) and the transfer routes
/// (#58).
fn ndjson_response(line_rx: tokio::sync::mpsc::Receiver<axum::body::Bytes>) -> Response {
    let stream = futures_util::stream::unfold(line_rx, |mut line_rx| async move {
        line_rx
            .recv()
            .await
            .map(|line| (Ok::<_, std::convert::Infallible>(line), line_rx))
    });
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            // Reverse proxies that buffer upstream responses
            // (nginx `proxy_buffering`) would otherwise hold
            // chunk lines until the command ends, defeating
            // incremental output; this header is the canonical
            // per-response opt-out.
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Whether the registry still holds session `jti` active
/// and unexpired at `now`. Callers hold the store lock
/// across this check, relay registration, and dispatch, and
/// revocation flips the record and cancels relays under
/// the same lock, so a dispatch either registers before
/// revocation (and is cancelled by it) or observes the
/// revoked record here and never dispatches (#428).
fn session_still_active(store: &Store, jti: &str, now: i64) -> bool {
    store.registry_record(jti).is_ok_and(|record| {
        record.is_some_and(|record| record.status == "active" && now < record.expires_at)
    })
}

/// Cancel every in-flight relay admitted under session
/// `jti` and dispatch the matching cancel/abort frame to
/// its executor (#428): `Cancel` for commands (the executor
/// kills the process group, elevated commands drop the
/// helper connection), a cancelled `TransferAbort` for
/// downloads and uploads (the executor cancels the download
/// task or deletes the upload temp file). Held uploads are
/// also unregistered so no later batch can dispatch; a
/// batch already dispatching when revocation lands keeps
/// its session lock, so it stays held, its next batch
/// re-checks the registry and is refused, and the expiry
/// sweep unregisters it. Unknown or already-finished work ignores the
/// frames on the executor. Returns how many command and
/// transfer relays were cancelled.
fn cancel_in_flight(state: &AppState, jti: &str) -> (usize, usize) {
    let commands = state.pending_streams.cancel_session(jti);
    for (command_id, session) in &commands {
        {
            let registry = lock_unpoisoned(&state.channel_registry);
            let _ = registry.dispatch(
                &session.machine,
                &session.user,
                ChannelFrame::Cancel {
                    command_id: command_id.clone(),
                },
            );
        }
    }
    let transfers = state.pending_transfers.cancel_session(jti);
    for (transfer_id, session) in &transfers {
        {
            let registry = lock_unpoisoned(&state.channel_registry);
            let _ = registry.dispatch(
                &session.machine,
                &session.user,
                ChannelFrame::TransferAbort {
                    transfer_id: transfer_id.clone(),
                    reason: musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                },
            );
        }
    }
    // Held uploads: unregister and abort every one admitted
    // under the session that is not mid-batch (their relay
    // was already cancelled above, so this abort is a
    // duplicate the executor ignores when the first one
    // landed). A mid-batch upload holds its session lock and
    // stays held; its next batch re-checks the registry and
    // is refused, and the expiry sweep unregisters it.
    let held: Vec<Arc<tokio::sync::Mutex<UploadSession>>> = {
        let mut sessions = lock_unpoisoned(&state.upload_sessions);
        let ids: Vec<String> = sessions
            .iter()
            .filter(|(_, session)| session.try_lock().is_ok_and(|session| session.jti == jti))
            .map(|(id, _)| id.clone())
            .collect();
        ids.iter().filter_map(|id| sessions.remove(id)).collect()
    };
    for session in held {
        if let Ok(session) = session.try_lock() {
            session
                .relay
                .dispatch_abort(musecutor_protocol::transfer::TransferAbortReason::Cancelled);
            session
                .relay
                .pending_transfers
                .cancel(&session.relay.transfer_id);
        }
    }
    (commands.len(), transfers.len())
}

#[allow(clippy::too_many_lines)]
async fn command(State(state): State<AppState>, body: axum::body::Bytes) -> impl IntoResponse {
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
    // Intake limits before proof verification records the
    // nonce (#545): an oversized command or an out-of-cap
    // timeout is refused fast, naming the limit, and the
    // single-use proof is not burned.
    if let Some(refusal) =
        musecutor_protocol::types::command_intake_refusal(&command_json, &parsed.command)
    {
        log_command_timing(
            refusal,
            crate::proxy::CommandTiming::default(),
            Duration::ZERO,
            started,
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": refusal,
                "max_command_json_bytes":
                    musecutor_protocol::types::MAX_COMMAND_JSON_BYTES,
                "max_command_timeout_secs":
                    musecutor_protocol::types::MAX_COMMAND_TIMEOUT_SECS,
                "hint": "longer work runs as a detached job on the executor (run-command --detach) and is polled with job-status/job-output",
            })),
        )
            .into_response();
    }
    // Signature verification runs outside the store lock;
    // the proxy locks only for registry lookup, the
    // still-active re-check, and nonce recording (#552).
    let (result, timing) = crate::proxy::verify_command_timed(
        &state.store,
        issuer,
        &crate::proxy::CommandRequest {
            token: &parsed.token,
            proof: &parsed.proof,
            method: "POST",
            path: "/v1/commands",
            body: &command_json,
        },
        now,
    );
    let claims = match result {
        Ok(claims) => claims,
        Err(err) => {
            log_command_timing("verify_failed", timing, Duration::ZERO, started);
            return error_response(err);
        }
    };
    let record = lock_unpoisoned(&state.store).registry_record(&claims.jti);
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
    // Hold the store lock across the still-active recheck,
    // relay registration, and dispatch (#428): revocation
    // flips the record and cancels relays under the same
    // lock, so this command either registers before
    // revocation and is cancelled by it, or observes the
    // revoked record and never dispatches. Dispatch is a
    // non-blocking queue send, so the lock is brief.
    let store_guard = lock_unpoisoned(&state.store);
    if !session_still_active(&store_guard, &claims.jti, now) {
        return error_response(ServerError::Unauthorized);
    }
    // Register the stream relay before dispatch (#68): the
    // executor's chunks and final frame complete this route,
    // and chunk acknowledgements flow from the channel
    // handler.
    let relay_session = crate::pending_streams::RelaySession {
        jti: claims.jti.clone(),
        machine: claims.scope.machine.clone(),
        user: claims.scope.user.clone(),
    };
    // Display metadata for the next UI's running view
    // (#624), matching the audit entry this command
    // transitions into: session sudo flag, purpose from
    // the proof, argv joined with spaces (the raw command
    // JSON when argv is not a string array, as the
    // executor's rejection audit renders it).
    let running_info = crate::pending_streams::RunningCommandInfo {
        purpose: parsed.proof.payload.purpose.clone(),
        command: {
            // A job operation names itself first, matching
            // the executor audit rendering, so a detach start
            // never reads as the work having finished (#671).
            let argv = parsed
                .command
                .get("argv")
                .and_then(serde_json::Value::as_array)
                .and_then(|argv| {
                    argv.iter()
                        .map(serde_json::Value::as_str)
                        .collect::<Option<Vec<_>>>()
                })
                .map(|argv| argv.join(" "));
            match (
                parsed.command.get("job").and_then(|job| {
                    serde_json::from_value::<musecutor_protocol::job::JobOperation>(job.clone())
                        .ok()
                }),
                argv,
            ) {
                (Some(musecutor_protocol::job::JobOperation::Start), Some(argv)) => {
                    format!("job-start {argv}")
                }
                (Some(operation), _) => format!(
                    "{} {}",
                    operation.name(),
                    operation.id().unwrap_or_default()
                ),
                (None, Some(argv)) => argv,
                (None, None) => parsed.command.to_string(),
            }
        },
        sudo: claims.scope.sudo,
        elevated: parsed.proof.payload.elevate,
        started_at: now,
    };
    let stream_events = match state.pending_streams.register_for_session(
        &command_id,
        relay_session.clone(),
        running_info,
    ) {
        Ok(events) => events,
        // No relay, no dispatch (#396): a full registry is a
        // rate refusal, a duplicate ID a conflict. Dispatching
        // without a relay would strand the client on a wait
        // that can never complete.
        Err(crate::pending_streams::RegisterError::Full) => {
            // Enumerated, distinct from executor_offline and
            // from the session-create rate limit (#560).
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "verified": true,
                    "executed": false,
                    "error": "dispatch_queue_full",
                    "message": "dispatch_queue_full: coordinator command relay queue is full; retry shortly",
                    "machine": claims.scope.machine,
                    "jti": claims.jti,
                })),
            )
                .into_response();
        }
        Err(crate::pending_streams::RegisterError::Duplicate) => {
            return error_response(ServerError::Duplicate);
        }
    };
    let frame = musecutor_protocol::channel::ChannelFrame::Dispatch {
        command_id: command_id.clone(),
        request: Box::new(forward),
    };
    // Route by (machine, user); an elevate-flagged command
    // fails fast when the matching instance advertises no root
    // helper. Unflagged commands in a sudo session still run
    // as the executor user.
    // Enumerated dispatch refusal (#560): an elevate-flagged
    // command to a connected instance with no root helper is
    // elevation_unavailable, not executor_offline; only a
    // missing/closed channel is executor_offline.
    let dispatch_error: Option<(&'static str, &'static str)> = {
        let registry = lock_unpoisoned(&state.channel_registry);
        if parsed.proof.payload.elevate
            && registry.is_connected(&claims.scope.machine, &claims.scope.user)
            && !registry.elevation_available(&claims.scope.machine, &claims.scope.user)
        {
            Some((
                "elevation_unavailable",
                "elevation_unavailable: executor instance has no root helper configured; run without --elevate or configure the helper",
            ))
        } else {
            match registry.dispatch(&claims.scope.machine, &claims.scope.user, frame) {
                Ok(()) => None,
                // Bounded dispatch queue at its cap (#707):
                // enumerated like the relay-registry refusal.
                Err(crate::channel_registry::DispatchError::QueueFull(_)) => Some((
                    "dispatch_queue_full",
                    "dispatch_queue_full: coordinator dispatch queue for this executor is full; retry shortly",
                )),
                Err(crate::channel_registry::DispatchError::Offline(_)) => Some((
                    "executor_offline",
                    "executor_offline: no executor instance is connected for this machine and user; retry when it reconnects",
                )),
            }
        }
    };
    drop(store_guard);
    if dispatch_error.is_none() {
        return command_relay_response(
            &state,
            command_id,
            relay_session,
            stream_events,
            timing,
            Instant::now(),
            started,
        );
    }
    state.pending_streams.cancel(&command_id);
    let (code, message) = dispatch_error.expect("checked above");
    log_command_timing(code, timing, Duration::ZERO, started);
    // Dispatch refused: fail fast, no stale queue.
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "verified": true,
            "executed": false,
            "error": code,
            "message": message,
            "machine": claims.scope.machine,
            "jti": claims.jti,
        })),
    )
        .into_response()
}

/// Upload chunks per chunk-batch request, mirroring the
/// client transport (#337): at the protocol chunk size of
/// 18 KiB raw this bounds one batch near 576 KiB raw, so
/// neither side buffers a whole file and no full-duplex
/// HTTP is required through a buffering proxy.
const TRANSFER_BATCH_CHUNKS: usize = 32;

/// Body of `POST /v1/transfers` (#337, #549, #550),
/// discriminated by `kind`. Both directions carry the
/// command-shaped proof request; the upload body names
/// size and hash, the download body carries the resume
/// offset inside the proof hash. The capability token
/// inside the request plus the proof are the authority,
/// exactly as on the command route.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum TransferStartBody {
    Upload {
        request: musecutor_protocol::transfer::UploadRequest,
    },
    Download {
        request: musecutor_protocol::transfer::DownloadRequest,
    },
}

/// One upload chunk batch, before the proof envelope. The
/// trailer rides the final batch and repeats the start
/// body size and SHA-384.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadBatch {
    chunks: Vec<musecutor_protocol::transfer::TransferChunk>,
    trailer: Option<musecutor_protocol::transfer::TransferTrailer>,
}

fn ndjson_line(value: &serde_json::Value) -> axum::body::Bytes {
    let mut line = serde_json::to_vec(value).unwrap_or_default();
    line.push(b'\n');
    axum::body::Bytes::from(line)
}

/// One NDJSON relay line for a transfer event (#58): ack,
/// chunk, and complete records carry the protocol payload
/// unchanged, and an abort record names the transfer and
/// reason. Terminal records (complete, abort) end the body.
fn transfer_event_line(event: &crate::pending_transfers::TransferEvent) -> axum::body::Bytes {
    use crate::pending_transfers::TransferEvent;

    match event {
        TransferEvent::Ack(ack) => ndjson_line(&serde_json::json!({"type": "ack", "ack": ack})),
        TransferEvent::Chunk(chunk) => {
            ndjson_line(&serde_json::json!({"type": "chunk", "chunk": chunk}))
        }
        TransferEvent::Complete(trailer) => {
            ndjson_line(&serde_json::json!({"type": "complete", "trailer": trailer}))
        }
        TransferEvent::Abort {
            transfer_id,
            reason,
        } => transfer_abort_line(transfer_id, *reason),
    }
}

fn transfer_abort_line(
    transfer_id: &str,
    reason: musecutor_protocol::transfer::TransferAbortReason,
) -> axum::body::Bytes {
    ndjson_line(&serde_json::json!({
        "type": "abort",
        "transfer_id": transfer_id,
        "reason": reason,
    }))
}

fn transfer_error_line(error: &str, transfer_id: &str) -> axum::body::Bytes {
    ndjson_line(&serde_json::json!({
        "type": "error",
        "error": error,
        "transfer_id": transfer_id,
    }))
}

/// NDJSON response body from collected record lines, for
/// the upload start and batch answers: exactly the records
/// the client transport consumes, in order, with the
/// command relay's proxy-buffering opt-out.
fn ndjson_lines_response(lines: Vec<axum::body::Bytes>) -> Response {
    let stream =
        futures_util::stream::iter(lines.into_iter().map(Ok::<_, std::convert::Infallible>));
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Everything a transfer needs to dispatch frames to the
/// executor instance and to end the relay registration,
/// cloned out of the app state.
#[derive(Clone)]
struct TransferRelay {
    channel_registry: Arc<Mutex<crate::channel_registry::ChannelRegistry>>,
    pending_transfers: Arc<crate::pending_transfers::PendingTransfers>,
    machine: String,
    user: String,
    transfer_id: String,
}

impl TransferRelay {
    fn dispatch(&self, frame: ChannelFrame) -> Result<(), crate::channel_registry::DispatchError> {
        lock_unpoisoned(&self.channel_registry).dispatch(&self.machine, &self.user, frame)
    }

    fn dispatch_abort(&self, reason: musecutor_protocol::transfer::TransferAbortReason) {
        let _ = self.dispatch(ChannelFrame::TransferAbort {
            transfer_id: self.transfer_id.clone(),
            reason,
        });
    }
}

/// One admitted upload between its start acknowledgement
/// and completion: the relay event queue, the session and
/// start-body facts batch proofs are verified against, and
/// the last acknowledged offset. Batches for one transfer
/// serialize on this session's mutex; the client transport
/// sends them sequentially.
pub struct UploadSession {
    relay: TransferRelay,
    events: tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
    jti: String,
    purpose: String,
    size: u64,
    sha384: String,
    body: musecutor_protocol::transfer::UploadStart,
    acked: u64,
    expires_at: i64,
}

/// Admitted uploads by transfer ID, held between the start
/// request and the chunk-batch requests (#337 windowed
/// batches instead of one full-duplex body).
pub type UploadSessions =
    Arc<Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<UploadSession>>>>>;

/// Drop admitted uploads whose session has expired,
/// cancelling only their relay registration: the executor
/// retains the upload for fresh-session resume (#550), so
/// no abort frame is dispatched. Runs on transfer route
/// entry so an abandoned upload cannot hold a registration
/// past its session; there is no background sweeper.
fn sweep_expired_uploads(state: &AppState) {
    let expired: Vec<Arc<tokio::sync::Mutex<UploadSession>>> = {
        let mut sessions = lock_unpoisoned(&state.upload_sessions);
        let ids: Vec<String> = sessions
            .iter()
            .filter(|(_, session)| {
                session
                    .try_lock()
                    .is_ok_and(|session| now() >= session.expires_at)
            })
            .map(|(id, _)| id.clone())
            .collect();
        ids.iter().filter_map(|id| sessions.remove(id)).collect()
    };
    for session in expired {
        if let Ok(session) = session.try_lock() {
            session
                .relay
                .pending_transfers
                .cancel(&session.relay.transfer_id);
        }
    }
}

/// Coordinator file-transfer start (#58, shape from #337):
/// `POST /v1/transfers`.
///
/// The JSON body is discriminated by `kind`: both
/// directions carry the command-shaped proof request
/// (#549, #550). Verification and dispatch happen before
/// the response starts, so a refused start is an HTTP
/// status (400 malformed, 401 unauthorized, 403 policy,
/// 409 a relay for the transfer ID is already registered
/// or held under a different body, 503 executor offline),
/// never a streamed record. Replaying a captured start
/// refuses 401 on the proof nonce and dispatches nothing.
///
/// Upload: the response is exactly one NDJSON record, the
/// executor's initial acknowledgement (its retained
/// temp-file length on resume, `0` fresh), or a terminal
/// abort/error record. The admitted upload is then held
/// server-side for windowed chunk batches to
/// `POST /v1/transfers/{transfer_id}/chunks`. A start
/// re-presenting the identical body under a fresh proof —
/// a fresh session included — replaces the held upload and
/// resumes from the executor's retained offset, which is
/// the resume path after a drop between batches or past
/// session expiry; a changed body under a held transfer ID
/// refuses 409 `transfer_id_conflict`.
///
/// Download: the response streams NDJSON chunk records
/// from the body offset (already-received chunks the
/// executor resends dedup in the relay registry), ending
/// with a complete trailer, abort, or error record. A
/// client disconnect aborts the transfer on the executor.
#[allow(clippy::too_many_lines)]
async fn transfer_start(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    sweep_expired_uploads(&state);
    let Some(issuer) = &state.issuer else {
        return error_response(ServerError::Store);
    };
    let Ok(start) = serde_json::from_slice::<TransferStartBody>(&body) else {
        return error_response(ServerError::Malformed);
    };
    // Normalize the two start shapes: both command-shaped
    // proofs, the download body holding the resume offset
    // (#549, #550).
    let (transfer_id, resume_offset, presented_ed, presented_ml, verified) = match &start {
        TransferStartBody::Upload { request } => {
            // Signature verification runs outside the store
            // lock (#552); the still-active re-check below
            // locks again across registration and dispatch.
            let verified = crate::proxy::verify_upload(&state.store, issuer, request, now());
            (
                request.body.transfer_id.clone(),
                0,
                request.session_ed25519_public_key.clone(),
                request.session_ml_dsa_65_public_key.clone(),
                verified,
            )
        }
        TransferStartBody::Download { request } => {
            let verified = crate::proxy::verify_download(&state.store, issuer, request, now());
            (
                request.body.transfer_id.clone(),
                request.body.offset,
                request.session_ed25519_public_key.clone(),
                request.session_ml_dsa_65_public_key.clone(),
                verified,
            )
        }
    };
    let is_download = matches!(start, TransferStartBody::Download { .. });
    let (claims, record) = match verified {
        Ok(verified) => verified,
        Err(err) => return error_response(err),
    };
    // The session public keys in the request must be the
    // registry keys (already enforced before nonce
    // recording in proxy verification, #683; re-checked
    // here so the forwarded keys are never caller-supplied
    // substitutes even if verification changes).
    if presented_ed != Base64UrlUnpadded::encode_string(&record.ed25519_public_key)
        || presented_ml != Base64UrlUnpadded::encode_string(&record.ml_dsa_65_public_key)
    {
        return error_response(ServerError::Unauthorized);
    }
    // Scoped so the store guard is out of the future
    // before the upload acknowledgement await below.
    let (events, relay) = {
        // Hold the store lock across the still-active recheck,
        // relay registration, and dispatch (#428), like the
        // command route: revocation flips the record and
        // cancels relays under the same lock, so this transfer
        // either registers before revocation and is aborted by
        // it, or observes the revoked record and never
        // dispatches.
        let store_guard = lock_unpoisoned(&state.store);
        if !session_still_active(&store_guard, &claims.jti, now()) {
            return error_response(ServerError::Unauthorized);
        }
        // Resume: an admitted upload held under the identical
        // body for the same machine and user is replaced —
        // fresh session included — so the executor's retained
        // temp file answers the new start with its received
        // offset. A held upload under a different body is a
        // transfer-ID conflict; anything else holding the ID
        // is a duplicate.
        if let TransferStartBody::Upload { request } = &start {
            let held = lock_unpoisoned(&state.upload_sessions)
                .get(&transfer_id)
                .cloned();
            if let Some(held) = held {
                let (same_body, same_scope) = held.try_lock().map_or((false, false), |session| {
                    (
                        session.body == request.body,
                        session.relay.machine == claims.scope.machine
                            && session.relay.user == claims.scope.user,
                    )
                });
                if !same_body && same_scope {
                    return error_response(ServerError::Coded("transfer_id_conflict"));
                }
                if !same_body || !same_scope {
                    return error_response(ServerError::Duplicate);
                }
                if !remove_upload_session(&state, &transfer_id, &held) {
                    // A newer attempt replaced the checked
                    // session between the body check and the
                    // removal; it owns the transfer ID now.
                    return error_response(ServerError::Duplicate);
                }
            }
        }
        // Display metadata for the next UI's running view
        // (#661), matching the audit entry this transfer
        // transitions into: direction, purpose from the
        // proof, executor path, session sudo flag, and the
        // declared upload size (a download's size is known
        // only at its completion trailer). The audit
        // identity is minted per attempt, because a
        // transfer ID is reused across resumes and audit
        // dedup is by that identity.
        let Ok(audit_id) = new_command_id(&claims.jti) else {
            return error_response(ServerError::Store);
        };
        let (direction, purpose, path, total_bytes) = match &start {
            TransferStartBody::Upload { request } => (
                musecutor_protocol::transfer::TransferDirection::Upload,
                request.proof.payload.purpose.clone(),
                request.body.path.clone(),
                Some(request.body.size),
            ),
            TransferStartBody::Download { request } => (
                musecutor_protocol::transfer::TransferDirection::Download,
                request.proof.payload.purpose.clone(),
                request.body.path.clone(),
                None,
            ),
        };
        let running_info = crate::pending_transfers::RunningTransferInfo {
            id: audit_id,
            direction,
            purpose,
            path,
            sudo: claims.scope.sudo,
            total_bytes,
            started_at: now(),
        };
        // Register the relay before dispatch, like the command
        // route: executor frames can only arrive for a
        // registered transfer. A download registers at the
        // body's resume offset so resent chunks dedup.
        let events = match state.pending_transfers.register_at_for_session(
            &transfer_id,
            resume_offset,
            crate::pending_transfers::RelaySession {
                jti: claims.jti.clone(),
                machine: claims.scope.machine.clone(),
                user: claims.scope.user.clone(),
            },
            running_info,
        ) {
            Ok(events) => events,
            Err(crate::pending_transfers::RegisterError::Full) => {
                return error_response(ServerError::RateLimited);
            }
            Err(crate::pending_transfers::RegisterError::Duplicate) => {
                return error_response(ServerError::Duplicate);
            }
        };
        let relay = TransferRelay {
            channel_registry: Arc::clone(&state.channel_registry),
            pending_transfers: Arc::clone(&state.pending_transfers),
            machine: claims.scope.machine.clone(),
            user: claims.scope.user.clone(),
            transfer_id: transfer_id.clone(),
        };
        let registry_ed = Base64UrlUnpadded::encode_string(&record.ed25519_public_key);
        let registry_ml = Base64UrlUnpadded::encode_string(&record.ml_dsa_65_public_key);
        let frame = match &start {
            TransferStartBody::Upload { request } => ChannelFrame::UploadStart {
                request: Box::new(musecutor_protocol::transfer::UploadRequest {
                    token: request.token.clone(),
                    proof: request.proof.clone(),
                    body: request.body.clone(),
                    session_ed25519_public_key: registry_ed,
                    session_ml_dsa_65_public_key: registry_ml,
                }),
            },
            TransferStartBody::Download { request } => ChannelFrame::DownloadStart {
                request: Box::new(musecutor_protocol::transfer::DownloadRequest {
                    token: request.token.clone(),
                    proof: request.proof.clone(),
                    body: request.body.clone(),
                    session_ed25519_public_key: registry_ed,
                    session_ml_dsa_65_public_key: registry_ml,
                }),
            },
        };
        if let Err(error) = relay.dispatch(frame) {
            state.pending_transfers.cancel(&transfer_id);
            // Executor offline or dispatch queue full: fail
            // fast, no stale queue, shaped like the command
            // route's enumerated answer (#707).
            let code = match error {
                crate::channel_registry::DispatchError::QueueFull(_) => "dispatch_queue_full",
                crate::channel_registry::DispatchError::Offline(_) => "executor_offline",
            };
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "verified": true,
                    "dispatched": false,
                    "error": code,
                    "machine": claims.scope.machine,
                    "jti": claims.jti,
                    "transfer_id": transfer_id,
                })),
            )
                .into_response();
        }
        (events, relay)
    };
    if is_download {
        let (line_tx, line_rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(8);
        // Expiry bounds the download (#428): the relay task
        // aborts on the executor and ends the body when the
        // session's remaining lifetime runs out, instead of
        // streaming past the approved window.
        let remaining =
            Duration::from_secs(u64::try_from(claims.exp.saturating_sub(now())).unwrap_or(0));
        tokio::spawn(transfer_download_task(relay, events, line_tx, remaining));
        return ndjson_response(line_rx);
    }
    // Upload: hold the admitted upload for chunk batches,
    // then answer with the executor's initial
    // acknowledgement as the single start record.
    let TransferStartBody::Upload { request } = start else {
        return error_response(ServerError::Malformed);
    };
    let session_arc = Arc::new(tokio::sync::Mutex::new(UploadSession {
        relay: relay.clone(),
        events,
        jti: claims.jti.clone(),
        purpose: request.proof.payload.purpose.clone(),
        size: request.body.size,
        sha384: request.body.sha384.clone(),
        body: request.body,
        acked: 0,
        expires_at: claims.exp,
    }));
    // Lock before inserting (#688): a replacement start
    // must never observe a held session whose owning start
    // has not locked it yet, or it would replace this
    // attempt and this attempt's terminal cleanup could
    // then delete the replacement.
    let mut session = session_arc.lock().await;
    lock_unpoisoned(&state.upload_sessions).insert(transfer_id.clone(), Arc::clone(&session_arc));
    // Bounded start-acknowledgement wait (#547): a silent
    // executor must not hold the session lock and the HTTP
    // request forever.
    let event = recv_transfer_event(&mut session.events, TRANSFER_ACK_DEADLINE).await;
    match event {
        Some(Some(crate::pending_transfers::TransferEvent::Ack(ack))) => {
            session.acked = ack.next_offset;
            ndjson_lines_response(vec![transfer_event_line(
                &crate::pending_transfers::TransferEvent::Ack(ack),
            )])
        }
        Some(Some(event @ crate::pending_transfers::TransferEvent::Abort { .. })) => {
            drop(session);
            remove_upload_session(&state, &transfer_id, &session_arc);
            ndjson_lines_response(vec![transfer_event_line(&event)])
        }
        None => {
            relay.dispatch_abort(musecutor_protocol::transfer::TransferAbortReason::Cancelled);
            drop(session);
            remove_upload_session(&state, &transfer_id, &session_arc);
            ndjson_lines_response(vec![transfer_error_line("ack_timeout", &transfer_id)])
        }
        _ => {
            relay.dispatch_abort(musecutor_protocol::transfer::TransferAbortReason::Policy);
            drop(session);
            remove_upload_session(&state, &transfer_id, &session_arc);
            ndjson_lines_response(vec![transfer_error_line("malformed", &transfer_id)])
        }
    }
}

/// Remove the held upload only when the map still holds
/// the exact session instance the caller owns (#688): a
/// finishing start or batch must not delete, or cancel the
/// relay of, a newer session that replaced it under the
/// same transfer ID. Returns whether this call removed
/// (and cancelled) the session.
fn remove_upload_session(
    state: &AppState,
    transfer_id: &str,
    session: &Arc<tokio::sync::Mutex<UploadSession>>,
) -> bool {
    if remove_if_current(&state.upload_sessions, transfer_id, session) {
        state.pending_transfers.cancel(transfer_id);
        true
    } else {
        false
    }
}

/// Identity-checked removal from an ID-keyed map of shared
/// instances: removes and returns `true` only when the
/// stored instance is the caller's (`Arc::ptr_eq`).
fn remove_if_current<T>(
    map: &Mutex<std::collections::HashMap<String, Arc<T>>>,
    id: &str,
    instance: &Arc<T>,
) -> bool {
    let mut map = lock_unpoisoned(map);
    if map.get(id).is_some_and(|held| Arc::ptr_eq(held, instance)) {
        map.remove(id);
        true
    } else {
        false
    }
}

/// Relay one dispatched download to the client: chunk,
/// complete, and abort events stream as NDJSON records;
/// the bounded queues backpressure the executor when the
/// client is slow. A client disconnect aborts the
/// transfer on the executor; the relay registration is
/// dropped on every exit.
async fn transfer_download_task(
    relay: TransferRelay,
    mut events: tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
    line_tx: tokio::sync::mpsc::Sender<axum::body::Bytes>,
    session_remaining: Duration,
) {
    use crate::pending_transfers::TransferEvent;

    let expiry = tokio::time::sleep(session_remaining);
    tokio::pin!(expiry);
    loop {
        tokio::select! {
            () = &mut expiry => {
                // Session expiry bounds the download (#428),
                // like revocation: abort on the executor and
                // end the body with an explicit error record.
                relay.dispatch_abort(
                    musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                );
                let _ = line_tx
                    .send(transfer_error_line("session_expired", &relay.transfer_id))
                    .await;
                break;
            }
            () = line_tx.closed() => {
                relay.dispatch_abort(
                    musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                );
                break;
            }
            event = events.recv() => match event {
                None => {
                    relay.dispatch_abort(
                        musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                    );
                    // A relay cancelled for a full queue
                    // names itself (#547); other closures
                    // (revocation) keep the generic record.
                    let error = if relay.pending_transfers.take_stalled(&relay.transfer_id) {
                        "relay_stalled"
                    } else {
                        "transfer_closed"
                    };
                    let _ = line_tx
                        .send(transfer_error_line(error, &relay.transfer_id))
                        .await;
                    break;
                }
                Some(TransferEvent::Ack(_)) => {
                    relay.dispatch_abort(
                        musecutor_protocol::transfer::TransferAbortReason::Policy,
                    );
                    let _ = line_tx
                        .send(transfer_error_line("malformed", &relay.transfer_id))
                        .await;
                    break;
                }
                Some(event @ TransferEvent::Chunk(_)) => {
                    if line_tx.send(transfer_event_line(&event)).await.is_err() {
                        relay.dispatch_abort(
                            musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                        );
                        break;
                    }
                }
                Some(event @ (TransferEvent::Complete(_) | TransferEvent::Abort { .. })) => {
                    let _ = line_tx.send(transfer_event_line(&event)).await;
                    break;
                }
            },
        }
    }
    relay.pending_transfers.cancel(&relay.transfer_id);
    relay.pending_transfers.take_stalled(&relay.transfer_id);
}

/// One windowed upload chunk batch (#337):
/// `POST /v1/transfers/{transfer_id}/chunks`.
///
/// The body is `{"proof": ProofOfPossession, "batch":
/// {"chunks": [...], "trailer": ...}}`; the proof is
/// dual-signed fresh per batch over the canonical
/// re-serialization of the batch object, bound to the
/// session `jti`, this route path, and the start
/// purpose, verified against the registry session keys
/// before any chunk dispatches, so the transfer ID in the
/// route alone is never authority to inject chunks.
///
/// Chunks dispatch one at a time, each answered by the
/// executor's acknowledgement before the next dispatches:
/// a gap or regressed acknowledgement ends the batch
/// answer with that ack record, and the client resends
/// the remainder (or restarts from the regressed offset)
/// in the next batch. The response is NDJSON ack records
/// ending at end of body, or a terminal complete record
/// once a trailer batch lands the file, or abort/error.
/// An unknown transfer ID is a 404; a refused proof is a
/// 401 and dispatches nothing.
#[allow(clippy::too_many_lines)]
async fn transfer_chunks(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    use crate::pending_transfers::TransferEvent;
    use musecutor_protocol::transfer::TransferAbortReason;

    sweep_expired_uploads(&state);
    let Some(session_arc) = lock_unpoisoned(&state.upload_sessions)
        .get(&transfer_id)
        .cloned()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "unknown_transfer"})),
        )
            .into_response();
    };
    let Ok(envelope) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return error_response(ServerError::Malformed);
    };
    let (Some(proof_value), Some(batch_value)) = (
        envelope.get("proof").cloned(),
        envelope.get("batch").cloned(),
    ) else {
        return error_response(ServerError::Malformed);
    };
    if envelope.as_object().is_none_or(|object| object.len() != 2) {
        return error_response(ServerError::Malformed);
    }
    let (Ok(proof), Ok(batch)) = (
        serde_json::from_value::<ProofOfPossession>(proof_value),
        serde_json::from_value::<UploadBatch>(batch_value.clone()),
    ) else {
        return error_response(ServerError::Malformed);
    };
    let Ok(batch_bytes) = serde_json::to_vec(&batch_value) else {
        return error_response(ServerError::Malformed);
    };
    // Chunk-size intake cap before proof verification
    // records the batch nonce (#545): an oversized chunk is
    // refused by its encoded length, without decoding it
    // and without burning the single-use proof.
    if batch
        .chunks
        .iter()
        .any(|chunk| chunk.data.len() > musecutor_protocol::chunking::MAX_CHUNK_DATA_CHARS)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "chunk_too_large",
                "max_chunk_raw_bytes": musecutor_protocol::chunking::CHUNK_RAW_BYTES,
            })),
        )
            .into_response();
    }
    let mut session = session_arc.lock().await;
    // A replacement start may have replaced this session
    // while the batch waited for its lock (#688); a stale
    // batch must not dispatch on the replaced relay or
    // delete the replacement at its terminal cleanup.
    if !lock_unpoisoned(&state.upload_sessions)
        .get(&transfer_id)
        .is_some_and(|held| Arc::ptr_eq(held, &session_arc))
    {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "unknown_transfer"})),
        )
            .into_response();
    }
    let path = format!("/v1/transfers/{transfer_id}/chunks");
    // Signature verification runs outside the store lock
    // (#552); the proxy locks only for registry lookup, the
    // still-active re-check, and nonce recording.
    let verified = crate::proxy::verify_transfer_batch(
        &state.store,
        &session.jti,
        &proof,
        &path,
        &batch_bytes,
        &session.purpose,
        now(),
    );
    if let Err(err) = verified {
        return error_response(err);
    }
    // Validate the whole batch before dispatching any of
    // it: bounded count, this transfer, non-empty chunks
    // within the start body size, and a trailer only as
    // the start body's own.
    let batch_end = batch
        .chunks
        .last()
        .and_then(musecutor_protocol::transfer::TransferChunk::next_offset);
    let valid = batch.chunks.len() <= TRANSFER_BATCH_CHUNKS
        && batch.chunks.iter().all(|chunk| {
            chunk.transfer_id == transfer_id
                && chunk
                    .next_offset()
                    .is_some_and(|next| next > chunk.offset && next <= session.size)
        })
        && batch.trailer.as_ref().is_none_or(|trailer| {
            trailer.transfer_id == transfer_id
                && trailer.size == session.size
                && trailer.sha384 == session.sha384
                && batch_end.is_none_or(|end| end == session.size)
        });
    if !valid {
        return error_response(ServerError::Malformed);
    }

    let mut lines: Vec<axum::body::Bytes> = Vec::new();
    let mut terminal = false;
    for chunk in batch.chunks {
        let next_offset = chunk.next_offset().unwrap_or(session.acked);
        // Expect this chunk's acknowledgement even when it
        // does not advance (gap or duplicate), registered
        // atomically with dispatch (#710), so the batch
        // answer is deterministic instead of waiting for an
        // ack the relay registry would suppress.
        let dispatched = session
            .relay
            .pending_transfers
            .expect_ack_dispatch(&transfer_id, || {
                session
                    .relay
                    .dispatch(ChannelFrame::TransferChunk { chunk })
            })
            .await;
        if let Some(Err(error)) = dispatched {
            let code = match error {
                crate::channel_registry::DispatchError::QueueFull(_) => "dispatch_queue_full",
                crate::channel_registry::DispatchError::Offline(_) => "executor_offline",
            };
            lines.push(transfer_error_line(code, &transfer_id));
            terminal = true;
            break;
        }
        match recv_transfer_event(&mut session.events, TRANSFER_ACK_DEADLINE).await {
            Some(Some(TransferEvent::Ack(ack))) => {
                session.acked = ack.next_offset;
                let covered = ack.next_offset >= next_offset;
                lines.push(transfer_event_line(&TransferEvent::Ack(ack)));
                if !covered {
                    // Gap or regressed retained state: answer
                    // with this ack; the client resends the
                    // remainder in the next batch. Remaining
                    // chunks in this batch are not
                    // dispatched, they would only gap again.
                    return ndjson_lines_response(lines);
                }
            }
            Some(Some(event @ TransferEvent::Abort { .. })) => {
                lines.push(transfer_event_line(&event));
                terminal = true;
                break;
            }
            None => {
                // No acknowledgement within the deadline
                // (#547): answer ack_timeout and release
                // the held upload instead of holding the
                // session lock forever.
                session.relay.dispatch_abort(TransferAbortReason::Cancelled);
                lines.push(transfer_error_line("ack_timeout", &transfer_id));
                terminal = true;
                break;
            }
            _ => {
                session.relay.dispatch_abort(TransferAbortReason::Policy);
                let error = if session.relay.pending_transfers.take_stalled(&transfer_id) {
                    "relay_stalled"
                } else {
                    "malformed"
                };
                lines.push(transfer_error_line(error, &transfer_id));
                terminal = true;
                break;
            }
        }
    }
    if !terminal {
        if let Some(trailer) = batch.trailer {
            if session.acked < session.size {
                // Trailer before every byte is acknowledged:
                // answer with the current ack and keep the
                // upload held; the client resends from the
                // acknowledged offset with the trailer on
                // its final batch again.
                if lines.is_empty() {
                    lines.push(transfer_event_line(&TransferEvent::Ack(
                        musecutor_protocol::transfer::TransferAck {
                            transfer_id: transfer_id.clone(),
                            next_offset: session.acked,
                        },
                    )));
                }
                return ndjson_lines_response(lines);
            }
            // The completion acknowledgement repeats the full
            // size; expect it atomically with dispatch (#710)
            // so it relays as the landing confirmation.
            let dispatched = session
                .relay
                .pending_transfers
                .expect_ack_dispatch(&transfer_id, || {
                    session
                        .relay
                        .dispatch(ChannelFrame::TransferComplete { trailer })
                })
                .await;
            if matches!(dispatched, Some(Ok(()))) {
                match recv_transfer_event(&mut session.events, TRANSFER_ACK_DEADLINE).await {
                    Some(Some(TransferEvent::Ack(ack))) if ack.next_offset == session.size => {
                        session.acked = ack.next_offset;
                        // The completion acknowledgement is the
                        // executor-confirmed landing (#661):
                        // record the coordinator audit entry
                        // the running card transitions into.
                        if let Some(running) =
                            state.pending_transfers.running_transfer(&transfer_id)
                        {
                            record_transfer_audit(&state, &running, session.size, None);
                        }
                        lines.push(transfer_event_line(&TransferEvent::Ack(ack)));
                        lines.push(transfer_event_line(&TransferEvent::Complete(
                            musecutor_protocol::transfer::TransferTrailer {
                                transfer_id: transfer_id.clone(),
                                size: session.size,
                                sha384: session.sha384.clone(),
                            },
                        )));
                        terminal = true;
                    }
                    Some(Some(TransferEvent::Ack(ack))) => {
                        // Incomplete on the executor: answer
                        // with its received offset and keep
                        // the upload held for resend.
                        session.acked = ack.next_offset;
                        lines.push(transfer_event_line(&TransferEvent::Ack(ack)));
                        return ndjson_lines_response(lines);
                    }
                    Some(Some(event @ TransferEvent::Abort { .. })) => {
                        lines.push(transfer_event_line(&event));
                        terminal = true;
                    }
                    None => {
                        session.relay.dispatch_abort(TransferAbortReason::Cancelled);
                        lines.push(transfer_error_line("ack_timeout", &transfer_id));
                        terminal = true;
                    }
                    _ => {
                        session.relay.dispatch_abort(TransferAbortReason::Policy);
                        let error = if session.relay.pending_transfers.take_stalled(&transfer_id) {
                            "relay_stalled"
                        } else {
                            "malformed"
                        };
                        lines.push(transfer_error_line(error, &transfer_id));
                        terminal = true;
                    }
                }
            } else {
                lines.push(transfer_error_line("executor_offline", &transfer_id));
                terminal = true;
            }
        } else if lines.is_empty() {
            // An empty batch without a trailer still answers
            // with the current acknowledgement, never an
            // empty body the client would read as truncated.
            lines.push(transfer_event_line(&TransferEvent::Ack(
                musecutor_protocol::transfer::TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: session.acked,
                },
            )));
        }
    }
    if terminal {
        drop(session);
        remove_upload_session(&state, &transfer_id, &session_arc);
    }
    ndjson_lines_response(lines)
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

/// Fresh-login redirect for stale-sudo re-authentication
/// (#430): the login route starts a `prompt=login` authorize
/// request and the callback returns to this pending request.
/// `request_id` is server-generated and path-safe; the login
/// route still validates the return path before storing it.
fn stale_sudo_redirect(request_id: &str) -> Response {
    axum::response::Redirect::to(&format!(
        "/ui/login?fresh=1&return_to=/ui/requests/{request_id}?legacy=1"
    ))
    .into_response()
}

/// Cutover (#676): the next UI is canonical, so the old
/// server-rendered entry points redirect to their next-UI
/// equivalents, preserving request deep links. The old pages
/// stay reachable for fallback and testing with an exact
/// `?legacy=1` query; their form action endpoints are
/// unchanged. Deleting them is #677.
#[derive(Deserialize)]
struct LegacyQuery {
    legacy: Option<String>,
}

impl LegacyQuery {
    fn is_legacy(&self) -> bool {
        self.legacy.as_deref() == Some("1")
    }
}

fn next_ui_redirect(path: &str) -> Response {
    axum::response::Redirect::to(path).into_response()
}

async fn ui_request_page(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    Query(query): Query<LegacyQuery>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    if !query.is_legacy() {
        return next_ui_redirect(&format!("/ui/next/requests/{request_id}"));
    }
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    // Fetch under the lock, render after releasing it
    // (#552): HTML rendering never holds the store mutex.
    let request = lock_unpoisoned(&state.store).get_request(&request_id, now());
    match request {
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

/// Why an approval did not land. `FreshAuthRequired` is the
/// stale-second-factor sudo case, which each UI surface
/// answers its own way: the form UI redirects through a
/// fresh provider login (#430), the JSON API returns a 428
/// carrying that redirect for the client to follow (#611,
/// #778).
enum ApproveFailure {
    FreshAuthRequired,
    Error(ServerError),
}

/// Shared approval core for the form and JSON action
/// endpoints (#611): elevation availability, narrowing-only
/// intent validation, minting and notifications are identical
/// on both surfaces; only request decoding and the response
/// shape differ.
fn approve_core(
    state: &AppState,
    session: &crate::ui::Session,
    request_id: &str,
    ttl_secs: i64,
    sudo: bool,
) -> Result<(), ApproveFailure> {
    let Some(issuer) = &state.issuer_signing else {
        return Err(ApproveFailure::Error(ServerError::Store));
    };
    // Intent validation and approval preparation under the
    // lock; signing and notifications outside it (#552), so
    // a slow webhook cannot stall revocation or polls
    // behind this approval.
    let prepared = {
        let mut store = lock_unpoisoned(&state.store);
        // Sudo approval fails fast when the matching executor
        // instance does not advertise elevation availability.
        if sudo {
            let request = store.get_request(request_id, now()).ok().flatten();
            let available = request.as_ref().is_some_and(|request| {
                lock_unpoisoned(&state.channel_registry)
                    .elevation_available(&request.machine, &request.user)
            });
            if !available {
                return Err(ApproveFailure::Error(ServerError::Policy));
            }
        }
        let intent = match crate::ui::approve(
            &mut store,
            session,
            request_id,
            ttl_secs,
            sudo,
            state
                .oidc
                .as_ref()
                .and_then(|config| config.two_factor_acr.as_deref()),
            now(),
        ) {
            Ok(intent) => intent,
            // Stale second factor on a sudo approval is the one
            // Unauthorized `approve` returns (#430). Non-sudo
            // approval never reaches this branch.
            Err(ServerError::Unauthorized) if sudo => {
                return Err(ApproveFailure::FreshAuthRequired);
            }
            Err(err) => return Err(ApproveFailure::Error(err)),
        };
        match store.prepare_approve(&state.config, &intent, &state.iss, now()) {
            Ok(prepared) => (intent, prepared),
            Err(err) => return Err(ApproveFailure::Error(err)),
        }
    };
    let (intent, prepared) = prepared;
    let token = match prepared.sign(issuer) {
        Ok(token) => token,
        Err(err) => return Err(ApproveFailure::Error(err)),
    };
    // Fresh clock sample at finish (#689): a pending
    // expiry that passed during lock-free signing must
    // refuse the mint inside the finish transaction.
    let minted = lock_unpoisoned(&state.store).finish_approve(&intent, &prepared, token, now());
    match minted {
        Ok((jti, _token)) => {
            state.ui_events.bump(&[
                crate::ui_events::UiEventKind::Pending,
                crate::ui_events::UiEventKind::Sessions,
            ]);
            notify_mint(state, &jti, &prepared.request);
            // Close the pending push notification (#771).
            spawn_resolved_push(state, request_id);
            Ok(())
        }
        Err(err) => Err(ApproveFailure::Error(err)),
    }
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
        return (StatusCode::FORBIDDEN, "bad csrf token").into_response();
    }
    match approve_core(
        &state,
        &session,
        &request_id,
        form.ttl_secs,
        form.sudo.is_some(),
    ) {
        Ok(()) => (StatusCode::OK, "approved").into_response(),
        // Send the approver through a fresh provider login and
        // back to this request instead of a dead-end 401 (#430).
        Err(ApproveFailure::FreshAuthRequired) => stale_sudo_redirect(&request_id),
        Err(ApproveFailure::Error(err)) => error_response(err),
    }
}

/// Fire the mint notifications on a blocking task (#552),
/// mirroring the create and deny paths: the webhook calls
/// carry 10-second timeouts and must never run under the
/// store lock or on the approval request path. Failure is
/// silent, as before: the approval already landed.
fn notify_mint(state: &AppState, jti: &str, request: &crate::StoredRequest) {
    let Some(notifier) = &state.notifier else {
        return;
    };
    let notifier = Arc::clone(notifier);
    let store = Arc::clone(&state.store);
    let jti = jti.to_owned();
    let request = request.clone();
    tokio::task::spawn_blocking(move || {
        // Fetch the record in its own scope: a guard bound
        // by `if let` would live across the webhook call and
        // re-create the lock stall this task removes (#552).
        let record = lock_unpoisoned(&store).registry_record(&jti);
        if let Ok(Some(record)) = record {
            let _ = notifier.send(&crate::notify::mint_message(&record));
        }
        if let Some(message_id) = &request.discord_message_id {
            let _ = notifier.edit(
                message_id,
                &crate::notify::status_message(&request, "approved"),
            );
        }
    });
}

/// Shared deny core for the form and JSON action endpoints
/// (#611), including the Discord status edit. Returns
/// whether a pending request actually transitioned to
/// denied (#687): denying a non-pending request changes
/// nothing, bumps nothing, and edits no Discord message,
/// so callers report the real outcome instead of claiming
/// a denial while an approved session is live.
fn deny_core(state: &AppState, request_id: &str) -> Result<bool, ServerError> {
    let mut store = lock_unpoisoned(&state.store);
    let request = store.get_request(request_id, now()).ok().flatten();
    let denied = crate::ui::deny(&mut store, request_id, now())?;
    if !denied {
        return Ok(false);
    }
    state
        .ui_events
        .bump(&[crate::ui_events::UiEventKind::Pending]);
    // Close the pending push notification (#771).
    spawn_resolved_push(state, request_id);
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
    Ok(true)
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
        return (StatusCode::FORBIDDEN, "bad csrf token").into_response();
    }
    match deny_core(&state, &request_id) {
        Ok(true) => (StatusCode::OK, "denied").into_response(),
        Ok(false) => (StatusCode::OK, "not pending; nothing denied").into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    fresh: Option<String>,
    return_to: Option<String>,
}

async fn ui_login(State(state): State<AppState>, Query(query): Query<LoginQuery>) -> Response {
    let (Some(config), Some(secret)) = (&state.oidc, &state.oidc_client_secret) else {
        return error_response(ServerError::Store);
    };
    // Bound concurrent login starts (#553): each runs on a
    // blocking thread, so an unauthenticated flood must not
    // queue unbounded blocking work. Provider metadata is
    // cached, so a start is milliseconds of local work on a
    // warm cache and slots free quickly; refusal is a
    // retryable 503, never a lockout. The pending-auth cap
    // evicts oldest instead of refusing (see PendingAuths).
    let Some(_login_permit) = state.login_gate.try_acquire() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many logins in progress; retry shortly",
        )
            .into_response();
    };
    // Building the authorization request is blocking work
    // (cached provider metadata; a cold cache fetches once,
    // single-flight), like the callback token exchange.
    let config = config.clone();
    let secret = secret.clone();
    let metadata_cache = Arc::clone(&state.oidc_metadata);
    // Fresh second-factor login only on explicit request
    // (#430); the return path is validated to an internal UI
    // path or dropped, never trusted as given. The pending-auth
    // cap above bounds fresh logins like normal ones.
    let fresh = query.fresh.is_some();
    let return_to = query
        .return_to
        .as_deref()
        .and_then(crate::oidc::validated_return_path);
    let request = tokio::task::spawn_blocking(move || {
        crate::oidc::begin_auth(&config, &secret, &metadata_cache, fresh, return_to)
    })
    .await;
    let Ok(Ok(request)) = request else {
        return error_response(ServerError::Store);
    };
    let url = request.authorize_url.clone();
    let mut pending = lock_unpoisoned(&state.pending_auths);
    // Insert always stores the request, evicting the oldest
    // in-flight login at the cap (#553), so the redirect below
    // never carries a state value that was not stored.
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
    let pending = { lock_unpoisoned(&state.pending_auths).take(&query.state, now()) };
    let Some(pending) = pending else {
        return (StatusCode::UNAUTHORIZED, "unknown state").into_response();
    };
    let config = config.clone();
    let secret = secret.clone();
    let metadata_cache = Arc::clone(&state.oidc_metadata);
    let code = query.code.clone();
    let return_to = pending
        .return_to
        .as_deref()
        .and_then(crate::oidc::validated_return_path)
        .unwrap_or_else(|| "/ui/next/audit".to_owned());
    let principal = tokio::task::spawn_blocking(move || {
        crate::oidc::exchange_code(&config, &secret, &metadata_cache, &pending, &code)
    })
    .await;
    let Ok(Ok(principal)) = principal else {
        return (StatusCode::UNAUTHORIZED, "login failed").into_response();
    };
    match crate::ui::store_session(&ui_session, principal, now()).await {
        Ok(()) => axum::response::Redirect::to(&return_to).into_response(),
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
        return (StatusCode::FORBIDDEN, "bad csrf token").into_response();
    }
    // Flush deletes the record from the store; the layer then
    // removes the cookie.
    let _ = ui_session.flush().await;
    axum::response::Redirect::to("/ui/login").into_response()
}

async fn ui_pending(
    State(state): State<AppState>,
    Query(query): Query<LegacyQuery>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    if !query.is_legacy() {
        return next_ui_redirect("/ui/next/pending");
    }
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let requests = lock_unpoisoned(&state.store).list_pending(now());
    match requests {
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
    Query(query): Query<LegacyQuery>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    if !query.is_legacy() {
        return next_ui_redirect("/ui/next/sessions");
    }
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let sessions = lock_unpoisoned(&state.store).list_sessions(200);
    match sessions {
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

/// Shared revoke core for the form and JSON action endpoints
/// (#611).
fn revoke_core(state: &AppState, jti: &str) -> Result<(), ServerError> {
    let mut store = lock_unpoisoned(&state.store);
    store.revoke(jti)?;
    // Cancel in-flight work while still holding the store
    // lock (#428): command and transfer starts register and
    // dispatch under the same lock, so nothing admitted under
    // this session can slip past the flip unregistered.
    // Cancelling is non-blocking queue sends only.
    let _ = cancel_in_flight(state, jti);
    state
        .ui_events
        .bump(&[crate::ui_events::UiEventKind::Sessions]);
    Ok(())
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
        return (StatusCode::FORBIDDEN, "bad csrf token").into_response();
    }
    match revoke_core(&state, &jti) {
        Ok(()) => axum::response::Redirect::to("/ui/sessions?legacy=1").into_response(),
        Err(err) => error_response(err),
    }
}

/// JSON action API for the next UI (#611), mounted under
/// `/ui/next/api/` beside the form endpoints, which stay
/// untouched. Same UI session cookie and CSRF authenticity
/// token discipline; the token travels in the JSON body
/// because `fetch()` posts no form. Unlike the form surface,
/// failures are JSON with a stable machine-readable `error`
/// code and never a redirect the client cannot act on:
/// unauthenticated is 401 `unauthorized`, a bad token is 403
/// `csrf` (authenticated but forbidden, #785), and stale
/// second factor on a sudo approval is 428
/// `fresh_auth_required` carrying the fresh-login `redirect`
/// (returning to the next UI's request page) for the client
/// to navigate to. Fresh authentication is an expected step
/// in a legitimate approval, not an authentication failure,
/// so it must not answer 401: a fronting layer counting
/// unauthorized responses toward bans would otherwise count
/// the approver's own fresh-auth step against them (#778).
/// The same counting argument applies to CSRF failures: an
/// authenticated tab with a stale token is forbidden, not
/// unauthenticated, so it answers 403 (#785).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveJson {
    csrf: String,
    ttl_secs: i64,
    #[serde(default)]
    sudo: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CsrfJson {
    csrf: String,
}

#[derive(Serialize)]
struct StatusBody {
    status: &'static str,
}

#[derive(Serialize)]
struct FreshAuthBody {
    error: &'static str,
    redirect: String,
}

fn json_status(status: &'static str) -> Response {
    (StatusCode::OK, Json(StatusBody { status })).into_response()
}

fn json_error(status: StatusCode, error: &'static str) -> Response {
    (status, Json(ErrorBody { error })).into_response()
}

async fn ui_next_approve(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Json(body): Json<ApproveJson>,
) -> Response {
    let Some(session) = crate::ui::load_session(&ui_session, now()).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !csrf_ok(&csrf, &body.csrf) {
        return json_error(StatusCode::FORBIDDEN, "csrf");
    }
    match approve_core(&state, &session, &request_id, body.ttl_secs, body.sudo) {
        Ok(()) => json_status("approved"),
        Err(ApproveFailure::FreshAuthRequired) => (
            StatusCode::PRECONDITION_REQUIRED,
            Json(FreshAuthBody {
                error: "fresh_auth_required",
                redirect: format!("/ui/login?fresh=1&return_to=/ui/next/requests/{request_id}"),
            }),
        )
            .into_response(),
        Err(ApproveFailure::Error(err)) => error_response(err),
    }
}

async fn ui_next_deny(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Json(body): Json<CsrfJson>,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !csrf_ok(&csrf, &body.csrf) {
        return json_error(StatusCode::FORBIDDEN, "csrf");
    }
    match deny_core(&state, &request_id) {
        Ok(true) => json_status("denied"),
        Ok(false) => json_status("not_pending"),
        Err(err) => error_response(err),
    }
}

async fn ui_next_revoke(
    State(state): State<AppState>,
    Path(jti): Path<String>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Json(body): Json<CsrfJson>,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !csrf_ok(&csrf, &body.csrf) {
        return json_error(StatusCode::FORBIDDEN, "csrf");
    }
    match revoke_core(&state, &jti) {
        Ok(()) => json_status("revoked"),
        Err(err) => error_response(err),
    }
}

async fn ui_next_logout(
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Json(body): Json<CsrfJson>,
) -> Response {
    // Logout is state-changing: require the CSRF token like
    // every other UI POST.
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !csrf_ok(&csrf, &body.csrf) {
        return json_error(StatusCode::FORBIDDEN, "csrf");
    }
    // Flush deletes the record from the store; the layer then
    // removes the cookie.
    let _ = ui_session.flush().await;
    json_status("logged_out")
}

/// Web-push opt-in state for the next UI (#674): whether the
/// coordinator holds a VAPID keypair, and its public key for
/// `pushManager.subscribe`. Authenticated like every snapshot;
/// the private key never leaves the server.
#[derive(Serialize)]
struct PushConfigBody {
    enabled: bool,
    public_key: Option<String>,
}

async fn next_push_config(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
) -> Response {
    if !next_ui_authenticated(&ui_session).await {
        return next_json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    Json(PushConfigBody {
        enabled: state.vapid.is_some(),
        public_key: state
            .vapid
            .as_ref()
            .map(|key| key.public_key_base64url().to_owned()),
    })
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushSubscribeJson {
    csrf: String,
    endpoint: String,
    keys: PushKeysJson,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushKeysJson {
    p256dh: String,
    auth: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushUnsubscribeJson {
    csrf: String,
    endpoint: String,
}

/// Subscribe this browser/device to web-push notifications
/// (#674). Any identity that can log into the UI may
/// subscribe, matching the approver set; the subscription is
/// recorded under the principal subject. Store validation
/// refusals surface as their coded errors.
async fn ui_next_push_subscribe(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Json(body): Json<PushSubscribeJson>,
) -> Response {
    let Some(session) = crate::ui::load_session(&ui_session, now()).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !csrf_ok(&csrf, &body.csrf) {
        return json_error(StatusCode::FORBIDDEN, "csrf");
    }
    if state.vapid.is_none() {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, "push_not_configured");
    }
    match lock_unpoisoned(&state.store).upsert_push_subscription(
        &session.principal.subject,
        &body.endpoint,
        &body.keys.p256dh,
        &body.keys.auth,
        now(),
    ) {
        Ok(()) => json_status("subscribed"),
        Err(err) => error_response(err),
    }
}

/// Unsubscribe one endpoint (#674). Deleting an endpoint that
/// is not stored still succeeds: the caller's goal state is
/// reached either way.
async fn ui_next_push_unsubscribe(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
    Json(body): Json<PushUnsubscribeJson>,
) -> Response {
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !csrf_ok(&csrf, &body.csrf) {
        return json_error(StatusCode::FORBIDDEN, "csrf");
    }
    match lock_unpoisoned(&state.store).delete_push_subscription(&body.endpoint) {
        Ok(_) => json_status("unsubscribed"),
        Err(err) => error_response(err),
    }
}

async fn ui_audit(
    State(state): State<AppState>,
    Query(query): Query<LegacyQuery>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    if !query.is_legacy() {
        return next_ui_redirect("/ui/next/audit");
    }
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    // Bounded page (#552): each entry can carry 128 KiB of
    // recorded output, so 200 entries rendered a ~25 MB page
    // under the store lock; 50 newest entries, fetched under
    // the lock and rendered after releasing it.
    let entries = lock_unpoisoned(&state.store).recent_audit(50);
    match entries {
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
    Query(query): Query<LegacyQuery>,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    if !query.is_legacy() {
        return next_ui_redirect("/ui/next/executors");
    }
    let Some(_session) = crate::ui::load_session(&ui_session, now()).await else {
        return login_redirect();
    };
    let executors = lock_unpoisoned(&state.channel_registry).connected();
    (
        csrf.clone(),
        axum::response::Html(crate::ui::render_executors(
            &executors,
            &csrf_form_token(&csrf),
        )),
    )
        .into_response()
}

/// JSON error for the next-UI snapshot API (#610): `fetch()`
/// callers get a stable machine-readable code, never the login
/// redirect the HTML pages use.
fn next_json_error(status: StatusCode, error: &'static str) -> Response {
    (status, Json(ErrorBody { error })).into_response()
}

/// One pending session request in a next-UI snapshot: exactly
/// the fields the current pending and approval pages show,
/// plus the session-key fingerprint. Key material itself and
/// the Discord message identifier never leave the server.
#[derive(Serialize)]
struct NextRequestSnapshot {
    request_id: String,
    machine: String,
    user: String,
    sudo: bool,
    ttl_secs: i64,
    purpose: String,
    status: &'static str,
    created_at: i64,
    expires_at: i64,
    requestor_ip: Option<String>,
    peer_ip: Option<String>,
    fingerprint: String,
}

impl From<&crate::StoredRequest> for NextRequestSnapshot {
    fn from(request: &crate::StoredRequest) -> Self {
        Self {
            request_id: request.request_id.clone(),
            machine: request.machine.clone(),
            user: request.user.clone(),
            sudo: request.sudo,
            ttl_secs: request.ttl_secs,
            purpose: request.purpose.clone(),
            status: match request.status {
                crate::RequestStatus::Pending => "pending",
                crate::RequestStatus::Denied => "denied",
                crate::RequestStatus::Expired => "expired",
                crate::RequestStatus::Approved => "approved",
            },
            created_at: request.created_at,
            expires_at: request.expires_at,
            requestor_ip: request.requestor_ip.clone(),
            peer_ip: request.peer_ip.clone(),
            fingerprint: crate::ui::fingerprint(request),
        }
    }
}

/// One approved session in a next-UI snapshot: the sessions
/// page fields with the status derived at snapshot time. The
/// minted token, request hash, and session keys never leave
/// the server.
#[derive(Serialize)]
struct NextSessionSnapshot {
    jti: String,
    request_id: String,
    machine: String,
    user: String,
    sudo: bool,
    purpose: String,
    approver_subject: Option<String>,
    approver_username: Option<String>,
    command_count: i64,
    last_command_at: Option<i64>,
    status: &'static str,
    issued_at: i64,
    expires_at: i64,
}

/// One audit entry in a next-UI snapshot: the audit page
/// fields, with recorded output as the stored capped
/// base64url prefixes so the client decodes exactly what the
/// server recorded.
#[derive(Serialize)]
struct NextAuditSnapshot {
    /// Row id; the pagination cursor for older pages (#625).
    id: i64,
    command_id: String,
    jti: String,
    machine: String,
    user: String,
    sudo: bool,
    purpose: String,
    command: String,
    at: i64,
    rejection_reason: Option<String>,
    completion: Option<crate::AuditCompletion>,
}

/// One connected executor in a next-UI snapshot: the
/// executors page fields.
#[derive(Serialize)]
struct NextExecutorSnapshot {
    machine: String,
    user: String,
    elevation_available: bool,
    protocol_version: u32,
    package_version: String,
    connected_at: i64,
    last_seen_at: i64,
}

/// Coordinator build identity in every snapshot envelope
/// (#781): the same version label, git hash, and commit date
/// `--version` prints, embedded at build time, so the next-UI
/// footer can name the running build without an extra request
/// or a runtime-clock date. A build that did not supply the
/// hash/date reports `unknown` for them, as `--version` does.
#[derive(Serialize)]
struct NextBuildSnapshot {
    version: &'static str,
    commit: &'static str,
    date: &'static str,
}

/// Snapshot envelope: `server_time` (Unix seconds) lets the
/// client render countdowns without trusting its own clock,
/// and `build` carries the coordinator build identity (#781).
#[derive(Serialize)]
struct NextSnapshot<T> {
    server_time: i64,
    build: NextBuildSnapshot,
    #[serde(flatten)]
    body: T,
}

impl<T> NextSnapshot<T> {
    fn new(server_time: i64, body: T) -> Self {
        Self {
            server_time,
            build: NextBuildSnapshot {
                version: VERSION_LABEL,
                commit: GIT_HASH,
                date: GIT_COMMIT_DATE,
            },
            body,
        }
    }
}

#[derive(Serialize)]
struct NextPendingBody {
    requests: Vec<NextRequestSnapshot>,
    /// Unix second through which the caller's second factor
    /// counts as fresh for sudo approval, `null` when
    /// re-authentication is required regardless (#629). A
    /// deadline, not a boolean, so the client can flip its
    /// approve button the moment freshness lapses without
    /// refetching. No claim values leave the server.
    sudo_fresh_until: Option<i64>,
}

#[derive(Serialize)]
struct NextRequestBody {
    request: NextRequestSnapshot,
    /// Same freshness deadline as the pending snapshot.
    sudo_fresh_until: Option<i64>,
}

#[derive(Serialize)]
struct NextSessionsBody {
    sessions: Vec<NextSessionSnapshot>,
}

#[derive(Serialize)]
struct NextAuditBody {
    entries: Vec<NextAuditSnapshot>,
    /// Total audit entries retained (rows are never pruned).
    total: i64,
    /// Cursor for the next older page: pass as `before`.
    /// `None` when this page reaches the oldest entry.
    next_before: Option<i64>,
}

#[derive(Serialize)]
struct NextExecutorsBody {
    executors: Vec<NextExecutorSnapshot>,
}

/// Authenticate a next-UI snapshot request with the same UI
/// session cookie as the HTML pages; unauthenticated callers
/// get a JSON 401, never a redirect a `fetch()` cannot act on.
async fn next_ui_authenticated(ui_session: &tower_sessions::Session) -> bool {
    crate::ui::load_session(ui_session, now()).await.is_some()
}

/// The caller's sudo freshness deadline for a snapshot
/// (#629), from the same principal claims and configured
/// `acr` the approval gate checks.
fn next_sudo_fresh_until(state: &AppState, session: &crate::ui::Session, now: i64) -> Option<i64> {
    session.principal.sudo_fresh_until(
        now,
        state
            .oidc
            .as_ref()
            .and_then(|config| config.two_factor_acr.as_deref()),
    )
}

async fn next_pending(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
) -> Response {
    let Some(session) = crate::ui::load_session(&ui_session, now()).await else {
        return next_json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let server_time = now();
    match lock_unpoisoned(&state.store).list_pending(server_time) {
        Ok(requests) => Json(NextSnapshot::new(
            server_time,
            NextPendingBody {
                requests: requests.iter().map(NextRequestSnapshot::from).collect(),
                sudo_fresh_until: next_sudo_fresh_until(&state, &session, server_time),
            },
        ))
        .into_response(),
        Err(err) => error_response(err),
    }
}

async fn next_request(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    ui_session: tower_sessions::Session,
) -> Response {
    let Some(session) = crate::ui::load_session(&ui_session, now()).await else {
        return next_json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let server_time = now();
    match lock_unpoisoned(&state.store).get_request(&request_id, server_time) {
        Ok(Some(request)) => Json(NextSnapshot::new(
            server_time,
            NextRequestBody {
                request: NextRequestSnapshot::from(&request),
                sudo_fresh_until: next_sudo_fresh_until(&state, &session, server_time),
            },
        ))
        .into_response(),
        Ok(None) => next_json_error(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => error_response(err),
    }
}

async fn next_sessions(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
) -> Response {
    if !next_ui_authenticated(&ui_session).await {
        return next_json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let server_time = now();
    match lock_unpoisoned(&state.store).list_sessions(200) {
        Ok(sessions) => Json(NextSnapshot::new(
            server_time,
            NextSessionsBody {
                sessions: sessions
                    .iter()
                    .map(|session| NextSessionSnapshot {
                        jti: session.jti.clone(),
                        request_id: session.request_id.clone(),
                        machine: session.machine.clone(),
                        user: session.user.clone(),
                        sudo: session.sudo,
                        purpose: session.purpose.clone(),
                        approver_subject: session.approver_subject.clone(),
                        approver_username: session.approver_username.clone(),
                        command_count: session.command_count,
                        last_command_at: session.last_command_at,
                        status: match session.effective_status(server_time) {
                            "revoked" => "revoked",
                            "expired" => "expired",
                            _ => "active",
                        },
                        issued_at: session.issued_at,
                        expires_at: session.expires_at,
                    })
                    .collect(),
            },
        ))
        .into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct NextAuditQuery {
    /// Cursor: only entries with a smaller row id.
    before: Option<String>,
    /// Page size, 1..=100; defaults to 50.
    limit: Option<String>,
}

/// Audit snapshot, cursor-paginated (#625): newest page by
/// default, `?before=<id>` for older pages. The cursor is the
/// audit row id, so live inserts never shift a page boundary.
/// `total` counts every retained entry (rows are never
/// pruned); `next_before` is null at the oldest entry.
async fn next_audit(
    State(state): State<AppState>,
    Query(query): Query<NextAuditQuery>,
    ui_session: tower_sessions::Session,
) -> Response {
    if !next_ui_authenticated(&ui_session).await {
        return next_json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let before = match query.before.as_deref().map(str::parse::<i64>) {
        None => None,
        Some(Ok(id)) if id > 0 => Some(id),
        Some(_) => return next_json_error(StatusCode::BAD_REQUEST, "bad_request"),
    };
    let limit = match query.limit.as_deref().map(str::parse::<i64>) {
        None => 50,
        Some(Ok(limit)) if (1..=100).contains(&limit) => limit,
        Some(_) => return next_json_error(StatusCode::BAD_REQUEST, "bad_request"),
    };
    let server_time = now();
    // Fetch one extra row so `next_before` is exact: a page
    // that happens to end at the oldest entry reports null
    // instead of sending the client after an empty page.
    match lock_unpoisoned(&state.store).audit_page(before, limit + 1) {
        Ok((mut entries, total)) => {
            let page_len = usize::try_from(limit).unwrap_or(50);
            let has_older = entries.len() > page_len;
            entries.truncate(page_len);
            let next_before = has_older
                .then(|| entries.last().map(|entry| entry.id))
                .flatten();
            Json(NextSnapshot::new(
                server_time,
                NextAuditBody {
                    entries: entries
                        .into_iter()
                        .map(|entry| NextAuditSnapshot {
                            id: entry.id,
                            command_id: entry.command_id,
                            jti: entry.jti,
                            machine: entry.machine,
                            user: entry.user,
                            sudo: entry.sudo,
                            purpose: entry.purpose,
                            command: entry.command,
                            at: entry.at,
                            rejection_reason: entry.rejection_reason,
                            completion: entry.completion,
                        })
                        .collect(),
                    total,
                    next_before,
                },
            ))
            .into_response()
        }
        Err(err) => error_response(err),
    }
}

/// One in-flight command in a next-UI snapshot (#624):
/// the audit entry's identity and display fields plus
/// start time, received byte totals, and the capped
/// recorded output prefixes in the audit snapshot's
/// base64url encoding, so the client renders live output
/// exactly as audit will record it and keeps one expanded
/// identity across completion.
#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct NextRunningSnapshot {
    command_id: String,
    jti: String,
    machine: String,
    user: String,
    sudo: bool,
    elevated: bool,
    purpose: String,
    command: String,
    started_at: i64,
    stdout_bytes: u64,
    stdout_base64url: Option<String>,
    stdout_truncated: bool,
    stderr_bytes: u64,
    stderr_base64url: Option<String>,
    stderr_truncated: bool,
}

/// One in-flight transfer in a next-UI snapshot (#661):
/// the audit entry's identity and display fields plus
/// direction, executor path, start time, and confirmed
/// byte progress against the total when known. Metadata
/// only: no file content ever reaches the UI.
#[derive(Serialize)]
struct NextTransferSnapshot {
    /// Audit identity, the same identifier the audit
    /// entry carries on completion.
    id: String,
    transfer_id: String,
    jti: String,
    machine: String,
    user: String,
    sudo: bool,
    direction: musecutor_protocol::transfer::TransferDirection,
    purpose: String,
    path: String,
    started_at: i64,
    bytes: u64,
    total_bytes: Option<u64>,
}

#[derive(Serialize)]
struct NextRunningBody {
    running: Vec<NextRunningSnapshot>,
    transfers: Vec<NextTransferSnapshot>,
}

async fn next_running(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
) -> Response {
    if !next_ui_authenticated(&ui_session).await {
        return next_json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let encode =
        |bytes: &[u8]| (!bytes.is_empty()).then(|| Base64UrlUnpadded::encode_string(bytes));
    let truncated =
        |recorded: &[u8], total: u64| u64::try_from(recorded.len()).unwrap_or(u64::MAX) < total;
    Json(NextSnapshot::new(
        now(),
        NextRunningBody {
            running: state
                .pending_streams
                .running_snapshot()
                .into_iter()
                .map(|running| NextRunningSnapshot {
                    command_id: running.command_id,
                    jti: running.jti,
                    machine: running.machine,
                    user: running.user,
                    sudo: running.info.sudo,
                    elevated: running.info.elevated,
                    purpose: running.info.purpose,
                    command: running.info.command,
                    started_at: running.info.started_at,
                    stdout_bytes: running.stdout_bytes,
                    stdout_truncated: truncated(&running.recorded_stdout, running.stdout_bytes),
                    stdout_base64url: encode(&running.recorded_stdout),
                    stderr_bytes: running.stderr_bytes,
                    stderr_truncated: truncated(&running.recorded_stderr, running.stderr_bytes),
                    stderr_base64url: encode(&running.recorded_stderr),
                })
                .collect(),
            // In-flight transfers ride the running snapshot
            // kind (#661): one invalidation feed and one
            // poll cover commands and transfers alike.
            transfers: state
                .pending_transfers
                .running_snapshot()
                .into_iter()
                .map(|transfer| NextTransferSnapshot {
                    id: transfer.info.id,
                    transfer_id: transfer.transfer_id,
                    jti: transfer.jti,
                    machine: transfer.machine,
                    user: transfer.user,
                    sudo: transfer.info.sudo,
                    direction: transfer.info.direction,
                    purpose: transfer.info.purpose,
                    path: transfer.info.path,
                    started_at: transfer.info.started_at,
                    bytes: transfer.bytes,
                    total_bytes: transfer.info.total_bytes,
                })
                .collect(),
        },
    ))
    .into_response()
}

/// Record one executor-confirmed transfer outcome in the
/// coordinator audit store (#661), under the running
/// card's audit identity, so the card transitions into
/// an identifiable audit entry: the executor's own
/// transfer audit command text (`upload {path} ({size}
/// bytes)` / `download {path}`), purpose, session, and
/// machine/user, with the confirmed byte count and
/// coordinator-measured duration in the completion
/// metadata. `rejection_reason` names the abort reason
/// for an aborted transfer; `None` is a completion.
/// Audit and running bump together once the row lands;
/// running bumps even when the audit write failed, so
/// the card never outlives the relay.
fn record_transfer_audit(
    state: &AppState,
    running: &crate::pending_transfers::RunningTransfer,
    bytes: u64,
    rejection_reason: Option<&str>,
) {
    use musecutor_protocol::transfer::TransferDirection;

    let command = match running.info.direction {
        TransferDirection::Upload => format!(
            "upload {} ({} bytes)",
            running.info.path,
            running.info.total_bytes.unwrap_or(bytes)
        ),
        TransferDirection::Download => format!("download {}", running.info.path),
    };
    let completed = rejection_reason.is_none();
    let completion = crate::AuditCompletion {
        exit_code: completed.then_some(0),
        timed_out: false,
        cancelled: !completed,
        stdout_bytes: bytes,
        stderr_bytes: 0,
        stdout_sha384_hex: None,
        stderr_sha384_hex: None,
        stdout_base64url: None,
        stderr_base64url: None,
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: Some(
            u64::try_from(now().saturating_sub(running.info.started_at).max(0))
                .unwrap_or(0)
                .saturating_mul(1000),
        ),
    };
    let recorded = lock_unpoisoned(&state.store).record_audit(
        &running.info.id,
        &running.jti,
        &running.machine,
        &running.user,
        running.info.sudo,
        &running.info.purpose,
        &command,
        now(),
        Some(&completion),
        rejection_reason,
    );
    if recorded.is_ok() {
        state.ui_events.bump(&[
            crate::ui_events::UiEventKind::Audit,
            crate::ui_events::UiEventKind::Running,
        ]);
    } else {
        state
            .ui_events
            .bump(&[crate::ui_events::UiEventKind::Running]);
    }
}

async fn next_executors(
    State(state): State<AppState>,
    ui_session: tower_sessions::Session,
) -> Response {
    if !next_ui_authenticated(&ui_session).await {
        return next_json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let executors = lock_unpoisoned(&state.channel_registry).connected();
    Json(NextSnapshot::new(
        now(),
        NextExecutorsBody {
            executors: executors
                .into_iter()
                .map(|executor| NextExecutorSnapshot {
                    machine: executor.machine,
                    user: executor.user,
                    elevation_available: executor.elevation_available,
                    protocol_version: executor.protocol_version,
                    package_version: executor.package_version,
                    connected_at: executor.connected_at,
                    last_seen_at: executor.last_seen_at,
                })
                .collect(),
        },
    ))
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
    // Bounded backlog (#707): frames past the cap stay in the
    // bounded dispatch channel, where dispatch refuses
    // `dispatch_queue_full`, instead of accumulating here
    // behind a stalled socket.
    while queue.len() < crate::channel_registry::DISPATCH_QUEUE_CAP {
        let Ok(frame) = receiver.try_recv() else {
            break;
        };
        queue.push(frame_priority(&frame), frame);
    }
}

/// Queue one pump-generated reply (pong, stream/transfer ack)
/// in the bounded outbound backlog (#707). At the cap the
/// reply is dropped: a pong is superseded by the next
/// keepalive, and an ack's frame is resent by the executor
/// after reconnect, so neither loss wedges the transfer.
fn push_outbound(queue: &mut PriorityQueue<ChannelFrame>, frame: ChannelFrame) {
    if queue.len() < crate::channel_registry::DISPATCH_QUEUE_CAP {
        queue.push(frame_priority(&frame), frame);
    }
}

/// Encode one outbound channel frame, naming the real cause
/// on failure (#709): serialization failure and the frame
/// cap are different causes and the log must not assert one
/// for the other.
fn encode_channel_frame(
    transport: &mut musecutor_protocol::noise_channel::TransportState,
    frame: &ChannelFrame,
) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(frame)
        .map_err(|err| format!("channel frame serialization failed: {err}"))?;
    let len = json.len();
    musecutor_protocol::noise_channel::encrypt_frame(transport, &json).map_err(|_| {
        format!(
            "channel frame encode failed: {len} bytes over the {}-byte frame cap",
            musecutor_protocol::noise_channel::MAX_FRAME_BYTES
        )
    })
}

/// Whether a frame is a control frame whose silent drop
/// would lose a cancellation, abort, or acknowledgement
/// (#709).
fn is_control_frame(frame: &ChannelFrame) -> bool {
    matches!(
        frame,
        ChannelFrame::Cancel { .. }
            | ChannelFrame::TransferAbort { .. }
            | ChannelFrame::Ack { .. }
            | ChannelFrame::StreamAck { .. }
            | ChannelFrame::TransferAck { .. }
    )
}

/// Run one pump send bounded by `deadline` and the supersede
/// close signal (#709): neither a dead peer nor a superseded
/// connection can park the pump inside a send. Returns false
/// when the pump should exit.
async fn bounded_pump_send<F>(send: F, close: &tokio::sync::Notify, deadline: Duration) -> bool
where
    F: std::future::Future<Output = Result<(), axum::Error>>,
{
    tokio::select! {
        () = close.notified() => false,
        result = tokio::time::timeout(deadline, send) => {
            matches!(result, Ok(Ok(())))
        }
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
/// highest-priority cancel frame. Frames are bound to the
/// authenticated instance that sent them (#542): a relay
/// admitted for another instance refuses the frame, which is
/// dropped unacknowledged and logged. The final frame records
/// the audit report (deduped by `command_id`, like results)
/// only when it completes a relay admitted for the sending
/// instance and session; an unknown-command final records no
/// audit row, so forged finals cannot grow or falsify the
/// coordinator audit trail, but is still acked so a resent
/// final whose relay already completed drops from the
/// executor buffer.
async fn handle_stream_frame(
    state: &AppState,
    source: &FrameSource,
    frame: ChannelFrame,
) -> Option<ChannelFrame> {
    use crate::pending_streams::{FinalOutcome, RelayOutcome};

    match frame {
        ChannelFrame::Stream { command_id, chunk } => {
            match state
                .pending_streams
                .offer_chunk(source, &command_id, chunk)
                .await
            {
                RelayOutcome::Queued { ack }
                | RelayOutcome::Duplicate { ack }
                | RelayOutcome::Gap { ack }
                | RelayOutcome::Malformed { ack } => {
                    Some(ChannelFrame::StreamAck { command_id, ack })
                }
                RelayOutcome::UnknownCommand => None,
                RelayOutcome::WrongInstance => {
                    eprintln!(
                        "musecutor-server: stream chunk for {command_id} from wrong instance {}/{} dropped",
                        source.machine, source.user
                    );
                    None
                }
                // Gone or stalled (#547): cancel the command
                // on the executor; the relay is already
                // removed either way.
                RelayOutcome::ReceiverGone | RelayOutcome::ReceiverStalled => {
                    Some(ChannelFrame::Cancel { command_id })
                }
            }
        }
        ChannelFrame::StreamFinal {
            command_id,
            stream_final,
            audit,
        } => {
            let outcome: FinalOutcome = state
                .pending_streams
                .offer_final(source, &command_id, stream_final.clone(), audit.clone())
                .await;
            if matches!(outcome, FinalOutcome::WrongInstance) {
                eprintln!(
                    "musecutor-server: stream final for {command_id} from wrong instance {}/{} dropped",
                    source.machine, source.user
                );
                return None;
            }
            // Audit only an identity-verified final that
            // completed (or outlived) its relay; an unknown
            // command records nothing (#542).
            if !matches!(outcome, FinalOutcome::UnknownCommand) {
                // The final frame's completion metadata (exit
                // state, byte counts, output hashes) plus the
                // recorded output prefixes accumulated from
                // relayed chunks (#405) land in the coordinator
                // audit entry beside the executor's report.
                // Duration is coordinator-measured by the relay
                // (#622), registration to final receipt; a
                // rejection ran no process, so it records none.
                let mut completion = crate::AuditCompletion::from(&stream_final);
                if audit.rejection_reason.is_none() {
                    completion.duration_ms = outcome.duration_ms();
                }
                if let FinalOutcome::Queued {
                    recorded_stdout,
                    recorded_stderr,
                    ..
                } = &outcome
                {
                    completion.attach_recorded_output(recorded_stdout, recorded_stderr);
                }
                let recorded = lock_unpoisoned(&state.store).record_audit(
                    &command_id,
                    &audit.jti,
                    &audit.machine,
                    &audit.user,
                    audit.sudo,
                    &audit.purpose,
                    &audit.command,
                    audit.at,
                    Some(&completion),
                    audit.rejection_reason.as_deref(),
                );
                // Audit and running change together: the
                // command leaves the running list as its
                // audit entry lands (#624). Running bumps
                // even when the audit write failed, so the
                // card never outlives the relay.
                if recorded.is_ok() {
                    state.ui_events.bump(&[
                        crate::ui_events::UiEventKind::Audit,
                        crate::ui_events::UiEventKind::Running,
                    ]);
                } else {
                    state
                        .ui_events
                        .bump(&[crate::ui_events::UiEventKind::Running]);
                }
            }
            Some(ChannelFrame::Ack { command_id })
        }
        _ => None,
    }
}

/// Offer one executor transfer frame to the pending-transfer
/// relay and return the frame to send back, if any (#58/#181).
///
/// Queued, duplicate, gap, and malformed download chunks are
/// answered with a transfer ack at the receiver state, so the
/// executor drops duplicates and resumes from the gap after a
/// channel drop. An unknown transfer is never acknowledged.
/// A relay consumer that is gone (client disconnect) answers
/// with a cancelled transfer abort. Upload acknowledgements,
/// completion trailers, and aborts relay toward the client
/// and need no reply. Frames are bound to the authenticated
/// instance that sent them (#542): a relay admitted for
/// another instance refuses the frame, which is dropped
/// unacknowledged and logged, so a forged acknowledgement
/// cannot confirm a landing that never happened.
async fn handle_transfer_frame(
    state: &AppState,
    source: &FrameSource,
    frame: ChannelFrame,
) -> Option<ChannelFrame> {
    use musecutor_protocol::transfer::{TransferAbortReason, TransferAck};

    use crate::pending_transfers::{AckOutcome, ChunkOutcome};

    match frame {
        ChannelFrame::TransferChunk { chunk } => {
            let transfer_id = chunk.transfer_id.clone();
            match state.pending_transfers.offer_chunk(source, chunk).await {
                ChunkOutcome::Queued { ack }
                | ChunkOutcome::Duplicate { ack }
                | ChunkOutcome::Gap { ack }
                | ChunkOutcome::Malformed { ack } => Some(ChannelFrame::TransferAck {
                    ack: TransferAck {
                        transfer_id,
                        next_offset: ack,
                    },
                }),
                ChunkOutcome::UnknownTransfer => None,
                ChunkOutcome::WrongInstance => {
                    eprintln!(
                        "musecutor-server: transfer chunk for {transfer_id} from wrong instance {}/{} dropped",
                        source.machine, source.user
                    );
                    None
                }
                // Gone or stalled (#547): abort the transfer
                // on the executor; the relay is already
                // removed either way.
                ChunkOutcome::ReceiverGone | ChunkOutcome::ReceiverStalled => {
                    Some(ChannelFrame::TransferAbort {
                        transfer_id,
                        reason: TransferAbortReason::Cancelled,
                    })
                }
            }
        }
        ChannelFrame::TransferAck { ack } => {
            let transfer_id = ack.transfer_id.clone();
            match state.pending_transfers.offer_ack(source, ack).await {
                AckOutcome::WrongInstance => {
                    eprintln!(
                        "musecutor-server: transfer ack from wrong instance {}/{} dropped",
                        source.machine, source.user
                    );
                    None
                }
                // A stalled acknowledgement relay is already
                // removed (#547); abort on the executor so
                // it frees the upload instead of holding it
                // for a client that stopped reading.
                AckOutcome::ReceiverStalled => Some(ChannelFrame::TransferAbort {
                    transfer_id,
                    reason: TransferAbortReason::Cancelled,
                }),
                _ => None,
            }
        }
        ChannelFrame::TransferComplete { trailer } => {
            // Capture the running row before the terminal
            // offer removes it (#661).
            let running = state
                .pending_transfers
                .running_transfer(&trailer.transfer_id);
            let size = trailer.size;
            let outcome = state
                .pending_transfers
                .offer_complete(source, trailer)
                .await;
            record_transfer_terminal(state, source, running, outcome, size, None);
            None
        }
        ChannelFrame::TransferAbort {
            transfer_id,
            reason,
        } => {
            let running = state.pending_transfers.running_transfer(&transfer_id);
            let bytes = running.as_ref().map_or(0, |row| row.bytes);
            let outcome = state
                .pending_transfers
                .offer_abort(source, &transfer_id, reason)
                .await;
            let reason = serde_json::to_value(reason)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_else(|| "policy".to_owned());
            record_transfer_terminal(state, source, running, outcome, bytes, Some(&reason));
            None
        }
        _ => None,
    }
}

/// Record one terminal transfer frame's outcome (#661): a
/// queued completion or abort is the executor-confirmed
/// outcome the coordinator audit entry records, under the
/// running row captured before the offer removed it. An
/// unknown or wrong-instance terminal frame records
/// nothing, so a forged completion cannot falsify the
/// trail; a wrong-instance frame is logged and dropped.
fn record_transfer_terminal(
    state: &AppState,
    source: &FrameSource,
    running: Option<crate::pending_transfers::RunningTransfer>,
    outcome: crate::pending_transfers::TerminalOutcome,
    bytes: u64,
    rejection_reason: Option<&str>,
) {
    use crate::pending_transfers::TerminalOutcome;

    match outcome {
        TerminalOutcome::Queued => {
            if let Some(running) = running {
                record_transfer_audit(state, &running, bytes, rejection_reason);
            }
        }
        TerminalOutcome::WrongInstance => {
            eprintln!(
                "musecutor-server: transfer terminal frame from wrong instance {}/{} dropped",
                source.machine, source.user
            );
        }
        _ => {}
    }
}

/// Executor channel endpoint: WebSocket upgrade carrying the
/// Noise XK handshake and encrypted frames.
async fn channel(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    // Cap concurrent pre-registration handshakes before the
    // upgrade (#399): over-cap attempts queue FIFO for a slot
    // instead of being refused outright, so held unauthenticated
    // handshakes cannot lock out an executor reconnect (#553).
    // The permit moves into the socket task and is released
    // once the executor registers, or when the handshake fails.
    let Some(permit) = state.channel_handshakes.acquire().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody { error: "busy" }),
        )
            .into_response();
    };
    // Cap the WebSocket layer at the largest legitimate Noise
    // wire frame, not the 64 MiB/16 MiB library defaults, so an
    // unauthenticated peer cannot make the coordinator buffer a
    // multi-megabyte message before the handshake (#344).
    ws.max_message_size(musecutor_protocol::noise_channel::MAX_WIRE_FRAME_BYTES)
        .max_frame_size(musecutor_protocol::noise_channel::MAX_WIRE_FRAME_BYTES)
        .on_upgrade(move |socket| handle_channel_socket(socket, state, permit))
}

/// The Refused frame for a Hello announcing `actual` protocol
/// version, or `None` when it matches and the channel may
/// register (#539).
fn protocol_refusal(actual: u32) -> Option<ChannelFrame> {
    (actual != PROTOCOL_VERSION).then(|| ChannelFrame::Refused {
        reason: "protocol_version_mismatch".to_owned(),
        expected_protocol_version: PROTOCOL_VERSION,
        actual_protocol_version: actual,
    })
}

/// Pre-registration channel phase: Noise XK, the encrypted
/// Hello, the allowlist check, and the Welcome send. Runs
/// under `HANDSHAKE_DEADLINE` (#365) so an unauthenticated
/// peer cannot hold an upgraded socket open indefinitely
/// before the allowlist check; `None` drops the socket.
async fn channel_handshake(
    socket: &mut WebSocket,
    state: &AppState,
) -> Option<(
    musecutor_protocol::noise_channel::TransportState,
    String,
    String,
    bool,
    u32,
    String,
)> {
    use musecutor_protocol::noise_channel as noise;

    let private_key = state.channel_private_key.clone()?;
    let Ok(mut handshake) = noise::coordinator_handshake(&private_key) else {
        return None;
    };
    // XK: read initiator hello, write responder, read initiator static.
    let mut buf = vec![0_u8; 4096];
    for step in 0..3 {
        if step % 2 == 0 {
            let Some(Ok(Message::Binary(data))) = socket.recv().await else {
                return None;
            };
            if handshake.read_message(&data, &mut []).is_err() {
                return None;
            }
        } else {
            let Ok(written) = handshake.write_message(&[], &mut buf) else {
                return None;
            };
            if socket
                .send(Message::Binary(buf[..written].to_vec().into()))
                .await
                .is_err()
            {
                return None;
            }
        }
    }
    if !handshake.is_handshake_finished() {
        return None;
    }
    let remote = noise::remote_static(&handshake)?;
    let Ok(mut transport) = noise::into_transport(handshake) else {
        return None;
    };
    // First encrypted frame must be Hello naming an allowlisted
    // (machine, user) instance.
    let Some(Ok(Message::Binary(data))) = socket.recv().await else {
        return None;
    };
    let Ok(plain) = noise::decrypt_frame(&mut transport, &data) else {
        return None;
    };
    let Ok(ChannelFrame::Hello {
        machine,
        user,
        elevation_available,
        version,
        protocol_version,
    }) = serde_json::from_slice(&plain)
    else {
        return None;
    };
    if !state.executor_allowlist.allows(&machine, &user, &remote) {
        return None;
    }
    // Lockstep upgrades (#539): a protocol mismatch is refused
    // by name, logged here and reported to the executor in a
    // Refused frame, instead of registering a peer whose frames
    // may not parse. A pre-#539 executor announces no protocol
    // version, which parses as 0.
    if let Some(refused) = protocol_refusal(protocol_version) {
        eprintln!(
            "channel refused for ({machine}, {user}): protocol_version_mismatch, executor protocol {protocol_version} (package {version}), coordinator requires protocol {PROTOCOL_VERSION}; upgrade both in lockstep"
        );
        if let Ok(json) = serde_json::to_vec(&refused)
            && let Ok(ciphertext) = noise::encrypt_frame(&mut transport, &json)
        {
            let _ = socket.send(Message::Binary(ciphertext.into())).await;
        }
        return None;
    }
    let welcome = ChannelFrame::Welcome {
        now: now(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
    };
    let Ok(json) = serde_json::to_vec(&welcome) else {
        return None;
    };
    let Ok(ciphertext) = noise::encrypt_frame(&mut transport, &json) else {
        return None;
    };
    if socket
        .send(Message::Binary(ciphertext.into()))
        .await
        .is_err()
    {
        return None;
    }
    Some((
        transport,
        machine,
        user,
        elevation_available,
        protocol_version,
        version,
    ))
}

#[allow(clippy::too_many_lines)]
async fn handle_channel_socket(
    mut socket: WebSocket,
    state: AppState,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    use musecutor_protocol::noise_channel as noise;

    let handshake = tokio::time::timeout(
        noise::HANDSHAKE_DEADLINE,
        channel_handshake(&mut socket, &state),
    )
    .await;
    let Ok(Some((mut transport, machine, user, elevation_available, protocol_version, version))) =
        handshake
    else {
        return;
    };
    let (sender, receiver) =
        std::sync::mpsc::sync_channel::<ChannelFrame>(crate::channel_registry::DISPATCH_QUEUE_CAP);
    let notify = Arc::new(tokio::sync::Notify::new());
    let (generation, close, superseded) = lock_unpoisoned(&state.channel_registry).register(
        &machine,
        &user,
        elevation_available,
        protocol_version,
        &version,
        now(),
        sender,
        Arc::clone(&notify),
    );
    // Terminate the superseded connection actively (#542):
    // its pump exits on the close signal instead of lingering
    // able to inject frames. `notify_one` stores a permit if
    // that pump is between waits, so the signal is not lost.
    if let Some(superseded_close) = &superseded {
        superseded_close.notify_one();
    }
    let source = FrameSource {
        machine: machine.clone(),
        user: user.clone(),
        generation,
    };
    // Registered: the connection is now bounded by its
    // allowlist identity, so the handshake slot frees for the
    // next reconnect (#399).
    drop(permit);
    state
        .ui_events
        .bump(&[crate::ui_events::UiEventKind::Executors]);
    if superseded.is_some() {
        let recorded = lock_unpoisoned(&state.store).record_audit(
            "",
            "",
            &machine,
            &user,
            false,
            "Executor channel reconnect superseded previous connection.",
            "channel-reconnect",
            now(),
            None,
            None,
        );
        if recorded.is_ok() {
            state
                .ui_events
                .bump(&[crate::ui_events::UiEventKind::Audit]);
        }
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
    // stream finals, dispatch, file chunks, FIFO
    // within a class. The backlog re-drains after every send,
    // so control arriving mid-write jumps queued bulk; a frame
    // already being written is never preempted.
    let mut outbound = PriorityQueue::default();
    'pump: loop {
        drain_dispatch(&mut outbound, &receiver);
        while let Some(frame) = outbound.pop() {
            let encoded = encode_channel_frame(&mut transport, &frame);
            let ciphertext = match encoded {
                Ok(ciphertext) => ciphertext,
                Err(cause) => {
                    // Dropped frames are never silent (#709):
                    // the log names the real cause, and a
                    // dropped control frame says so.
                    if is_control_frame(&frame) {
                        eprintln!("{cause}; dropped control frame {frame:?}");
                    } else {
                        eprintln!("{cause}; failing its relay");
                    }
                    // Never silently drop a frame its relay is
                    // waiting on (#545): cancel the relay so the
                    // client fails fast instead of waiting out a
                    // deadline.
                    match &frame {
                        ChannelFrame::Dispatch { command_id, .. } => {
                            state.pending_streams.cancel(command_id);
                        }
                        ChannelFrame::TransferChunk { chunk } => {
                            state.pending_transfers.cancel(&chunk.transfer_id);
                        }
                        ChannelFrame::TransferComplete { trailer } => {
                            state.pending_transfers.cancel(&trailer.transfer_id);
                        }
                        ChannelFrame::UploadStart { request } => {
                            state.pending_transfers.cancel(&request.body.transfer_id);
                        }
                        ChannelFrame::DownloadStart { request } => {
                            state.pending_transfers.cancel(&request.body.transfer_id);
                        }
                        _ => {}
                    }
                    drain_dispatch(&mut outbound, &receiver);
                    continue;
                }
            };
            if !bounded_pump_send(
                socket.send(Message::Binary(ciphertext.into())),
                &close,
                CHANNEL_SEND_DEADLINE,
            )
            .await
            {
                break 'pump;
            }
            drain_dispatch(&mut outbound, &receiver);
        }
        let message = tokio::select! {
            () = close.notified() => break 'pump,
            () = notify.notified() => continue 'pump,
            message = socket.recv() => message,
        };
        match message {
            Some(Ok(Message::Binary(data))) => {
                lock_unpoisoned(&state.channel_registry).touch(&machine, &user, generation, now());
                let Ok(plain) = noise::decrypt_frame(&mut transport, &data) else {
                    break;
                };
                let Ok(frame) = serde_json::from_slice::<ChannelFrame>(&plain) else {
                    break;
                };
                match frame {
                    ChannelFrame::Ping { sequence } => {
                        let pong = ChannelFrame::Pong { sequence };
                        push_outbound(&mut outbound, pong);
                    }
                    frame @ (ChannelFrame::Stream { .. } | ChannelFrame::StreamFinal { .. }) => {
                        // A superseded generation injects
                        // nothing, even before its close signal
                        // is observed (#542).
                        if !state
                            .channel_registry
                            .lock()
                            .is_ok_and(|registry| registry.is_current(&machine, &user, generation))
                        {
                            break;
                        }
                        if let Some(reply) = handle_stream_frame(&state, &source, frame).await {
                            push_outbound(&mut outbound, reply);
                        }
                    }
                    frame @ (ChannelFrame::TransferChunk { .. }
                    | ChannelFrame::TransferAck { .. }
                    | ChannelFrame::TransferComplete { .. }
                    | ChannelFrame::TransferAbort { .. }) => {
                        if !state
                            .channel_registry
                            .lock()
                            .is_ok_and(|registry| registry.is_current(&machine, &user, generation))
                        {
                            break;
                        }
                        if let Some(reply) = handle_transfer_frame(&state, &source, frame).await {
                            push_outbound(&mut outbound, reply);
                        }
                    }
                    _ => {}
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                // Answer executor keepalive pings so neither
                // direction of the channel idles out at a
                // reverse proxy.
                if !bounded_pump_send(
                    socket.send(Message::Pong(payload)),
                    &close,
                    CHANNEL_SEND_DEADLINE,
                )
                .await
                {
                    break;
                }
            }
            Some(Ok(Message::Close(_)) | Err(_)) | None => break,
            Some(Ok(_)) => {}
        }
    }
    let was_current =
        lock_unpoisoned(&state.channel_registry).unregister(&machine, &user, generation);
    if was_current {
        state
            .ui_events
            .bump(&[crate::ui_events::UiEventKind::Executors]);
        // This instance has no live connection now (#599).
        // Give a live executor its reconnect window to resume
        // in-flight relays (#68); if it is still absent after
        // the grace, fail those relays promptly instead of
        // leaving clients on the 130-second deadline. A
        // superseded pump unregisters nothing and schedules
        // nothing: the replacement connection owns the relays.
        // The timer carries this connection's generation, so
        // it cannot fire into a later absence (#607).
        let state = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(EXECUTOR_DISCONNECT_GRACE).await;
            fail_disconnected_instance(&state, &machine, &user, generation);
        });
    }
}

/// Drain newly expired session requests after each HTTP
/// request, edit their Discord messages to the expired
/// status (#288), and send the resolve push that closes
/// their pending notifications (#771), mirroring the
/// approval and denial paths. Expiry is lazy, so both fire
/// on the first request that applies it; failure never
/// affects the response.
async fn drain_expired_notifications(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let response = next.run(request).await;
    let expired = lock_unpoisoned(&state.store).take_expired_unnotified();
    if !expired.is_empty() {
        state
            .ui_events
            .bump(&[crate::ui_events::UiEventKind::Pending]);
        for request in &expired {
            spawn_resolved_push(&state, &request.request_id);
        }
    }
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

/// Security headers on every response (#362): the approval
/// UI is a clickjacking target, UI/callback URLs carry
/// request IDs and OIDC codes a `Referer` could leak, JSON
/// and NDJSON bodies must not be sniffed as HTML, and poll
/// responses carry the minted capability token, which no
/// cache may store.
async fn security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let next_ui = crate::next_ui::is_next_ui_path(request.uri().path());
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(if next_ui {
            crate::next_ui::NEXT_UI_CSP
        } else {
            "frame-ancestors 'none'"
        }),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// Body cap for the small JSON routes (session-request
/// create and poll). The largest legitimate body carries an
/// ML-DSA-65 public key and a dual-signed proof, a few KiB
/// of base64url; 32 KiB is several times that and far below
/// the extractor default (#363).
const SMALL_JSON_BODY_LIMIT: usize = 32 * 1024;

/// Body cap for UI form posts: a CSRF token and at most a
/// TTL and a sudo flag (#363).
const UI_FORM_BODY_LIMIT: usize = 4 * 1024;

/// Body cap for the command and transfer-start routes
/// (#384): a capability token, a dual-signed proof or
/// start body, and the command argv or transfer purpose.
/// The signed material is several KiB of base64url; 128
/// KiB leaves generous argv headroom while refusing an
/// unauthenticated caller a large buffered body before
/// verification runs.
const SIGNED_ENVELOPE_BODY_LIMIT: usize = 128 * 1024;

/// Body cap for one windowed upload chunk batch (#384):
/// `TRANSFER_BATCH_CHUNKS` chunks at the protocol chunk
/// size of 18 KiB raw (24 KiB base64url each) plus the
/// per-batch dual-signed proof, near 800 KiB legitimate;
/// 1 MiB bounds the buffered body without refusing a
/// full batch.
const TRANSFER_BATCH_BODY_LIMIT: usize = 1024 * 1024;

/// Whether the configured subsystems are internally complete
/// (#554, #711): this re-checks only the pairings still
/// representable in [`AppState`] — non-empty machine/user
/// lists, issuer verifying and signing together, OIDC config
/// and secret together, channel key and non-empty executor
/// allowlist together, and an approval base when
/// notifications are on — so a state built around startup
/// validation still cannot report ready while one of those
/// pairings is half-configured. Startup-only group invariants
/// (the issuer seed trio, the previous-issuer trio and its
/// signing requirement, the OIDC quartet and its two-factor
/// modifier) collapse into these fields before `AppState`
/// exists and are not re-checked here. A subsystem that is
/// entirely absent is complete; half of one is not.
fn config_complete(state: &AppState) -> bool {
    !state.config.allowed_machines.is_empty()
        && !state.config.allowed_users.is_empty()
        && state.issuer.is_some() == state.issuer_signing.is_some()
        && state.oidc.is_some() == state.oidc_client_secret.is_some()
        && state.channel_private_key.is_some() != state.executor_allowlist.instances().is_empty()
        && (state.notifier.is_none() || !state.approval_base.is_empty())
}

/// Readiness probe (#554): `ok` only when the store answers
/// with its schema intact and the configuration is complete.
/// The failure body names no detail: this route is
/// unauthenticated, so it reports readiness, not diagnosis.
async fn healthz(State(state): State<AppState>) -> (StatusCode, &'static str) {
    // Poison recovery matches request handling (#711): every
    // other store access goes through `lock_unpoisoned`, so a
    // panic holding the store lock must not leave healthz
    // reporting 503 while requests keep succeeding.
    let store_ok = lock_unpoisoned(&state.store).health_check().is_ok();
    if store_ok && config_complete(&state) {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    }
}

/// Next-UI snapshot routes, split out of [`router`] so the
/// route table stays under the clippy line cap.
fn next_snapshot_routes() -> Router<AppState> {
    Router::new()
        .route("/ui/next/api/pending", get(next_pending))
        .route("/ui/next/api/requests/{request_id}", get(next_request))
        .route("/ui/next/api/sessions", get(next_sessions))
        .route("/ui/next/api/audit", get(next_audit))
        .route("/ui/next/api/running", get(next_running))
        .route("/ui/next/api/executors", get(next_executors))
        .route("/ui/next/api/push", get(next_push_config))
}

/// Next-UI JSON action routes (#611, #674), split out of
/// [`router`] so the route table stays under the clippy line
/// cap.
fn next_action_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/ui/next/api/requests/{request_id}/approve",
            post(ui_next_approve).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route(
            "/ui/next/api/requests/{request_id}/deny",
            post(ui_next_deny).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route(
            "/ui/next/api/sessions/{jti}/revoke",
            post(ui_next_revoke).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route(
            "/ui/next/api/logout",
            post(ui_next_logout).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route(
            "/ui/next/api/push/subscribe",
            post(ui_next_push_subscribe).layer(DefaultBodyLimit::max(SMALL_JSON_BODY_LIMIT)),
        )
        .route(
            "/ui/next/api/push/unsubscribe",
            post(ui_next_push_unsubscribe).layer(DefaultBodyLimit::max(SMALL_JSON_BODY_LIMIT)),
        )
        .route(
            "/ui/next/sw.js",
            get(crate::next_ui::next_ui_service_worker),
        )
}

/// Build the public API router. No route can mint a token or assert
/// approval; approval and command routes land in later issues.
/// Every body-bearing route carries an explicit body cap
/// sized from its legitimate body (#363, #384); the
/// channel route is a WebSocket upgrade with its own
/// wire-frame caps.
pub fn router(state: AppState) -> Router {
    let session_store = state.session_store.clone();
    Router::new()
        // Coordinator root: human entry point (#659).
        .route("/", get(crate::next_ui::next_ui_root))
        .route("/healthz", get(healthz))
        .route(
            "/v1/session-requests",
            post(create).layer(DefaultBodyLimit::max(SMALL_JSON_BODY_LIMIT)),
        )
        .route(
            "/v1/session-requests/{request_id}/poll",
            post(poll).layer(DefaultBodyLimit::max(SMALL_JSON_BODY_LIMIT)),
        )
        .route(
            "/v1/commands",
            post(command).layer(DefaultBodyLimit::max(SIGNED_ENVELOPE_BODY_LIMIT)),
        )
        .route(
            "/v1/transfers",
            post(transfer_start).layer(DefaultBodyLimit::max(SIGNED_ENVELOPE_BODY_LIMIT)),
        )
        .route(
            "/v1/transfers/{transfer_id}/chunks",
            post(transfer_chunks).layer(DefaultBodyLimit::max(TRANSFER_BATCH_BODY_LIMIT)),
        )
        .route("/v1/channel", get(channel))
        .route("/ui/requests/{request_id}", get(ui_request_page))
        .route(
            "/ui/requests/{request_id}/approve",
            post(ui_approve).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route(
            "/ui/requests/{request_id}/deny",
            post(ui_deny).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route("/ui/audit", get(ui_audit))
        .route("/ui/executors", get(ui_executors))
        .route("/ui/sessions", get(ui_sessions))
        .route("/ui/pending", get(ui_pending))
        .route(
            "/ui/logout",
            post(ui_logout).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .route(
            "/ui/sessions/{jti}/revoke",
            post(ui_revoke).layer(DefaultBodyLimit::max(UI_FORM_BODY_LIMIT)),
        )
        .merge(next_action_routes())
        .merge(next_snapshot_routes())
        .route("/ui/next/events", get(crate::ui_events::events))
        .route("/ui/next", get(crate::next_ui::next_ui_root))
        .route("/ui/next/", get(crate::next_ui::next_ui_root))
        .route("/ui/next/pending", get(crate::next_ui::next_ui_index))
        .route("/ui/next/sessions", get(crate::next_ui::next_ui_index))
        .route("/ui/next/audit", get(crate::next_ui::next_ui_index))
        .route("/ui/next/executors", get(crate::next_ui::next_ui_index))
        .route(
            "/ui/next/requests/{request_id}",
            get(crate::next_ui::next_ui_index),
        )
        .route("/ui/next/app.css", get(crate::next_ui::next_ui_css))
        .route("/ui/next/favicon.svg", get(crate::next_ui::next_ui_favicon))
        .route("/favicon.ico", get(crate::next_ui::next_ui_favicon))
        .route("/ui/next/js/{name}", get(crate::next_ui::next_ui_js))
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
        // Outermost, so error and redirect responses from the
        // inner layers carry the headers too.
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

#[cfg(test)]
/// The lib test request builder, re-signed at wall time so
/// the HTTP handlers' `now()` accepts it.
pub(crate) fn request_at_wall_now(sudo: bool) -> SessionRequest {
    use musecutor_protocol::pop::{SessionSigningKey, sign_pop};
    let key = SessionSigningKey {
        ed25519: ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
        ml_dsa_65: ml_dsa::SigningKey::<musecutor_protocol::ml_dsa::MlDsa65>::from_seed(
            &ml_dsa::Seed::from([4; 32]),
        ),
    };
    let verifying = key.verifying_key();
    let body = crate::SessionRequestBody {
        request_id: "req-1".to_owned(),
        machine: "host-b".to_owned(),
        user: "carol".to_owned(),
        sudo,
        ttl_secs: Some(if sudo { 1800 } else { 3600 }),
        purpose: "Check host-b uptime before deciding on a reboot.".to_owned(),
        ed25519_public_key: Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
        ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(
            verifying.ml_dsa_65.encode().as_slice(),
        ),
    };
    let body_json = serde_json::to_vec(&body).unwrap();
    let proof = sign_pop(
        &key,
        &body.request_id,
        "POST",
        "/v1/session-requests",
        &body_json,
        now(),
        &[5; 16],
        &body.purpose,
    )
    .unwrap();
    SessionRequest { body, proof }
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[cfg(test)]
    use super::*;
    use crate::tests::{TOKEN, config, request};

    fn transfer_info() -> crate::pending_transfers::RunningTransferInfo {
        crate::pending_transfers::RunningTransferInfo {
            id: "audit-t1".to_owned(),
            direction: musecutor_protocol::transfer::TransferDirection::Download,
            purpose: "Fetch the fictional report.".to_owned(),
            path: "/srv/report.txt".to_owned(),
            sudo: false,
            total_bytes: None,
            started_at: 0,
        }
    }

    fn running_info() -> crate::pending_streams::RunningCommandInfo {
        crate::pending_streams::RunningCommandInfo {
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            sudo: false,
            elevated: false,
            started_at: 0,
        }
    }

    fn frame_source() -> FrameSource {
        FrameSource {
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

    /// Source matching `approved_transfer_state`'s scope.
    fn transfer_frame_source() -> FrameSource {
        FrameSource {
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        }
    }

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
        let (sender, receiver) =
            std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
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
    async fn pump_send_is_bounded_by_deadline_and_close() {
        // #709: a send to a dead peer ends at the deadline,
        // and the supersede close signal interrupts a send
        // instead of being observed only while idle.
        let close = tokio::sync::Notify::new();
        let started = std::time::Instant::now();
        assert!(
            !super::bounded_pump_send(
                std::future::pending::<Result<(), axum::Error>>(),
                &close,
                std::time::Duration::from_millis(50),
            )
            .await
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let close = std::sync::Arc::new(tokio::sync::Notify::new());
        let closer = std::sync::Arc::clone(&close);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            closer.notify_one();
        });
        let started = std::time::Instant::now();
        assert!(
            !super::bounded_pump_send(
                std::future::pending::<Result<(), axum::Error>>(),
                &close,
                std::time::Duration::from_secs(30),
            )
            .await
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        // A completed send reports success.
        assert!(
            super::bounded_pump_send(
                std::future::ready(Ok::<(), axum::Error>(())),
                &close,
                std::time::Duration::from_secs(30),
            )
            .await
        );
    }

    #[test]
    fn control_frames_are_classified_for_loud_drops() {
        assert!(super::is_control_frame(&ChannelFrame::Cancel {
            command_id: "c1".to_owned(),
        }));
        assert!(super::is_control_frame(&ChannelFrame::TransferAck {
            ack: musecutor_protocol::transfer::TransferAck {
                transfer_id: "t".to_owned(),
                next_offset: 0,
            },
        }));
        assert!(!super::is_control_frame(&ChannelFrame::Ping {
            sequence: 1,
        }));
    }

    #[tokio::test]
    async fn transfer_ack_wait_times_out_without_an_event() {
        // #547: an upload acknowledgement that never
        // arrives must end the wait at the deadline instead
        // of holding the session lock forever; an event
        // inside the deadline and a closed relay both
        // answer immediately.
        let (_sender, mut events) = tokio::sync::mpsc::channel(1);
        let short = std::time::Duration::from_millis(50);
        assert!(
            super::recv_transfer_event(&mut events, short)
                .await
                .is_none()
        );
        let (sender, mut events) = tokio::sync::mpsc::channel(1);
        sender
            .send(crate::pending_transfers::TransferEvent::Ack(
                musecutor_protocol::transfer::TransferAck {
                    transfer_id: "t1".to_owned(),
                    next_offset: 0,
                },
            ))
            .await
            .unwrap();
        assert!(matches!(
            super::recv_transfer_event(&mut events, short).await,
            Some(Some(crate::pending_transfers::TransferEvent::Ack(_)))
        ));
        drop(sender);
        assert!(
            super::recv_transfer_event(&mut events, short)
                .await
                .is_some_and(|event| event.is_none())
        );
    }

    #[test]
    fn upload_session_removal_is_identity_safe() {
        // #688: a finishing attempt must not delete the
        // newer session that replaced it under the same
        // transfer ID; only the owning instance removes.
        let map: Mutex<std::collections::HashMap<String, Arc<i32>>> =
            Mutex::new(std::collections::HashMap::new());
        let first = Arc::new(1);
        let replacement = Arc::new(2);
        lock_unpoisoned(&map).insert("t1".to_owned(), Arc::clone(&first));
        // Replacement start swaps in the newer instance.
        lock_unpoisoned(&map).insert("t1".to_owned(), Arc::clone(&replacement));
        assert!(
            !super::remove_if_current(&map, "t1", &first),
            "stale attempt removed its replacement"
        );
        assert!(Arc::ptr_eq(
            lock_unpoisoned(&map).get("t1").unwrap(),
            &replacement
        ));
        assert!(super::remove_if_current(&map, "t1", &replacement));
        assert!(lock_unpoisoned(&map).is_empty());
        assert!(!super::remove_if_current(&map, "t1", &replacement));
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
            let reply = handle_stream_frame(&state, &frame_source(), chunk()).await;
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
        assert!(
            handle_stream_frame(&state, &frame_source(), unknown)
                .await
                .is_none()
        );
        // The final frame relays, records audit, and is acked.
        let reply = handle_stream_frame(
            &state,
            &frame_source(),
            ChannelFrame::StreamFinal {
                command_id: "c1".to_owned(),
                stream_final: StreamFinal {
                    exit_code: Some(0),
                    timed_out: false,
                    cancelled: false,
                    signal: None,
                    stdout_bytes: 5,
                    stderr_bytes: 0,
                    stdout_sha384_hex: "ab".repeat(48),
                    stderr_sha384_hex: "cd".repeat(48),
                },
                audit: AuditReport {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                    sudo: false,
                    purpose: "Test.".to_owned(),
                    command: "true".to_owned(),
                    at: 0,
                    rejection_reason: None,
                },
            },
        )
        .await;
        assert!(matches!(reply, Some(ChannelFrame::Ack { .. })));
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_streams::StreamEvent::Final { complete: true, .. })
        ));
        // The coordinator audit entry carries the final frame's
        // completion metadata (#367).
        let entries = state.store.lock().unwrap().recent_audit(10).unwrap();
        assert_eq!(entries.len(), 1);
        let completion = entries[0].completion.as_ref().unwrap();
        assert_eq!(completion.exit_code, Some(0));
        assert_eq!(completion.stdout_bytes, 5);
        assert_eq!(completion.stderr_bytes, 0);
        assert_eq!(
            completion.stdout_sha384_hex.as_deref(),
            Some("ab".repeat(48).as_str())
        );
    }

    #[tokio::test]
    async fn unknown_and_cross_instance_finals_record_no_audit() {
        // #542: forged finals with unique command IDs create
        // no coordinator audit rows, and a final from another
        // instance for a live relay is dropped unacknowledged
        // with no audit row; the admitted instance's final
        // still records exactly one.
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::StreamFinal;

        let state = test_state(tower_sessions::MemoryStore::default());
        let final_frame = |command_id: &str, machine: &str| ChannelFrame::StreamFinal {
            command_id: command_id.to_owned(),
            stream_final: StreamFinal {
                exit_code: Some(0),
                signal: None,
                timed_out: false,
                cancelled: false,
                stdout_bytes: 0,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".repeat(48),
                stderr_sha384_hex: "cd".repeat(48),
            },
            audit: AuditReport {
                jti: "j".to_owned(),
                machine: machine.to_owned(),
                user: "carol".to_owned(),
                sudo: false,
                purpose: "Forged.".to_owned(),
                command: "true".to_owned(),
                at: 0,
                rejection_reason: None,
            },
        };
        for index in 0..16 {
            let reply = handle_stream_frame(
                &state,
                &frame_source(),
                final_frame(&format!("forged-{index}"), "host-a"),
            )
            .await;
            // Acked so a legitimate resent final drops from
            // the executor buffer, but nothing is recorded.
            assert!(matches!(reply, Some(ChannelFrame::Ack { .. })));
        }
        assert!(
            state
                .store
                .lock()
                .unwrap()
                .recent_audit(100)
                .unwrap()
                .is_empty()
        );

        let mut events = state
            .pending_streams
            .register_for_session(
                "c1",
                crate::pending_streams::RelaySession {
                    jti: "j".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                running_info(),
            )
            .unwrap();
        let intruder = FrameSource {
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        };
        assert!(
            handle_stream_frame(&state, &intruder, final_frame("c1", "host-b"))
                .await
                .is_none()
        );
        assert!(events.try_recv().is_err());
        assert!(
            state
                .store
                .lock()
                .unwrap()
                .recent_audit(100)
                .unwrap()
                .is_empty()
        );
        let reply = handle_stream_frame(&state, &frame_source(), final_frame("c1", "host-a")).await;
        assert!(matches!(reply, Some(ChannelFrame::Ack { .. })));
        assert_eq!(
            state.store.lock().unwrap().recent_audit(100).unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn transfer_frames_relay_ack_and_terminal() {
        use musecutor_protocol::transfer::{
            TransferAbortReason, TransferAck, TransferChunk, TransferTrailer,
        };

        let state = test_state(tower_sessions::MemoryStore::default());
        let mut events = state.pending_transfers.register("t1").unwrap();
        let chunk = || ChannelFrame::TransferChunk {
            chunk: TransferChunk::new("t1".to_owned(), 0, b"hello"),
        };
        // Queued chunk and its duplicate resend are both
        // acknowledged at the advanced offset; only one event
        // is relayed.
        for _ in 0..2 {
            let reply = handle_transfer_frame(&state, &frame_source(), chunk()).await;
            let Some(ChannelFrame::TransferAck { ack }) = reply else {
                panic!("transfer ack expected");
            };
            assert_eq!(ack.transfer_id, "t1");
            assert_eq!(ack.next_offset, 5);
        }
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_transfers::TransferEvent::Chunk(_))
        ));
        // Unknown transfers are never acknowledged.
        let unknown = ChannelFrame::TransferChunk {
            chunk: TransferChunk::new("nope".to_owned(), 0, b"x"),
        };
        assert!(
            handle_transfer_frame(&state, &frame_source(), unknown)
                .await
                .is_none()
        );
        // Upload acks and the completion trailer relay toward
        // the client with no reply frame.
        assert!(
            handle_transfer_frame(
                &state,
                &frame_source(),
                ChannelFrame::TransferAck {
                    ack: TransferAck {
                        transfer_id: "t1".to_owned(),
                        next_offset: 5,
                    },
                },
            )
            .await
            .is_none()
        );
        assert!(
            handle_transfer_frame(
                &state,
                &frame_source(),
                ChannelFrame::TransferComplete {
                    trailer: TransferTrailer {
                        transfer_id: "t1".to_owned(),
                        size: 5,
                        sha384: "A".repeat(64),
                    },
                },
            )
            .await
            .is_none()
        );
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_transfers::TransferEvent::Ack(_))
        ));
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_transfers::TransferEvent::Complete(_))
        ));
        // A gone relay consumer answers a download chunk with
        // a cancelled abort.
        let gone = state.pending_transfers.register("t2").unwrap();
        drop(gone);
        let reply = handle_transfer_frame(
            &state,
            &frame_source(),
            ChannelFrame::TransferChunk {
                chunk: TransferChunk::new("t2".to_owned(), 0, b"x"),
            },
        )
        .await;
        assert!(matches!(
            reply,
            Some(ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Cancelled,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn transfer_terminal_frames_record_audit() {
        use musecutor_protocol::transfer::{TransferAbortReason, TransferTrailer};

        let state = test_state(tower_sessions::MemoryStore::default());
        // #661: an executor-confirmed completion of a
        // visible transfer records the coordinator audit
        // entry its running card transitions into, and an
        // abort records its reason; an unknown transfer's
        // terminal frame records nothing.
        let _visible = state
            .pending_transfers
            .register_at_for_session(
                "t3",
                0,
                crate::pending_transfers::RelaySession {
                    jti: "jti-3".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                transfer_info(),
            )
            .unwrap();
        assert!(
            handle_transfer_frame(
                &state,
                &frame_source(),
                ChannelFrame::TransferComplete {
                    trailer: TransferTrailer {
                        transfer_id: "t3".to_owned(),
                        size: 5,
                        sha384: "A".repeat(64),
                    },
                },
            )
            .await
            .is_none()
        );
        let _aborted = state
            .pending_transfers
            .register_at_for_session(
                "t4",
                7,
                crate::pending_transfers::RelaySession {
                    jti: "jti-3".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                crate::pending_transfers::RunningTransferInfo {
                    id: "audit-t4".to_owned(),
                    ..transfer_info()
                },
            )
            .unwrap();
        assert!(
            handle_transfer_frame(
                &state,
                &frame_source(),
                ChannelFrame::TransferAbort {
                    transfer_id: "t4".to_owned(),
                    reason: TransferAbortReason::PathNotFound,
                },
            )
            .await
            .is_none()
        );
        assert!(
            handle_transfer_frame(
                &state,
                &frame_source(),
                ChannelFrame::TransferComplete {
                    trailer: TransferTrailer {
                        transfer_id: "nope".to_owned(),
                        size: 5,
                        sha384: "A".repeat(64),
                    },
                },
            )
            .await
            .is_none()
        );
        let entries = state.store.lock().unwrap().recent_audit(10).unwrap();
        assert_eq!(entries.len(), 2);
        let aborted = &entries[0];
        assert_eq!(aborted.command_id, "audit-t4");
        assert_eq!(aborted.command, "download /srv/report.txt");
        assert_eq!(aborted.purpose, "Fetch the fictional report.");
        assert_eq!(aborted.rejection_reason.as_deref(), Some("path_not_found"));
        let completed = &entries[1];
        assert_eq!(completed.command_id, "audit-t1");
        assert_eq!(completed.jti, "jti-3");
        assert_eq!(completed.machine, "host-a");
        assert_eq!(completed.command, "download /srv/report.txt");
        assert!(completed.rejection_reason.is_none());
        assert_eq!(
            completed.completion.as_ref().map(|c| c.exit_code),
            Some(Some(0))
        );
        assert_eq!(
            completed.completion.as_ref().map(|c| c.stdout_bytes),
            Some(5)
        );
    }

    #[tokio::test]
    async fn revoke_cancels_in_flight_command_and_download() {
        // #428: cancelling a session drops only its relays,
        // dispatches Cancel for its command and a cancelled
        // TransferAbort for its download, and ends the
        // command relay body promptly with an explicit
        // session_revoked error instead of the relay
        // deadline.
        let state = test_state(tower_sessions::MemoryStore::default());
        let (sender, receiver) =
            std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
        state.channel_registry.lock().unwrap().register(
            "host-a",
            "carol",
            false,
            1,
            "0.1.0",
            0,
            sender,
            Arc::new(tokio::sync::Notify::new()),
        );
        let session = |jti: &str| crate::pending_streams::RelaySession {
            jti: jti.to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
        };
        let command_events = state
            .pending_streams
            .register_for_session("c1", session("jti-1"), running_info())
            .unwrap();
        let _other_command = state
            .pending_streams
            .register_for_session("c2", session("jti-2"), running_info())
            .unwrap();
        let transfer_session = |jti: &str| crate::pending_transfers::RelaySession {
            jti: jti.to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
        };
        let mut download_events = state
            .pending_transfers
            .register_at_for_session("t1", 0, transfer_session("jti-1"), transfer_info())
            .unwrap();
        let _other_download = state
            .pending_transfers
            .register_at_for_session("t2", 0, transfer_session("jti-2"), transfer_info())
            .unwrap();
        let response = command_relay_response(
            &state,
            "c1".to_owned(),
            session("jti-1"),
            command_events,
            crate::proxy::CommandTiming::default(),
            Instant::now(),
            Instant::now(),
        );
        assert_eq!(cancel_in_flight(&state, "jti-1"), (1, 1));
        // Executor frames: cancel the command, abort the
        // download, nothing for the other session.
        assert!(matches!(
            receiver.try_recv(),
            Ok(ChannelFrame::Cancel { command_id }) if command_id == "c1"
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(ChannelFrame::TransferAbort {
                transfer_id,
                reason: musecutor_protocol::transfer::TransferAbortReason::Cancelled,
            }) if transfer_id == "t1"
        ));
        assert!(receiver.try_recv().is_err());
        // The download relay queue closes; the other
        // session's relays stay registered.
        assert!(download_events.recv().await.is_none());
        assert!(state.pending_streams.cancel("c2"));
        assert!(state.pending_transfers.cancel("t2"));
        // The command body ends now, not at the deadline.
        let body = tokio::time::timeout(
            Duration::from_secs(5),
            axum::body::to_bytes(response.into_body(), 4096),
        )
        .await
        .expect("relay ends promptly on revocation")
        .unwrap();
        let line: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(line["type"], "error");
        assert_eq!(line["error"], "session_revoked");
        assert_eq!(line["command_id"], "c1");
    }

    #[tokio::test]
    async fn command_disconnect_dispatches_cancel_for_silent_command() {
        // #546: no chunk ever arrives; dropping the response
        // (client disconnect) must still dispatch Cancel to
        // the executor promptly and unregister the relay.
        let state = test_state(tower_sessions::MemoryStore::default());
        let (sender, receiver) =
            std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
        state.channel_registry.lock().unwrap().register(
            "host-a",
            "carol",
            false,
            musecutor_protocol::channel::PROTOCOL_VERSION,
            env!("CARGO_PKG_VERSION"),
            0,
            sender,
            Arc::new(tokio::sync::Notify::new()),
        );
        let events = state
            .pending_streams
            .register_for_session(
                "c1",
                crate::pending_streams::RelaySession {
                    jti: "jti-1".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                running_info(),
            )
            .unwrap();
        let response = command_relay_response(
            &state,
            "c1".to_owned(),
            crate::pending_streams::RelaySession {
                jti: "jti-1".to_owned(),
                machine: "host-a".to_owned(),
                user: "carol".to_owned(),
            },
            events,
            crate::proxy::CommandTiming::default(),
            Instant::now(),
            Instant::now(),
        );
        drop(response);
        // The relay task runs on the runtime; poll briefly
        // for the dispatched cancel instead of sleeping.
        let mut cancel = None;
        for _ in 0..200 {
            match receiver.try_recv() {
                Ok(frame) => {
                    cancel = Some(frame);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
        assert!(matches!(
            cancel,
            Some(ChannelFrame::Cancel { command_id }) if command_id == "c1"
        ));
        assert!(!state.pending_streams.cancel("c1"), "relay unregistered");
    }

    #[tokio::test]
    async fn download_expiry_aborts_and_ends_body() {
        // #428: session expiry bounds an in-flight download
        // like revocation does: a cancelled abort reaches
        // the executor, the body ends with an explicit
        // session_expired error, and the relay unregisters.
        let state = test_state(tower_sessions::MemoryStore::default());
        let (sender, receiver) =
            std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
        state.channel_registry.lock().unwrap().register(
            "host-a",
            "carol",
            false,
            1,
            "0.1.0",
            0,
            sender,
            Arc::new(tokio::sync::Notify::new()),
        );
        let events = state
            .pending_transfers
            .register_at_for_session(
                "t1",
                0,
                crate::pending_transfers::RelaySession {
                    jti: "jti-1".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                transfer_info(),
            )
            .unwrap();
        let relay = TransferRelay {
            channel_registry: Arc::clone(&state.channel_registry),
            pending_transfers: Arc::clone(&state.pending_transfers),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            transfer_id: "t1".to_owned(),
        };
        let (line_tx, mut line_rx) = tokio::sync::mpsc::channel(8);
        let task = tokio::spawn(transfer_download_task(
            relay,
            events,
            line_tx,
            Duration::from_millis(20),
        ));
        let line = tokio::time::timeout(Duration::from_secs(5), line_rx.recv())
            .await
            .expect("expiry ends the download promptly")
            .expect("error line");
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["type"], "error");
        assert_eq!(value["error"], "session_expired");
        assert_eq!(value["transfer_id"], "t1");
        task.await.unwrap();
        assert!(matches!(
            receiver.try_recv(),
            Ok(ChannelFrame::TransferAbort {
                transfer_id,
                reason: musecutor_protocol::transfer::TransferAbortReason::Cancelled,
            }) if transfer_id == "t1"
        ));
        assert!(!state.pending_transfers.cancel("t1"));
    }

    #[test]
    fn relay_lines_frame_chunks_and_final() {
        use musecutor_protocol::channel::AuditReport;
        use musecutor_protocol::stream::{OutputStream, StreamChunk, StreamFinal};

        use crate::pending_streams::StreamEvent;

        let audit = AuditReport {
            jti: "j".to_owned(),
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            at: 0,
            rejection_reason: None,
        };
        // Chunk line: protocol chunk unchanged, binary-safe
        // base64url, newline-terminated NDJSON.
        let line = super::stream_event_line(&StreamEvent::Chunk(StreamChunk::new(
            OutputStream::Stdout,
            3,
            &[0, 159, 255],
        )));
        assert!(line.ends_with(b"\n"));
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["type"], "chunk");
        assert_eq!(value["chunk"]["stream"], "stdout");
        assert_eq!(value["chunk"]["offset"], 3);
        let chunk: StreamChunk = serde_json::from_value(value["chunk"].clone()).unwrap();
        assert_eq!(chunk.data_bytes().unwrap(), vec![0, 159, 255]);
        // Final line carries totals, audit, and completeness.
        let line = super::stream_event_line(&StreamEvent::Final {
            stream_final: StreamFinal {
                exit_code: Some(3),
                timed_out: false,
                cancelled: false,
                signal: None,
                stdout_bytes: 5,
                stderr_bytes: 0,
                stdout_sha384_hex: "ab".to_owned(),
                stderr_sha384_hex: "cd".to_owned(),
            },
            audit: Box::new(audit.clone()),
            complete: false,
        });
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["type"], "final");
        assert_eq!(value["stream_final"]["exit_code"], 3);
        assert_eq!(value["audit"]["jti"], "j");
        assert_eq!(value["complete"], false);
    }

    #[test]
    fn protocol_mismatch_refused_by_name_match_admitted() {
        assert!(protocol_refusal(PROTOCOL_VERSION).is_none());
        for actual in [0, PROTOCOL_VERSION + 1] {
            assert!(matches!(
                protocol_refusal(actual),
                Some(ChannelFrame::Refused {
                    expected_protocol_version: PROTOCOL_VERSION,
                    actual_protocol_version,
                    ..
                }) if actual_protocol_version == actual
            ));
        }
    }

    #[test]
    fn channel_handshake_gate_caps_and_releases() {
        let gate = ChannelHandshakeGate::default();
        let permits: Vec<_> = (0..MAX_CONCURRENT_CHANNEL_HANDSHAKES)
            .map(|_| gate.try_acquire().expect("under the cap"))
            .collect();
        assert!(
            gate.try_acquire().is_none(),
            "past the cap is refused, not queued"
        );
        drop(permits);
        assert!(gate.try_acquire().is_some(), "released slots admit again");
    }

    #[tokio::test]
    async fn channel_handshake_gate_queues_waiter_until_slot_frees() {
        // A legitimate reconnect arriving at a full gate waits
        // FIFO and is admitted when a held handshake ends,
        // instead of being refused for the flood's duration
        // (#553).
        let gate = Arc::new(ChannelHandshakeGate::with_limits(
            1,
            4,
            Duration::from_secs(5),
        ));
        let held = gate.try_acquire().unwrap();
        let waiter_gate = Arc::clone(&gate);
        let waiter = tokio::spawn(async move { waiter_gate.acquire().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished(), "waiter admitted past the cap");
        drop(held);
        let permit = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert!(permit.is_some(), "queued waiter never admitted");
    }

    #[tokio::test]
    async fn channel_handshake_gate_bounds_waiters_and_wait_time() {
        // The queue itself is bounded: past the waiter cap an
        // attempt is refused at once, and a waiter whose slot
        // never frees is refused at the queue-wait bound, so
        // neither sockets nor tasks accumulate without limit.
        let gate = Arc::new(ChannelHandshakeGate::with_limits(
            1,
            1,
            Duration::from_millis(100),
        ));
        let _held = gate.try_acquire().unwrap();
        let waiter_gate = Arc::clone(&gate);
        let waiter = tokio::spawn(async move { waiter_gate.acquire().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            gate.acquire().await.is_none(),
            "attempt past the waiter cap queued anyway"
        );
        let outcome = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert!(outcome.is_none(), "waiter outlived the queue-wait bound");
    }

    #[test]
    fn login_gate_caps_and_releases() {
        let gate = LoginGate::default();
        let permits: Vec<_> = (0..MAX_CONCURRENT_LOGINS)
            .map(|_| gate.try_acquire().expect("under the cap"))
            .collect();
        assert!(gate.try_acquire().is_none(), "past the cap is refused");
        drop(permits);
        assert!(gate.try_acquire().is_some(), "released slots admit again");
    }

    #[tokio::test]
    async fn channel_upgrade_refused_when_handshake_cap_full() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut state = test_state(tower_sessions::MemoryStore::default());
        // A gate with no waiter queue: exhaust it and the next
        // attempt is refused immediately instead of queueing.
        // The held permits stand in for in-flight handshakes.
        state.channel_handshakes = Arc::new(ChannelHandshakeGate::with_limits(
            MAX_CONCURRENT_CHANNEL_HANDSHAKES,
            0,
            Duration::from_millis(50),
        ));
        let _permits: Vec<_> = (0..MAX_CONCURRENT_CHANNEL_HANDSHAKES)
            .map(|_| state.channel_handshakes.try_acquire().unwrap())
            .collect();
        // A real listener, not `oneshot`: the WebSocket
        // extractor needs the hyper upgrade extension only a
        // served connection carries.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router(state)).await;
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /v1/channel HTTP/1.1\r\n\
                  Host: 127.0.0.1\r\n\
                  Connection: Upgrade\r\n\
                  Upgrade: websocket\r\n\
                  Sec-WebSocket-Version: 13\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  \r\n",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        let mut buf = [0_u8; 1024];
        while !response.windows(4).any(|w| w == b"\r\n\r\n") {
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
                    .await
                    .expect("response within deadline")
                    .unwrap();
            assert!(read > 0, "connection closed without a response");
            response.extend_from_slice(&buf[..read]);
        }
        server.abort();
        let status_line = String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        assert!(
            status_line.contains("503"),
            "over-cap upgrade refused before upgrade, got: {status_line}"
        );
    }

    #[tokio::test]
    async fn create_requires_bearer_and_accepts_valid() {
        let ui_events = Arc::new(crate::ui_events::UiEvents::new());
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
            oidc_metadata: Arc::new(crate::oidc::ProviderMetadataCache::default()),
            login_gate: Arc::new(LoginGate::default()),
            channel_private_key: None,
            executor_allowlist: Arc::new(
                musecutor_protocol::allowlist::ExecutorAllowlist::default(),
            ),
            channel_registry: Arc::new(Mutex::new(
                crate::channel_registry::ChannelRegistry::default(),
            )),
            pending_streams: Arc::new(crate::pending_streams::PendingStreams::with_ui_events(
                Arc::clone(&ui_events),
            )),
            pending_transfers: Arc::new(crate::pending_transfers::PendingTransfers::default()),
            upload_sessions: Arc::new(Mutex::new(std::collections::HashMap::new())),
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
            channel_handshakes: Arc::new(ChannelHandshakeGate::default()),
            ui_events,
            vapid: None,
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
                username: Some("admin".to_owned()),
                groups: std::collections::HashSet::from(["admins".to_owned()]),
                auth_time: now(),
                amr: std::collections::HashSet::from(["pwd".to_owned()]),
                acr: None,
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
                Request::get("/ui/audit?legacy=1")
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
        // Bad token rejected even with both cookies: 403, the
        // session is authenticated but the request is forbidden
        // (#785).
        assert_eq!(
            logout(
                format!("{session_header}; {csrf_cookie}"),
                "csrf=wrong".to_owned()
            )
            .await,
            StatusCode::FORBIDDEN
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

    /// Next-UI JSON action harness (#611): an app with issuer
    /// signing configured, one pending request seeded at wall
    /// time (the handlers read `now()`), an executor registered
    /// with the given elevation availability, and a logged-in
    /// UI session whose CSRF cookie and authenticity token are
    /// harvested from a page GET, as a browser would hold them.
    #[allow(clippy::too_many_lines)]
    async fn next_ui_app(
        amr: &[&str],
        sudo_request: bool,
        elevation: bool,
    ) -> (Router, String, String, Arc<Mutex<Store>>) {
        let session_store = tower_sessions::MemoryStore::default();
        let mut state = test_state(session_store.clone());
        state.issuer_signing = Some(Arc::new(
            crate::issuer_signing_key("kid", &[7_u8; 32], &[8_u8; 32]).unwrap(),
        ));
        state.vapid = Some(Arc::new(
            crate::push_subscriptions::VapidKey::from_private_bytes(
                &[9_u8; 32],
                "mailto:ops@example.test",
            )
            .unwrap(),
        ));
        let store = Arc::clone(&state.store);
        {
            let mut store = store.lock().unwrap();
            store
                .create_request(
                    &config(),
                    TOKEN,
                    &request_at_wall_now(sudo_request),
                    None,
                    None,
                    now(),
                )
                .unwrap();
        }
        let (tx, _rx) = std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
        state.channel_registry.lock().unwrap().register(
            "host-b",
            "carol",
            elevation,
            PROTOCOL_VERSION,
            "0.1.0",
            now(),
            tx,
            Arc::new(tokio::sync::Notify::new()),
        );
        let seed = tower_sessions::Session::new(
            None,
            std::sync::Arc::new(session_store),
            Some(tower_sessions::Expiry::OnInactivity(
                time::Duration::seconds(crate::ui::SESSION_TTL_SECS),
            )),
        );
        crate::ui::store_session(
            &seed,
            crate::ui::Principal {
                subject: "admin".to_owned(),
                username: Some("admin".to_owned()),
                groups: std::collections::HashSet::from(["admins".to_owned()]),
                auth_time: now(),
                amr: amr.iter().map(|a| (*a).to_owned()).collect(),
                acr: None,
            },
            now(),
        )
        .await
        .unwrap();
        seed.save().await.unwrap();
        let session_header = format!("musecutor_session={}", seed.id().unwrap());
        let app = router(state);
        let response = app
            .clone()
            .oneshot(
                Request::get("/ui/audit?legacy=1")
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
            .replace("&#x2f;", "/")
            .replace("&#x2F;", "/")
            .replace("&#x2b;", "+")
            .replace("&#x2B;", "+");
        (
            app,
            format!("{session_header}; {csrf_cookie}"),
            form_token,
            store,
        )
    }

    async fn post_json(
        app: &Router,
        path: &str,
        cookie: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::post(path)
                    .header("cookie", cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn next_ui_approve_plain_narrowed_and_revoke() {
        let (app, cookie, csrf, store) = next_ui_app(&["pwd"], false, false).await;
        // Narrowed TTL approves and mints.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/approve",
            &cookie,
            serde_json::json!({"csrf": csrf, "ttl_secs": 1800, "sudo": false}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "approved"}));
        let sessions = store.lock().unwrap().list_sessions(10).unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(!sessions[0].sudo);
        assert_eq!(sessions[0].status, "active");
        // Revoke flips it through the JSON endpoint.
        let (status, body) = post_json(
            &app,
            &format!("/ui/next/api/sessions/{}/revoke", sessions[0].jti),
            &cookie,
            serde_json::json!({"csrf": csrf}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "revoked"}));
        let sessions = store.lock().unwrap().list_sessions(10).unwrap();
        assert_eq!(sessions[0].status, "revoked");
    }

    #[tokio::test]
    async fn next_ui_approve_refuses_widening() {
        // TTL above the requested hour is refused as policy.
        let (app, cookie, csrf, store) = next_ui_app(&["pwd", "totp"], false, true).await;
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/approve",
            &cookie,
            serde_json::json!({"csrf": csrf, "ttl_secs": 7200, "sudo": false}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, serde_json::json!({"error": "policy"}));
        // Sudo the request never asked for is refused the same way.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/approve",
            &cookie,
            serde_json::json!({"csrf": csrf, "ttl_secs": 1800, "sudo": true}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, serde_json::json!({"error": "policy"}));
        assert_eq!(store.lock().unwrap().list_sessions(10).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn next_ui_sudo_approve_fresh_auth_gate() {
        // Password-only session: 428 (not 401, #778) with the
        // fresh-login redirect.
        let (app, cookie, csrf, store) = next_ui_app(&["pwd"], true, true).await;
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/approve",
            &cookie,
            serde_json::json!({"csrf": csrf, "ttl_secs": 900, "sudo": true}),
        )
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(
            body,
            serde_json::json!({
                "error": "fresh_auth_required",
                "redirect": "/ui/login?fresh=1&return_to=/ui/next/requests/req-1",
            })
        );
        assert_eq!(store.lock().unwrap().list_sessions(10).unwrap().len(), 0);
        // Fresh second factor: the same approval mints with sudo.
        let (app, cookie, csrf, store) = next_ui_app(&["pwd", "totp"], true, true).await;
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/approve",
            &cookie,
            serde_json::json!({"csrf": csrf, "ttl_secs": 900, "sudo": true}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "approved"}));
        let sessions = store.lock().unwrap().list_sessions(10).unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].sudo);
    }

    #[tokio::test]
    async fn next_ui_request_deep_link_serves_shell_and_preserves_return() {
        // The fresh-auth redirect returns to
        // /ui/next/requests/{id}; path routing (#647) serves the
        // shell there, and this router-level test pins it
        // against a 404 regression (#655).
        let (app, cookie, _csrf, _store) = next_ui_app(&["pwd"], false, false).await;
        let response = app
            .clone()
            .oneshot(
                Request::get("/ui/next/requests/req-1")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("csrf-token"), "shell served at deep link");
        assert!(!html.contains("__CSRF_TOKEN__"), "token substituted");
        // Unauthenticated: login redirect preserving the deep
        // link as the return path, so re-login lands back on
        // the request instead of the pending list.
        let response = app
            .oneshot(
                Request::get("/ui/next/requests/req-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "/ui/login?return_to=/ui/next/requests/req-1"
        );
    }

    #[tokio::test]
    async fn next_ui_deny_csrf_and_auth() {
        let (app, cookie, csrf, store) = next_ui_app(&["pwd"], false, false).await;
        // Bad CSRF token: JSON 403 `csrf` (#785), request untouched.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/deny",
            &cookie,
            serde_json::json!({"csrf": "wrong"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, serde_json::json!({"error": "csrf"}));
        // No session cookie: JSON 401, never a login redirect.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/deny",
            "",
            serde_json::json!({"csrf": csrf}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, serde_json::json!({"error": "unauthorized"}));
        // The real deny lands.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/deny",
            &cookie,
            serde_json::json!({"csrf": csrf}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "denied"}));
        assert_eq!(store.lock().unwrap().list_pending(now()).unwrap().len(), 0);
        // Double deny: nothing transitions, and the answer
        // says so instead of reporting a second denial (#687).
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/deny",
            &cookie,
            serde_json::json!({"csrf": csrf}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "not_pending"}));
        // Logout answers JSON too.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/logout",
            &cookie,
            serde_json::json!({"csrf": csrf}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "logged_out"}));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn next_ui_push_subscribe_unsubscribe_and_gates() {
        let (app, cookie, csrf, store) = next_ui_app(&["pwd"], false, false).await;
        let mut point = vec![0x04_u8];
        point.extend_from_slice(&[7_u8; 64]);
        let p256dh = Base64UrlUnpadded::encode_string(&point);
        let auth = Base64UrlUnpadded::encode_string(&[9_u8; 16]);
        let subscribe = |csrf_value: String, endpoint: &str| {
            serde_json::json!({
                "csrf": csrf_value,
                "endpoint": endpoint,
                "keys": {"p256dh": p256dh, "auth": auth},
            })
        };
        // Bad CSRF is JSON 403 `csrf` (#785) and no session is
        // JSON 401 `unauthorized`; nothing stored either way.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/push/subscribe",
            &cookie,
            subscribe("wrong".to_owned(), "https://push.example.test/send/abc"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, serde_json::json!({"error": "csrf"}));
        let (status, body) = post_json(
            &app,
            "/ui/next/api/push/subscribe",
            "",
            subscribe(csrf.clone(), "https://push.example.test/send/abc"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, serde_json::json!({"error": "unauthorized"}));
        // Validation refusal surfaces its coded error.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/push/subscribe",
            &cookie,
            subscribe(csrf.clone(), "http://push.example.test/send/abc"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, serde_json::json!({"error": "push_endpoint_invalid"}));
        assert_eq!(store.lock().unwrap().list_push_subscriptions().unwrap(), []);
        // Config serves the derived public key to a session.
        let response = app
            .clone()
            .oneshot(
                Request::get("/ui/next/api/push")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let config: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(config["enabled"], true);
        assert_eq!(
            Base64UrlUnpadded::decode_vec(config["public_key"].as_str().unwrap())
                .unwrap()
                .len(),
            65
        );
        // Subscribe records under the principal subject;
        // unsubscribe removes it.
        let (status, body) = post_json(
            &app,
            "/ui/next/api/push/subscribe",
            &cookie,
            subscribe(csrf.clone(), "https://push.example.test/send/abc"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "subscribed"}));
        let listed = store.lock().unwrap().list_push_subscriptions().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].identity, "admin");
        let (status, body) = post_json(
            &app,
            "/ui/next/api/push/unsubscribe",
            &cookie,
            serde_json::json!({
                "csrf": csrf,
                "endpoint": "https://push.example.test/send/abc",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "unsubscribed"}));
        assert_eq!(store.lock().unwrap().list_push_subscriptions().unwrap(), []);
        // Service worker is served same-origin with the scope
        // header and the strict CSP allowing worker-src 'self'.
        let response = app
            .oneshot(Request::get("/ui/next/sw.js").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("service-worker-allowed").unwrap(),
            "/ui/next/"
        );
        assert!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("worker-src 'self'")
        );
    }

    fn next_ui_seed_request(
        request_id: &str,
        nonce: [u8; 16],
        signed_at: i64,
    ) -> crate::SessionRequest {
        use musecutor_protocol::pop::sign_pop;
        let key = crate::tests::session();
        let verifying = key.verifying_key();
        let body = crate::SessionRequestBody {
            request_id: request_id.to_owned(),
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            sudo: true,
            ttl_secs: Some(1800),
            purpose: "Check host-b uptime before deciding on a reboot.".to_owned(),
            ed25519_public_key: Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
            ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(
                verifying.ml_dsa_65.encode().as_slice(),
            ),
        };
        let body_json = serde_json::to_vec(&body).unwrap();
        let proof = sign_pop(
            &key,
            &body.request_id,
            "POST",
            "/v1/session-requests",
            &body_json,
            signed_at,
            &nonce,
            &body.purpose,
        )
        .unwrap();
        crate::SessionRequest { body, proof }
    }

    /// Seed one approved session, one pending request, one
    /// audit entry, one running command, one running
    /// transfer, and one connected executor; returns the
    /// minted token so tests can assert it never appears
    /// in a snapshot payload, plus the running relays'
    /// receivers so they stay admitted.
    fn seed_next_ui_state(
        state: &AppState,
    ) -> (
        String,
        tokio::sync::mpsc::Receiver<crate::pending_streams::StreamEvent>,
        tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
    ) {
        let at = now();
        let mut store = lock_unpoisoned(&state.store);
        store
            .create_request(
                &config(),
                TOKEN,
                &next_ui_seed_request("req-approved", [5; 16], at - 20),
                Some("203.0.113.9"),
                Some("10.0.0.1"),
                at - 20,
            )
            .unwrap();
        let intent = crate::ui::ApprovalIntent {
            request_id: "req-approved".to_owned(),
            ttl_secs: 900,
            sudo: true,
            approver_subject: "approver-1".to_owned(),
            approver_auth_time: at - 20,
            approver_amr: vec!["pwd".to_owned(), "totp".to_owned()],
            approver_acr: None,
            approver_username: Some("alice".to_owned()),
        };
        let issuer = crate::issuer_signing_key("issuer-1", &[7; 32], &[9; 32]).unwrap();
        let (jti, token) = store
            .approve_and_mint(&config(), &intent, &issuer, "musecutor", at - 20, None)
            .unwrap();
        store
            .create_request(
                &config(),
                TOKEN,
                &next_ui_seed_request("req-pending", [6; 16], at),
                Some("203.0.113.10"),
                None,
                at,
            )
            .unwrap();
        let mut completion = crate::AuditCompletion {
            exit_code: Some(0),
            timed_out: false,
            cancelled: false,
            stdout_bytes: 5,
            stderr_bytes: 0,
            stdout_sha384_hex: Some("ab".repeat(48)),
            stderr_sha384_hex: None,
            stdout_base64url: None,
            stderr_base64url: None,
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: Some(1240),
        };
        completion.attach_recorded_output(b"hello", b"");
        store
            .record_audit(
                "cmd-1",
                &jti,
                "host-b",
                "carol",
                true,
                "Check host-b uptime before deciding on a reboot.",
                "uptime",
                at,
                Some(&completion),
                None,
            )
            .unwrap();
        drop(store);
        let running_events = state
            .pending_streams
            .register_for_session(
                "cmd-running",
                crate::pending_streams::RelaySession {
                    jti: "jti-1".to_owned(),
                    machine: "host-b".to_owned(),
                    user: "carol".to_owned(),
                },
                crate::pending_streams::RunningCommandInfo {
                    purpose: "Watch the fictional log.".to_owned(),
                    command: "tail -f fictional.log".to_owned(),
                    sudo: true,
                    elevated: true,
                    started_at: at - 5,
                },
            )
            .unwrap();
        let transfer_events = seed_running_transfer(state, at);
        let (sender, _receiver) =
            std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
        lock_unpoisoned(&state.channel_registry).register(
            "host-b",
            "carol",
            true,
            3,
            "1.0.0",
            at,
            sender,
            Arc::new(tokio::sync::Notify::new()),
        );
        (token, running_events, transfer_events)
    }

    /// Seed one in-flight download for the running
    /// snapshot (#661), resumed at 1234 confirmed bytes.
    fn seed_running_transfer(
        state: &AppState,
        at: i64,
    ) -> tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent> {
        state
            .pending_transfers
            .register_at_for_session(
                "transfer-running",
                1234,
                crate::pending_transfers::RelaySession {
                    jti: "jti-1".to_owned(),
                    machine: "host-b".to_owned(),
                    user: "carol".to_owned(),
                },
                crate::pending_transfers::RunningTransferInfo {
                    id: "audit-transfer".to_owned(),
                    sudo: true,
                    started_at: at - 9,
                    ..transfer_info()
                },
            )
            .unwrap()
    }

    async fn next_ui_session_cookie(session_store: &tower_sessions::MemoryStore) -> String {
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
                username: Some("admin".to_owned()),
                groups: std::collections::HashSet::from(["admins".to_owned()]),
                auth_time: now(),
                amr: std::collections::HashSet::from(["pwd".to_owned()]),
                acr: None,
            },
            now(),
        )
        .await
        .unwrap();
        seed.save().await.unwrap();
        format!("musecutor_session={}", seed.id().unwrap())
    }

    fn assert_next_ui_snapshot_shapes(bodies: &std::collections::HashMap<&str, serde_json::Value>) {
        for (path, json) in bodies {
            assert!(json["server_time"].as_i64().is_some(), "{path} server_time");
            // Every snapshot envelope carries the coordinator
            // build identity for the footer (#781): the same
            // label, hash, and commit date `--version` prints.
            assert_eq!(
                json["build"]["version"],
                musecutor_protocol::version::VERSION_LABEL,
                "{path} build version"
            );
            assert_eq!(
                json["build"]["commit"],
                musecutor_protocol::version::GIT_HASH,
                "{path} build commit"
            );
            assert_eq!(
                json["build"]["date"],
                musecutor_protocol::version::GIT_COMMIT_DATE,
                "{path} build date"
            );
        }
        let pending = &bodies["/ui/next/api/pending"]["requests"][0];
        assert_eq!(pending["request_id"], "req-pending");
        assert_eq!(pending["machine"], "host-b");
        assert_eq!(pending["user"], "carol");
        assert_eq!(pending["sudo"], true);
        assert_eq!(pending["status"], "pending");
        assert_eq!(pending["requestor_ip"], "203.0.113.10");
        assert!(
            pending["fingerprint"]
                .as_str()
                .is_some_and(|f| !f.is_empty())
        );
        let request = &bodies["/ui/next/api/requests/req-pending"]["request"];
        assert_eq!(request["request_id"], "req-pending");
        assert_eq!(request["ttl_secs"], 1800);
        // The seeded UI session is password-only, so both
        // snapshots say re-authentication is required (#629).
        assert!(bodies["/ui/next/api/pending"]["sudo_fresh_until"].is_null());
        assert!(bodies["/ui/next/api/requests/req-pending"]["sudo_fresh_until"].is_null());
        let session = &bodies["/ui/next/api/sessions"]["sessions"][0];
        assert_eq!(session["request_id"], "req-approved");
        assert_eq!(session["status"], "active");
        assert_eq!(session["approver_subject"], "approver-1");
        assert_eq!(session["approver_username"], "alice");
        assert_eq!(session["command_count"], 1);
        assert!(session["last_command_at"].as_i64().is_some());
        assert_eq!(session["sudo"], true);
        let audit = &bodies["/ui/next/api/audit"];
        assert_eq!(audit["total"], 1);
        assert!(audit["next_before"].is_null());
        let entry = &audit["entries"][0];
        assert!(entry["id"].as_i64().is_some_and(|id| id > 0));
        assert_eq!(entry["command_id"], "cmd-1");
        assert_eq!(entry["command"], "uptime");
        assert_eq!(entry["completion"]["exit_code"], 0);
        assert_eq!(entry["completion"]["stdout_bytes"], 5);
        assert_eq!(entry["completion"]["stdout_base64url"], "aGVsbG8");
        assert_eq!(entry["completion"]["duration_ms"], 1240);
        let running = &bodies["/ui/next/api/running"]["running"][0];
        assert_eq!(running["command_id"], "cmd-running");
        assert_eq!(running["machine"], "host-b");
        assert_eq!(running["user"], "carol");
        assert_eq!(running["sudo"], true);
        assert_eq!(running["elevated"], true);
        assert_eq!(running["purpose"], "Watch the fictional log.");
        assert_eq!(running["command"], "tail -f fictional.log");
        assert_eq!(running["stdout_bytes"], 7);
        // "tick 1\n" in the audit snapshot's base64url encoding.
        assert_eq!(running["stdout_base64url"], "dGljayAxCg");
        assert_eq!(running["stdout_truncated"], false);
        assert_eq!(running["stderr_bytes"], 5);
        assert_eq!(running["stderr_base64url"], "d2Fybgo");
        // The in-flight transfer rides the running snapshot
        // (#661): direction, path, and confirmed progress,
        // metadata only.
        let transfer = &bodies["/ui/next/api/running"]["transfers"][0];
        assert_eq!(transfer["id"], "audit-transfer");
        assert_eq!(transfer["transfer_id"], "transfer-running");
        assert_eq!(transfer["machine"], "host-b");
        assert_eq!(transfer["user"], "carol");
        assert_eq!(transfer["sudo"], true);
        assert_eq!(transfer["direction"], "download");
        assert_eq!(transfer["purpose"], "Fetch the fictional report.");
        assert_eq!(transfer["path"], "/srv/report.txt");
        assert_eq!(transfer["bytes"], 1234);
        assert!(transfer["total_bytes"].is_null());
        let executor = &bodies["/ui/next/api/executors"]["executors"][0];
        assert_eq!(executor["machine"], "host-b");
        assert_eq!(executor["elevation_available"], true);
        assert_eq!(executor["protocol_version"], 3);
        assert_eq!(executor["package_version"], "1.0.0");
    }

    #[tokio::test]
    async fn next_ui_snapshots_require_session_and_serve_seeded_state() {
        let session_store = tower_sessions::MemoryStore::default();
        let state = test_state(session_store.clone());
        let (token, _running_events, _transfer_events) = seed_next_ui_state(&state);
        // Live output lands in the running snapshot (#624).
        for (stream, data) in [
            (
                musecutor_protocol::stream::OutputStream::Stdout,
                &b"tick 1\n"[..],
            ),
            (
                musecutor_protocol::stream::OutputStream::Stderr,
                &b"warn\n"[..],
            ),
        ] {
            state
                .pending_streams
                .offer_chunk(
                    &FrameSource {
                        machine: "host-b".to_owned(),
                        user: "carol".to_owned(),
                        generation: 1,
                    },
                    "cmd-running",
                    musecutor_protocol::stream::StreamChunk::new(stream, 0, data),
                )
                .await;
        }
        let app = router(state);
        let paths = [
            "/ui/next/api/pending",
            "/ui/next/api/requests/req-pending",
            "/ui/next/api/sessions",
            "/ui/next/api/audit",
            "/ui/next/api/running",
            "/ui/next/api/executors",
        ];
        // Unauthenticated: JSON 401 on every snapshot, never a
        // login redirect.
        for path in paths {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["error"], "unauthorized", "{path}");
        }
        let cookie = next_ui_session_cookie(&session_store).await;
        let mut bodies = std::collections::HashMap::new();
        for path in paths {
            let response = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("cookie", &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let text = String::from_utf8(body.to_vec()).unwrap();
            // No credential material in any payload: not the
            // minted token, not session keys, not the master
            // token.
            assert!(!text.contains(&token), "{path} leaks the minted token");
            assert!(!text.contains(TOKEN), "{path} leaks the master token");
            assert!(!text.contains("public_key"), "{path} leaks key fields");
            assert!(!text.contains("discord"), "{path} leaks notifier fields");
            bodies.insert(
                path,
                serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            );
        }
        assert_next_ui_snapshot_shapes(&bodies);
        // Unknown request id: JSON 404, still authenticated.
        let response = app
            .oneshot(
                Request::get("/ui/next/api/requests/nope")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "not_found");
    }

    #[tokio::test]
    async fn every_response_carries_security_headers() {
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        for path in ["/healthz", "/ui/pending"] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let headers = response.headers();
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
            assert_eq!(headers[header::REFERRER_POLICY], "no-referrer", "{path}");
            assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY", "{path}");
            assert_eq!(
                headers[header::CONTENT_SECURITY_POLICY],
                "frame-ancestors 'none'",
                "{path}"
            );
            assert_eq!(headers[header::CACHE_CONTROL], "no-store", "{path}");
        }
    }

    #[tokio::test]
    async fn root_redirects_to_next_ui_pending() {
        // #659: the coordinator root lands on the UI instead of
        // 404ing; unauthenticated, the pending shell then
        // redirects through login and back to that path.
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        let response = app
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/ui/next/pending");
    }

    #[tokio::test]
    async fn healthz_ok_only_when_store_and_config_complete() {
        // Complete (subsystems entirely absent) + live store: ok.
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        let response = app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Half a channel (key without allowlist): not ready.
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.channel_private_key = Some(Arc::new([7_u8; 32]));
        let response = router(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Empty machine allowlist rejects everything: not ready.
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.config = Arc::new(Config {
            master_token_sha384: [0_u8; 48],
            allowed_machines: std::collections::HashSet::new(),
            allowed_users: std::collections::HashSet::from(["carol".to_owned()]),
        });
        let response = router(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn healthz_recovers_when_store_lock_is_poisoned() {
        // Health reporting agrees with request handling (#711):
        // both recover a poisoned store lock instead of healthz
        // reporting 503 forever while requests succeed.
        let state = test_state(tower_sessions::MemoryStore::default());
        let store = state.store.clone();
        let poisoner = std::thread::spawn(move || {
            let _guard = store.lock().unwrap();
            panic!("poison the store lock");
        });
        assert!(poisoner.join().is_err());
        let response = router(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn small_routes_refuse_oversized_bodies() {
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        // Oversized create and poll bodies are refused by the
        // extractor limit before any handler runs.
        for path in ["/v1/session-requests", "/v1/session-requests/req-1/poll"] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .extension(ConnectInfo(
                            "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                        ))
                        .body(Body::from("x".repeat(SMALL_JSON_BODY_LIMIT + 1)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
        // An oversized UI form post is refused the same way.
        let response = app
            .clone()
            .oneshot(
                Request::post("/ui/logout")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "csrf={}",
                        "x".repeat(UI_FORM_BODY_LIMIT)
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // Oversized command, transfer-start, and chunk-batch
        // bodies are refused the same way, before any
        // verification of the (absent) signed material.
        for (path, limit) in [
            ("/v1/commands", SIGNED_ENVELOPE_BODY_LIMIT),
            ("/v1/transfers", SIGNED_ENVELOPE_BODY_LIMIT),
            ("/v1/transfers/transfer-1/chunks", TRANSFER_BATCH_BODY_LIMIT),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .body(Body::from("x".repeat(limit + 1)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
        // A legitimate-size command body still reaches the
        // handler (malformed signed material, not a size
        // refusal).
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/commands")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // A legitimate-size create body still reaches the
        // handler (unauthorized without a bearer token, not a
        // size refusal).
        let body = serde_json::to_string(&request(false, None)).unwrap();
        assert!(body.len() < SMALL_JSON_BODY_LIMIT);
        let response = app
            .oneshot(
                Request::post("/v1/session-requests")
                    .header("content-type", "application/json")
                    .extension(ConnectInfo(
                        "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn unauthenticated_ui_routes_redirect_to_login() {
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        // Cutover (#676): old entry points redirect to the
        // next-UI equivalents (deep link preserved), which
        // then handle the login redirect; the `?legacy=1`
        // fallback pages still redirect straight to login.
        for (path, location) in [
            ("/ui/pending", "/ui/next/pending"),
            ("/ui/sessions", "/ui/next/sessions"),
            ("/ui/audit", "/ui/next/audit"),
            ("/ui/executors", "/ui/next/executors"),
            (
                "/ui/requests/some-request",
                "/ui/next/requests/some-request",
            ),
            ("/ui/pending?legacy=1", "/ui/login"),
            ("/ui/sessions?legacy=1", "/ui/login"),
            ("/ui/audit?legacy=1", "/ui/login"),
            ("/ui/executors?legacy=1", "/ui/login"),
            ("/ui/requests/some-request?legacy=1", "/ui/login"),
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(
                response.headers().get(header::LOCATION).unwrap(),
                location,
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
        let ui_events = Arc::new(crate::ui_events::UiEvents::new());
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
            oidc_metadata: Arc::new(crate::oidc::ProviderMetadataCache::default()),
            login_gate: Arc::new(LoginGate::default()),
            channel_private_key: None,
            executor_allowlist: Arc::new(
                musecutor_protocol::allowlist::ExecutorAllowlist::default(),
            ),
            channel_registry: Arc::new(Mutex::new(
                crate::channel_registry::ChannelRegistry::default(),
            )),
            pending_streams: Arc::new(crate::pending_streams::PendingStreams::with_ui_events(
                Arc::clone(&ui_events),
            )),
            pending_transfers: Arc::new(crate::pending_transfers::PendingTransfers::default()),
            upload_sessions: Arc::new(Mutex::new(std::collections::HashMap::new())),
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
            channel_handshakes: Arc::new(ChannelHandshakeGate::default()),
            ui_events,
            vapid: None,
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
    async fn deny_after_approve_reports_not_pending_and_edits_nothing() {
        // #687: denying an already-approved request must not
        // report denial, must not edit the Discord message to
        // denied, and must leave the live session alone.
        let (app, cookie, csrf, store) = next_ui_app(&["pwd"], false, true).await;
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/approve",
            &cookie,
            serde_json::json!({"csrf": csrf, "ttl_secs": 900, "sudo": false}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "approved"}));
        let (status, body) = post_json(
            &app,
            "/ui/next/api/requests/req-1/deny",
            &cookie,
            serde_json::json!({"csrf": csrf}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"status": "not_pending"}));
        assert_eq!(store.lock().unwrap().list_sessions(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn deny_core_edits_discord_only_on_real_transition() {
        // #687: the Discord status edit matches real
        // transitions only; a second deny edits nothing.
        let notifier = Arc::new(RecordingNotifier::default());
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.notifier = Some(Arc::clone(&notifier) as Arc<dyn crate::notify::Notifier>);
        {
            let mut store = state.store.lock().unwrap();
            store
                .create_request(
                    &config(),
                    TOKEN,
                    &request_at_wall_now(false),
                    None,
                    None,
                    now(),
                )
                .unwrap();
            store.set_discord_message_id("req-1", "msg-1").unwrap();
        }
        assert!(deny_core(&state, "req-1").unwrap());
        for _ in 0..100 {
            if !notifier.edits.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(notifier.edits.lock().unwrap().len(), 1);
        assert!(!deny_core(&state, "req-1").unwrap());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(notifier.edits.lock().unwrap().len(), 1);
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

    /// Notifier whose `send` blocks until released, standing
    /// in for a slow webhook (#552).
    struct BlockingNotifier {
        entered: std::sync::mpsc::Sender<()>,
        release: Arc<std::sync::Barrier>,
    }

    impl crate::notify::Notifier for BlockingNotifier {
        fn send(&self, _message: &str) -> Result<(), String> {
            let _ = self.entered.send(());
            self.release.wait();
            Ok(())
        }

        fn edit(&self, _message_id: &str, _message: &str) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn slow_mint_notifier_does_not_block_revocation() {
        // #552: mint notifications run on a blocking task
        // outside the store lock, so revocation completes
        // while the webhook call is still stuck.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let release = Arc::new(std::sync::Barrier::new(2));
        let notifier = Arc::new(BlockingNotifier {
            entered: entered_tx,
            release: Arc::clone(&release),
        });
        let (mut state, _token, jti, _receiver) = approved_transfer_state(false);
        state.notifier = Some(notifier as Arc<dyn crate::notify::Notifier>);
        let request = lock_unpoisoned(&state.store)
            .get_request("req-1", now())
            .unwrap()
            .unwrap();
        notify_mint(&state, &jti, &request);
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("notifier entered");

        let store = Arc::clone(&state.store);
        let revoke_jti = jti.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let revoked = lock_unpoisoned(&store).revoke(&revoke_jti);
            let _ = done_tx.send(revoked);
        });
        let revoked = done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("revocation completes while notifier is blocked");
        assert!(revoked.unwrap());
        release.wait();
    }

    #[test]
    fn poisoned_store_and_registry_locks_recover() {
        // #552: a panic while holding the store or registry
        // lock must not wedge later requests.
        let state = test_state(tower_sessions::MemoryStore::default());
        let store = Arc::clone(&state.store);
        let _ = std::thread::spawn(move || {
            let _guard = store.lock().unwrap();
            panic!("poison the store lock");
        })
        .join();
        assert!(lock_unpoisoned(&state.store).list_pending(now()).is_ok());

        let registry = Arc::clone(&state.channel_registry);
        let _ = std::thread::spawn(move || {
            let _guard = registry.lock().unwrap();
            panic!("poison the registry lock");
        })
        .join();
        assert_eq!(
            lock_unpoisoned(&state.channel_registry).connected().len(),
            0
        );
    }

    fn transfer_issuer() -> musecutor_protocol::jws::IssuerSigningKey {
        use ed25519_dalek::SigningKey as EdSigningKey;
        use ml_dsa::{Seed, SigningKey as MlSigningKey};

        musecutor_protocol::jws::IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<musecutor_protocol::ml_dsa::MlDsa65>::from_seed(&Seed::from(
                [9; 32],
            )),
        }
    }

    /// Approved session at wall-clock time (the route verifies
    /// against `now()`), with a fake executor channel capturing
    /// dispatched frames when `executor` is set.
    fn approved_transfer_state(
        executor: bool,
    ) -> (
        AppState,
        String,
        String,
        std::sync::mpsc::Receiver<ChannelFrame>,
    ) {
        use musecutor_protocol::pop::sign_pop;

        use crate::tests::{TOKEN, config, session};
        use crate::{SessionRequest, SessionRequestBody};

        let wall = now();
        let key = session();
        let verifying = key.verifying_key();
        let body = SessionRequestBody {
            request_id: "req-1".to_owned(),
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            ttl_secs: None,
            purpose: "Transfer a report.".to_owned(),
            ed25519_public_key: Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
            ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(
                verifying.ml_dsa_65.encode().as_slice(),
            ),
        };
        let proof = sign_pop(
            &key,
            &body.request_id,
            "POST",
            "/v1/session-requests",
            &serde_json::to_vec(&body).unwrap(),
            wall,
            &[5; 16],
            &body.purpose,
        )
        .unwrap();
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(
                &config(),
                TOKEN,
                &SessionRequest { body, proof },
                None,
                None,
                wall,
            )
            .unwrap();
        let intent = crate::ui::ApprovalIntent {
            request_id: "req-1".to_owned(),
            ttl_secs: 900,
            sudo: false,
            approver_subject: "approver-1".to_owned(),
            approver_auth_time: wall,
            approver_amr: vec!["pwd".to_owned()],
            approver_acr: None,
            approver_username: None,
        };
        let (jti, token) = store
            .approve_and_mint(
                &config(),
                &intent,
                &transfer_issuer(),
                "musecutor",
                wall,
                None,
            )
            .unwrap();
        let mut state = test_state(tower_sessions::MemoryStore::default());
        state.store = Arc::new(Mutex::new(store));
        state.issuer = Some(Arc::new(transfer_issuer().verifying_key()));
        let (sender, receiver) =
            std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
        if executor {
            state.channel_registry.lock().unwrap().register(
                "host-b",
                "carol",
                false,
                1,
                "0.1.0",
                wall,
                sender,
                Arc::new(tokio::sync::Notify::new()),
            );
        }
        (state, token, jti, receiver)
    }

    fn upload_body(contents: &[u8]) -> musecutor_protocol::transfer::UploadStart {
        use sha2::{Digest, Sha384};

        musecutor_protocol::transfer::UploadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
            size: u64::try_from(contents.len()).unwrap(),
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(contents)),
            mode: None,
            overwrite: false,
        }
    }

    fn upload_start_body(token: &str, jti: &str, contents: &[u8], nonce: u8) -> String {
        use musecutor_protocol::pop::sign_pop;
        use musecutor_protocol::transfer::TRANSFER_START_PATH;

        let verifying = crate::tests::session().verifying_key();
        let body = upload_body(contents);
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            now(),
            &[nonce; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        serde_json::json!({
            "kind": "upload",
            "request": {
                "token": token,
                "proof": proof,
                "body": body,
                "session_ed25519_public_key":
                    Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
                "session_ml_dsa_65_public_key":
                    Base64UrlUnpadded::encode_string(verifying.ml_dsa_65.encode().as_slice()),
            },
        })
        .to_string()
    }

    fn download_start_body(token: &str, jti: &str, offset: u64, nonce: u8) -> String {
        use musecutor_protocol::pop::sign_pop;
        use musecutor_protocol::transfer::{DownloadStart, TRANSFER_START_PATH};

        let verifying = crate::tests::session().verifying_key();
        let body = DownloadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
            offset,
        };
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            now(),
            &[nonce; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        serde_json::json!({
            "kind": "download",
            "request": {
                "token": token,
                "proof": proof,
                "body": body,
                "session_ed25519_public_key":
                    Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
                "session_ml_dsa_65_public_key":
                    Base64UrlUnpadded::encode_string(verifying.ml_dsa_65.encode().as_slice()),
            },
        })
        .to_string()
    }

    fn transfer_batch_body(
        jti: &str,
        transfer_id: &str,
        chunks: &[musecutor_protocol::transfer::TransferChunk],
        trailer: Option<&musecutor_protocol::transfer::TransferTrailer>,
        nonce: u8,
    ) -> String {
        use musecutor_protocol::pop::sign_pop;

        let batch = serde_json::json!({"chunks": chunks, "trailer": trailer});
        let batch_bytes = serde_json::to_vec(&batch).unwrap();
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            &format!("/v1/transfers/{transfer_id}/chunks"),
            &batch_bytes,
            now(),
            &[nonce; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        serde_json::json!({"proof": proof, "batch": batch}).to_string()
    }

    async fn next_dispatched_frame(
        receiver: &mut std::sync::mpsc::Receiver<ChannelFrame>,
    ) -> ChannelFrame {
        for _ in 0..500 {
            match receiver.try_recv() {
                Ok(frame) => return frame,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panic!("executor frame channel disconnected")
                }
            }
        }
        panic!("no executor frame dispatched");
    }

    async fn response_lines(response: Response) -> Vec<serde_json::Value> {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(body.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn transfer_body_shapes_reject_unknown_fields() {
        let mut start: serde_json::Value =
            serde_json::from_str(&upload_start_body("token", "jti", b"hello", 71)).unwrap();
        assert!(serde_json::from_value::<TransferStartBody>(start.clone()).is_ok());
        start["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<TransferStartBody>(start).is_err());

        let batch = serde_json::json!({"chunks": [], "trailer": null});
        assert!(serde_json::from_value::<UploadBatch>(batch.clone()).is_ok());
        let mut extra = batch;
        extra["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<UploadBatch>(extra).is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn upload_start_and_windowed_batches_relay_acks_and_completion() {
        use musecutor_protocol::transfer::{TransferAck, TransferChunk, TransferTrailer};

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let body = upload_body(b"hello");
        let transfer_id = body.transfer_id.clone();
        let trailer = TransferTrailer {
            transfer_id: transfer_id.clone(),
            size: 5,
            sha384: body.sha384.clone(),
        };
        let app = router(state);
        // Start is its own request; the response waits for
        // the executor's initial acknowledgement, so drive
        // it concurrently with the fake executor.
        let start_app = app.clone();
        let start_body = upload_start_body(&token, &jti, b"hello", 72);
        let start = tokio::spawn(async move {
            start_app
                .oneshot(
                    Request::post("/v1/transfers")
                        .header("content-type", "application/json")
                        .body(Body::from(start_body))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        let frame = next_dispatched_frame(&mut frames).await;
        let ChannelFrame::UploadStart { request } = frame else {
            panic!("upload start expected, got {frame:?}");
        };
        assert_eq!(request.body, body);
        pending
            .offer_ack(
                &transfer_frame_source(),
                TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: 0,
                },
            )
            .await;
        let response = start.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/x-ndjson"
        );
        let lines = response_lines(response).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["type"], "ack");
        assert_eq!(lines[0]["ack"]["next_offset"], 0);

        // A batch with a proof for another purpose is
        // refused and dispatches nothing.
        let bad = {
            use musecutor_protocol::pop::sign_pop;
            let batch = serde_json::json!({"chunks": [], "trailer": null});
            let proof = sign_pop(
                &crate::tests::session(),
                &jti,
                "POST",
                &format!("/v1/transfers/{transfer_id}/chunks"),
                &serde_json::to_vec(&batch).unwrap(),
                now(),
                &[41; 16],
                "Another purpose entirely.",
            )
            .unwrap();
            serde_json::json!({"proof": proof, "batch": batch}).to_string()
        };
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/chunks"))
                    .body(Body::from(bad))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(frames.try_recv().is_err());

        // A gap chunk batch answers with the expected offset
        // and keeps the upload held for resend.
        let gap = TransferChunk::new(transfer_id.clone(), 3, b"lo");
        let batch_app = app.clone();
        let batch_body = transfer_batch_body(&jti, &transfer_id, &[gap], None, 42);
        let batch_path = format!("/v1/transfers/{transfer_id}/chunks");
        let batch = tokio::spawn(async move {
            batch_app
                .oneshot(
                    Request::post(batch_path)
                        .body(Body::from(batch_body))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferChunk { .. }
        ));
        pending
            .offer_ack(
                &transfer_frame_source(),
                TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: 0,
                },
            )
            .await;
        let lines = response_lines(batch.await.unwrap()).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["ack"]["next_offset"], 0);

        // The real chunk plus trailer in one batch: chunk
        // ack, completion ack, terminal complete record.
        let chunk = TransferChunk::new(transfer_id.clone(), 0, b"hello");
        let batch_app = app.clone();
        let batch_body = transfer_batch_body(&jti, &transfer_id, &[chunk], Some(&trailer), 43);
        let batch_path = format!("/v1/transfers/{transfer_id}/chunks");
        let batch = tokio::spawn(async move {
            batch_app
                .oneshot(
                    Request::post(batch_path)
                        .body(Body::from(batch_body))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferChunk { .. }
        ));
        pending
            .offer_ack(
                &transfer_frame_source(),
                TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: 5,
                },
            )
            .await;
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferComplete { .. }
        ));
        pending
            .offer_ack(
                &transfer_frame_source(),
                TransferAck {
                    transfer_id: transfer_id.clone(),
                    next_offset: 5,
                },
            )
            .await;
        let lines = response_lines(batch.await.unwrap()).await;
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["ack"]["next_offset"], 5);
        assert_eq!(lines[1]["ack"]["next_offset"], 5);
        assert_eq!(lines[2]["type"], "complete");
        assert_eq!(lines[2]["trailer"]["size"], 5);

        // Completion removed the held upload: a further
        // batch is an unknown transfer.
        let response = app
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/chunks"))
                    .body(Body::from(transfer_batch_body(
                        &jti,
                        &transfer_id,
                        &[],
                        None,
                        44,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn upload_start_fresh_proof_resumes_held_upload_and_replay_refuses() {
        use musecutor_protocol::transfer::TransferAck;

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let transfer_id = upload_body(b"hello").transfer_id;
        let app = router(state);
        let mut last_start_body = String::new();
        for (nonce, retained) in [(73_u8, 0_u64), (74, 3)] {
            let start_app = app.clone();
            let start_body = upload_start_body(&token, &jti, b"hello", nonce);
            last_start_body.clone_from(&start_body);
            let start = tokio::spawn(async move {
                start_app
                    .oneshot(
                        Request::post("/v1/transfers")
                            .body(Body::from(start_body))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            });
            assert!(matches!(
                next_dispatched_frame(&mut frames).await,
                ChannelFrame::UploadStart { .. }
            ));
            pending
                .offer_ack(
                    &transfer_frame_source(),
                    TransferAck {
                        transfer_id: transfer_id.clone(),
                        next_offset: retained,
                    },
                )
                .await;
            let lines = response_lines(start.await.unwrap()).await;
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0]["ack"]["next_offset"], retained);
        }
        // Replaying the captured start refuses on the proof
        // nonce (#550) and dispatches nothing.
        let replay = app
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(last_start_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        assert!(frames.try_recv().is_err());
    }

    #[tokio::test]
    async fn download_start_streams_chunks_from_resume_offset() {
        use musecutor_protocol::transfer::{TransferChunk, TransferTrailer};
        use sha2::{Digest, Sha384};

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let transfer_id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let app = router(state);
        let start_body = download_start_body(&token, &jti, 2, 61);
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(start_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Replaying the captured start body refuses on the
        // proof nonce (#549) and dispatches nothing new.
        let replay = app
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(start_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        // The dispatched start carries the proof-bound offset
        // so the executor streams only the tail.
        let frame = next_dispatched_frame(&mut frames).await;
        let ChannelFrame::DownloadStart { request } = frame else {
            panic!("download start expected, got {frame:?}");
        };
        assert_eq!(request.body.offset, 2);
        assert_eq!(request.body.transfer_id, transfer_id);
        // A resent chunk at or below the resume offset
        // dedups in the relay; only the next chunk streams.
        assert_eq!(
            pending
                .offer_chunk(
                    &transfer_frame_source(),
                    TransferChunk::new(transfer_id.clone(), 0, b"he")
                )
                .await,
            crate::pending_transfers::ChunkOutcome::Duplicate { ack: 2 }
        );
        pending
            .offer_chunk(
                &transfer_frame_source(),
                TransferChunk::new(transfer_id.clone(), 2, b"llo"),
            )
            .await;
        pending
            .offer_complete(
                &transfer_frame_source(),
                TransferTrailer {
                    transfer_id,
                    size: 5,
                    sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(b"hello")),
                },
            )
            .await;
        let lines = response_lines(response).await;
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["type"], "chunk");
        let chunk: TransferChunk = serde_json::from_value(lines[0]["chunk"].clone()).unwrap();
        assert_eq!(chunk.offset, 2);
        assert_eq!(chunk.data_bytes().unwrap(), b"llo");
        assert_eq!(lines[1]["type"], "complete");
        assert_eq!(lines[1]["trailer"]["size"], 5);
    }

    #[tokio::test]
    async fn transfer_route_refusals_are_http_statuses() {
        // Malformed start body.
        let (state, _token, _jti, _frames) = approved_transfer_state(true);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from("not json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        // An upload start naming a resume offset is
        // malformed: the executor reports the upload resume
        // offset in the start acknowledgement, and unknown
        // fields do not deserialize.
        let (state, token, jti, frames) = approved_transfer_state(true);
        let mut start: serde_json::Value =
            serde_json::from_str(&upload_start_body(&token, &jti, b"hello", 75)).unwrap();
        start["resume_offset"] = serde_json::json!(3);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(start.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(frames.try_recv().is_err());
        // Executor offline fails fast and frees the relay
        // registration.
        let (state, token, jti, _frames) = approved_transfer_state(false);
        let pending = Arc::clone(&state.pending_transfers);
        let transfer_id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(download_start_body(&token, &jti, 0, 62)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"], "executor_offline");
        assert_eq!(value["verified"], true);
        assert!(pending.register(&transfer_id).is_ok());
        // A relay already registered for the transfer ID is a
        // conflict, and nothing dispatches.
        let (state, token, jti, frames) = approved_transfer_state(true);
        let _held = state
            .pending_transfers
            .register(&Base64UrlUnpadded::encode_string(&[7; 16]))
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(download_start_body(&token, &jti, 0, 63)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(frames.try_recv().is_err());
        // A batch for an unknown transfer is a 404.
        let (state, _token, jti, _frames) = approved_transfer_state(true);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers/unknown-transfer-id/chunks")
                    .body(Body::from(transfer_batch_body(
                        &jti,
                        "unknown-transfer-id",
                        &[],
                        None,
                        45,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn command_dispatch_refusals_are_enumerated() {
        use musecutor_protocol::pop::sign_pop_elevated;

        // Connected instance without a root helper: an
        // elevate-flagged command is elevation_unavailable,
        // not executor_offline (#560).
        for (executor, expected) in [(true, "elevation_unavailable"), (false, "executor_offline")] {
            let (state, token, jti, frames) = approved_transfer_state(executor);
            let command = serde_json::json!({
                "argv": ["id"],
                "cwd": "/srv/work dir",
                "env": [["MODE", "x y"]],
                "timeout_secs": 120,
            });
            let proof = sign_pop_elevated(
                &crate::tests::session(),
                &jti,
                "POST",
                "/v1/commands",
                &serde_json::to_vec(&command).unwrap(),
                now(),
                &[11; 16],
                "Check root identity.",
                true,
            )
            .unwrap();
            let body =
                serde_json::json!({"token": token, "proof": proof, "command": command}).to_string();
            let replay = body.clone();
            let response = router(state.clone())
                .oneshot(
                    Request::post("/v1/commands")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["error"], expected);
            assert!(
                value["message"].as_str().unwrap().starts_with(expected),
                "{value}"
            );
            assert!(frames.try_recv().is_err(), "nothing dispatched");
            // #683: a dispatch refusal after proof
            // verification has already recorded the nonce
            // (the replay gate precedes dispatch), so the
            // same proof replayed refuses 401 instead of
            // dispatching on the second attempt.
            let response = router(state)
                .oneshot(
                    Request::post("/v1/commands")
                        .header("content-type", "application/json")
                        .body(Body::from(replay))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(frames.try_recv().is_err(), "replay dispatched nothing");
        }
    }

    #[tokio::test]
    async fn download_disconnect_cancels_on_executor() {
        use musecutor_protocol::transfer::TransferAbortReason;

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(download_start_body(&token, &jti, 0, 64)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::DownloadStart { .. }
        ));
        drop(response);
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Cancelled,
                ..
            }
        ));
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
