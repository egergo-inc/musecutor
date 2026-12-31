use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_csrf::CsrfToken;
use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::channel::{ChannelFrame, ChannelMessage, PROTOCOL_VERSION};
use musecutor_protocol::pop::ProofOfPossession;
use musecutor_protocol::priority::{PriorityQueue, message_priority};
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
    /// Client-driven transfer state (#58, #799).
    pub pending_transfers: Arc<crate::pending_transfers::PendingTransfers>,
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

/// How long an executor instance may stay disconnected
/// before its in-flight command relays fail with
/// `executor_disconnected` (#599). Transfers are not
/// failed here: the client retries its chunk with backoff
/// until the idle timeout, so a reconnect inside it
/// reconciles by pushback or range re-service (#799). A
/// channel drop is not executor death: a live executor
/// reconnects after a 1-second initial backoff and resumes
/// unacknowledged stream chunks (#68), so failing relays
/// on the drop itself would break resume for every
/// transient network blip.
/// Fifteen seconds covers that first reconnect plus its
/// handshake and a short coordinator-side outage (a
/// reverse-proxy restart, a network flap) during which
/// resume should still win; an instance still absent
/// after it is treated as dead and its clients fail
/// promptly instead of waiting out the 130-second relay
/// deadline. The value is operator config
/// (`MUSECUTOR_EXECUTOR_DISCONNECT_GRACE_SECS`, #864)
/// defaulting to
/// [`crate::EXECUTOR_DISCONNECT_GRACE_SECS`]; this constant
/// is that default as a [`Duration`].
pub const EXECUTOR_DISCONNECT_GRACE: Duration =
    Duration::from_secs(crate::EXECUTOR_DISCONNECT_GRACE_SECS);
/// Bound on one channel-pump socket send (#709): a dead peer
/// that stops reading cannot park the pump past this, and the
/// supersede close signal is observed during the send, not
/// only while the pump is idle.
pub const CHANNEL_SEND_DEADLINE: Duration = Duration::from_secs(30);
/// Bound on executor-channel inactivity (#883): the pump
/// closes a registered channel that receives no inbound
/// frame — binary channel frame or WebSocket ping — for
/// this long, unregistering the executor so the disconnect
/// grace starts. Keepalive stays executor-driven (30 s
/// ping, 20 s pong deadline on its side); the coordinator
/// only enforces that the mandatory pings actually arrive,
/// so 60 s is two missed pings. The value is operator
/// config (`MUSECUTOR_CHANNEL_INACTIVITY_DEADLINE_SECS`)
/// defaulting to
/// [`crate::CHANNEL_INACTIVITY_DEADLINE_SECS`]; this
/// constant is that default as a [`Duration`].
pub const CHANNEL_INACTIVITY_DEADLINE: Duration =
    Duration::from_secs(crate::CHANNEL_INACTIVITY_DEADLINE_SECS);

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
/// absence's resume window.
fn fail_disconnected_instance(state: &AppState, machine: &str, user: &str, generation: u64) {
    if !lock_unpoisoned(&state.channel_registry).absence_started_by(machine, user, generation) {
        return;
    }
    let commands = state.pending_streams.cancel_instance(machine, user);
    if !commands.is_empty() {
        eprintln!(
            "executor {machine}/{user} disconnected past grace: failed {} command relays",
            commands.len()
        );
    }
}

/// Receive one transfer waiter event within `deadline`.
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
/// transfers (the executor deletes any upload temp). A
/// chunk request already dispatching when revocation lands
/// answers from its waiter or times out retryably, and its
/// next chunk proof is refused against the revoked
/// session. Returns how many command and transfer entries
/// were cancelled.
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
                "hint": "longer work is started detached by the command itself (e.g. nohup/setsid with output to a file) and polled with ordinary commands",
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
    // transitions into: purpose from the proof, argv
    // joined with spaces (the raw command
    // JSON when argv is not a string array, as the
    // executor's rejection audit renders it).
    // Exact argv when well-formed (#849), matching what
    // the audit entry will carry on completion.
    let presented_argv = musecutor_protocol::channel::presented_argv(&parsed.command);
    let running_info = crate::pending_streams::RunningCommandInfo {
        purpose: parsed.proof.payload.purpose.clone(),
        command: match &presented_argv {
            Some(argv) => argv.join(" "),
            None => parsed.command.to_string(),
        },
        argv: presented_argv,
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

/// Body of `POST /v1/transfers` (#337, #799), discriminated
/// by `kind`. Both directions carry the command-shaped
/// proof request; the capability token inside the request
/// plus the proof are the authority, exactly as on the
/// command route.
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

/// The upload chunk envelope (#821): the same
/// `{"proof": ProofOfPossession, "chunk": ...}` shape as
/// every other signed request, carried length-prefixed
/// ahead of the raw chunk bytes because the proof's
/// ML-DSA-65 signature cannot ride in a header. The proof
/// signs the chunk metadata; the signed metadata SHA-384
/// covers the raw bytes that follow the envelope.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadChunkEnvelope {
    proof: ProofOfPossession,
    chunk: musecutor_protocol::transfer::UploadChunkMeta,
}

/// Longest a transfer start waits for the executor's start
/// answer: the shared start deadline (#799). A download
/// start hashes the whole file (up to 4 GiB) before
/// answering; the registry entry is governed by this
/// deadline, not the 60-second idle timeout, while the
/// answer is pending, so a slow hash is never swept
/// mid-wait. A silent executor still cannot hold the
/// request forever.
const TRANSFER_START_DEADLINE: Duration =
    Duration::from_secs(musecutor_protocol::transfer::TRANSFER_START_TIMEOUT_SECS as u64 + 10);

/// Longest one chunk request waits for the executor's
/// answer before answering a retryable timeout: the client
/// retries the same chunk with backoff until the 60-second
/// idle timeout, and pushback/range re-service reconciles
/// a chunk the executor did process (#799).
const TRANSFER_CHUNK_DEADLINE: Duration = Duration::from_secs(20);

fn transfer_json(value: serde_json::Value) -> Response {
    Json(value).into_response()
}

fn transfer_abort_response(
    transfer_id: &str,
    reason: musecutor_protocol::transfer::TransferAbortReason,
) -> Response {
    transfer_json(serde_json::json!({
        "type": "abort",
        "transfer_id": transfer_id,
        "reason": reason,
    }))
}

fn transfer_error_response(error: &str, transfer_id: &str) -> Response {
    transfer_json(serde_json::json!({
        "type": "error",
        "error": error,
        "transfer_id": transfer_id,
    }))
}

/// Expire coordinator transfer state idle past the timeout
/// (#799) and audit incomplete expiries as
/// aborted/expired with bytes moved. Runs on transfer
/// route entry and running/audit snapshot reads; the
/// executor expires its own state on its keepalive tick,
/// so no frame is dispatched here.
fn sweep_expired_transfers(state: &AppState) {
    for expired in state.pending_transfers.expire_idle(Instant::now()) {
        if !expired.complete {
            record_transfer_audit(
                state,
                &expired.running,
                expired.running.bytes,
                Some("expired"),
            );
        }
    }
}

/// Record the coordinator audit entry when a transfer
/// completes at its last byte (#799), exactly once via the
/// registry's audit claim.
fn audit_transfer_complete(state: &AppState, transfer_id: &str, size: u64) {
    if let Some(running) = state.pending_transfers.claim_audit(transfer_id) {
        record_transfer_audit(state, &running, size, None);
    }
}

/// Close a landed upload (#825): drop the coordinator
/// entry now that the executor's landed acknowledgement
/// is being relayed (or a retried final chunk is being
/// answered from the completed entry), recording
/// completion exactly once through the release.
fn release_landed_upload(state: &AppState, transfer_id: &str, size: u64) {
    if let Some(running) = state.pending_transfers.release_landed_upload(transfer_id) {
        record_transfer_audit(state, &running, size, None);
    }
}

/// Dispatch one transfer message to an executor instance,
/// retrying a full dispatch queue briefly (feeding the
/// internal pieces of one client chunk can momentarily
/// fill it while the pump drains). `Err(code)` is the
/// retryable error code for the client: `executor_offline`
/// or `dispatch_queue_full`.
async fn dispatch_transfer_message(
    state: &AppState,
    machine: &str,
    user: &str,
    message: impl Into<ChannelMessage>,
) -> Result<(), &'static str> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut message = message.into();
    loop {
        let dispatched = lock_unpoisoned(&state.channel_registry).dispatch(machine, user, message);
        match dispatched {
            Ok(()) => return Ok(()),
            Err(crate::channel_registry::DispatchError::Offline(_)) => {
                return Err("executor_offline");
            }
            Err(crate::channel_registry::DispatchError::QueueFull(returned)) => {
                if Instant::now() >= deadline {
                    return Err("dispatch_queue_full");
                }
                message = *returned;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

/// Split one accepted upload chunk into binary transfer
/// pieces (#830), retained for the exact-fill tests: the
/// streaming upload path (#833) cuts the same pieces from
/// the request body as it arrives instead of from a
/// collected chunk. each full piece fills one maximum Noise
/// plaintext exactly — 65,519 bytes of header, envelope,
/// and raw tail, the tail being
/// `65,519 - 3 - envelope_len` bytes for that piece's
/// envelope — so a full 4 MiB client chunk is about 65
/// pieces and the final piece of a ragged chunk carries
/// the remainder. Offsets continue the chunk exactly; an
/// empty chunk yields no pieces (upload chunks are never
/// empty). Pieces are built as the iterator advances, so
/// feeding a chunk never holds a second whole copy of it
/// beside the chunk itself.
#[cfg(test)]
fn binary_upload_pieces<'a>(
    transfer_id: &'a str,
    offset: u64,
    data: &'a [u8],
) -> impl Iterator<Item = ChannelMessage> + 'a {
    use musecutor_protocol::binary_transfer::{BinaryTransferPiece, exact_fill_tail_len};

    let mut pos = 0_usize;
    std::iter::from_fn(move || {
        let remaining = data.len().checked_sub(pos)?;
        if remaining == 0 {
            return None;
        }
        let piece_offset = offset + u64::try_from(pos).unwrap_or(u64::MAX);
        // The transfer ID came from a verified start and
        // fits the envelope cap; if it ever did not, the
        // remainder rides as one piece and encode refuses
        // it, cancelling the relay instead of truncating.
        let tail_len =
            exact_fill_tail_len(transfer_id, piece_offset, remaining).unwrap_or(remaining);
        let piece = BinaryTransferPiece {
            transfer_id: transfer_id.to_owned(),
            offset: piece_offset,
            data: data[pos..pos + tail_len].to_vec(),
        };
        pos += tail_len;
        Some(ChannelMessage::Binary(piece))
    })
}

/// Coordinator file-transfer start (#58, #799):
/// `POST /v1/transfers`.
///
/// Verification and dispatch happen before the answer, so
/// a refused start is an HTTP status (400 malformed, 401
/// unauthorized, 403 policy, 409 the transfer ID is
/// already live, 503 executor offline), never a record.
/// Replaying a captured start refuses 401 on the proof
/// nonce and dispatches nothing. On success the answer is
/// one JSON record: `started` with the whole-file size and
/// SHA-384 (measured and hashed by the executor for a
/// download, echoed from the signed body for an upload),
/// or an `abort` record naming the executor's refusal.
/// The client then drives sequential chunks to
/// `POST /v1/transfers/{transfer_id}/chunks` and, for a
/// download, signals completion to
/// `POST /v1/transfers/{transfer_id}/complete` after
/// hash verification (#811); 60 idle seconds expire both
/// sides when no signal arrives.
#[allow(clippy::too_many_lines)]
async fn transfer_start(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    sweep_expired_transfers(&state);
    let Some(issuer) = &state.issuer else {
        return error_response(ServerError::Store);
    };
    let Ok(start) = serde_json::from_slice::<TransferStartBody>(&body) else {
        return error_response(ServerError::Malformed);
    };
    let (transfer_id, presented_ed, presented_ml, verified) = match &start {
        TransferStartBody::Upload { request } => (
            request.body.transfer_id.clone(),
            request.session_ed25519_public_key.clone(),
            request.session_ml_dsa_65_public_key.clone(),
            crate::proxy::verify_upload(&state.store, issuer, request, now()),
        ),
        TransferStartBody::Download { request } => (
            request.body.transfer_id.clone(),
            request.session_ed25519_public_key.clone(),
            request.session_ml_dsa_65_public_key.clone(),
            crate::proxy::verify_download(&state.store, issuer, request, now()),
        ),
    };
    let (claims, record) = match verified {
        Ok(verified) => verified,
        Err(err) => return error_response(err),
    };
    if presented_ed != Base64UrlUnpadded::encode_string(&record.ed25519_public_key)
        || presented_ml != Base64UrlUnpadded::encode_string(&record.ml_dsa_65_public_key)
    {
        return error_response(ServerError::Unauthorized);
    }
    // Scoped so the store guard is out of the future before
    // the start-answer await below.
    let mut events = {
        // Hold the store lock across the still-active
        // recheck, registration, and dispatch (#428), like
        // the command route: revocation flips the record
        // and cancels transfers under the same lock.
        let store_guard = lock_unpoisoned(&state.store);
        if !session_still_active(&store_guard, &claims.jti, now()) {
            return error_response(ServerError::Unauthorized);
        }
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
        if let Err(error) = state.pending_transfers.register(
            &transfer_id,
            crate::pending_transfers::RelaySession {
                jti: claims.jti.clone(),
                machine: claims.scope.machine.clone(),
                user: claims.scope.user.clone(),
            },
            crate::pending_transfers::RunningTransferInfo {
                id: audit_id,
                direction,
                purpose,
                path,
                total_bytes,
                started_at: now(),
                started: Instant::now(),
            },
        ) {
            return error_response(match error {
                crate::pending_transfers::RegisterError::Full => ServerError::RateLimited,
                crate::pending_transfers::RegisterError::Duplicate => ServerError::Duplicate,
            });
        }
        let Some(events) = state.pending_transfers.begin_wait(&transfer_id) else {
            state.pending_transfers.cancel(&transfer_id);
            return error_response(ServerError::Duplicate);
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
        match lock_unpoisoned(&state.channel_registry).dispatch(
            &claims.scope.machine,
            &claims.scope.user,
            frame,
        ) {
            Ok(()) => events,
            Err(error) => {
                state.pending_transfers.cancel(&transfer_id);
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
        }
    };
    let event = recv_transfer_event(&mut events, TRANSFER_START_DEADLINE).await;
    state.pending_transfers.end_wait(&transfer_id);
    match event {
        Some(Some(crate::pending_transfers::TransferEvent::Started(started))) => {
            if started.transfer_id != transfer_id
                || !started.sha384_well_formed()
                || started.size > musecutor_protocol::transfer::MAX_TRANSFER_BYTES
            {
                state.pending_transfers.cancel(&transfer_id);
                return transfer_error_response("malformed", &transfer_id);
            }
            state.pending_transfers.touch(&transfer_id);
            if started.size == 0 && matches!(start, TransferStartBody::Download { .. }) {
                // Empty download: complete at the last
                // (zero) byte. Uploads are never empty;
                // size at least 1 is validated at start.
                audit_transfer_complete(&state, &transfer_id, 0);
            }
            transfer_json(serde_json::json!({"type": "started", "started": started}))
        }
        Some(Some(crate::pending_transfers::TransferEvent::Abort { reason, .. })) => {
            // The channel handler removed the entry and
            // recorded the abort audit.
            transfer_abort_response(&transfer_id, reason)
        }
        None => {
            // No answer in time: keep the entry (the start
            // may still land and answer into the void); the
            // idle timeout expires it. The client error is
            // terminal for this start attempt.
            transfer_error_response("executor_timeout", &transfer_id)
        }
        _ => transfer_error_response("malformed", &transfer_id),
    }
}

/// One client chunk request body as a stream (#833): the
/// upload path reads the length-prefixed proof envelope
/// first, runs the offer/pushback exchange, and only then
/// consumes piece bytes, so the body is never collected
/// whole. `leftover` holds the surplus of a segment that
/// overran an exact read (envelope bytes arriving in the
/// same segment as the first chunk bytes).
struct ChunkBody {
    stream: axum::body::BodyDataStream,
    leftover: Vec<u8>,
}

impl ChunkBody {
    fn new(body: axum::body::Body) -> Self {
        Self {
            stream: body.into_data_stream(),
            leftover: Vec::new(),
        }
    }

    /// Next body segment: a retained surplus first, then
    /// the stream. `None` is a clean end of body.
    async fn next_segment(&mut self) -> Option<Result<axum::body::Bytes, axum::Error>> {
        use futures_util::StreamExt as _;

        if !self.leftover.is_empty() {
            return Some(Ok(axum::body::Bytes::from(std::mem::take(
                &mut self.leftover,
            ))));
        }
        self.stream.next().await
    }

    /// Read exactly `count` bytes (the envelope prefix and
    /// segment), retaining any surplus as the first chunk
    /// bytes. `None` on a truncated or failed body.
    async fn read_exact(&mut self, count: usize) -> Option<Vec<u8>> {
        let mut collected = Vec::with_capacity(count);
        while collected.len() < count {
            match self.next_segment().await {
                Some(Ok(segment)) => {
                    let want = count - collected.len();
                    if segment.len() <= want {
                        collected.extend_from_slice(&segment);
                    } else {
                        collected.extend_from_slice(&segment[..want]);
                        self.leftover.extend_from_slice(&segment[want..]);
                    }
                }
                Some(Err(_)) | None => return None,
            }
        }
        Some(collected)
    }

    /// Collect the whole body up to `cap` bytes: the
    /// download chunk envelope, which is small JSON.
    /// `None` on an over-cap, truncated, or failed body.
    async fn read_all(&mut self, cap: usize) -> Option<Vec<u8>> {
        let mut collected = Vec::new();
        while let Some(segment) = self.next_segment().await {
            let segment = segment.ok()?;
            if collected.len() + segment.len() > cap {
                return None;
            }
            collected.extend_from_slice(&segment);
        }
        Some(collected)
    }

    /// Discard the rest of the body in the background
    /// (#833): an answer that precedes the piece bytes —
    /// pushback, a refused proof, a landed shortcut —
    /// goes out while the client is still sending, and
    /// draining the remainder (bounded by the route body
    /// limit and a deadline) lets the client's send
    /// complete and the answer arrive instead of the
    /// connection closing over unread bytes and the
    /// answer being lost. Drained bytes are never fed to
    /// the executor.
    fn drain(self) {
        let mut stream = self.stream;
        tokio::spawn(async move {
            use futures_util::StreamExt as _;

            let _ = tokio::time::timeout(Duration::from_secs(60), async {
                while stream.next().await.is_some() {}
            })
            .await;
        });
    }
}

/// One client chunk (#799): `POST
/// /v1/transfers/{transfer_id}/chunks`.
///
/// The proof is dual-signed fresh per chunk over the chunk
/// metadata, bound to the admitting session `jti`, this
/// route path, and the start purpose, so the transfer ID
/// in the route alone is never authority to move bytes.
/// Download: the body is `{"proof": ProofOfPossession,
/// "chunk": {transfer_id, offset, length}}` and a
/// successful answer is the raw range bytes as an
/// `application/octet-stream` body (#808) with transfer ID
/// and offset headers, streamed as pieces arrive (#832);
/// abort and error answers stay JSON records,
/// distinguishable by content type. Upload: the body is
/// one length-prefixed envelope JSON segment (`{"proof",
/// "chunk"}` metadata) then the raw chunk bytes as
/// `application/octet-stream` (#821) with an explicit
/// content length and no metadata headers (the
/// ML-DSA-65-bearing proof never rides a header); the
/// coordinator reads and verifies the envelope first and
/// runs the offer/pushback exchange before consuming
/// piece bytes, streaming an accepted chunk into
/// exact-fill binary pieces as it arrives (#833). The
/// answer is one `ack` record — the executor's wanted
/// offset, which is pushback when it differs from the
/// offered offset, and `landed` when the final byte
/// hash-verified and landed. Executor offline/timeout
/// answers are retryable `error` records; the client
/// retries the same chunk with backoff until the idle
/// timeout. An unknown transfer ID is a 404; a refused
/// proof is a 401 and dispatches nothing.
#[allow(clippy::too_many_lines)]
async fn transfer_chunks(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    use musecutor_protocol::transfer::{TransferDirection, validate_chunk_range};

    sweep_expired_transfers(&state);
    let mut body = ChunkBody::new(body);
    // A declared body past the chunk cap refuses before
    // anything is read; the route body limit bounds the
    // stream itself as it is consumed (#833).
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > TRANSFER_CHUNK_BODY_LIMIT)
    {
        body.drain();
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Some(transfer) = state.pending_transfers.state(&transfer_id) else {
        body.drain();
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "unknown_transfer", "transfer_id": transfer_id})),
        )
            .into_response();
    };
    let Some(size) = transfer.size else {
        // Start not yet answered; the client cannot know a
        // valid range yet.
        body.drain();
        return transfer_error_response("not_started", &transfer_id);
    };
    match transfer.info.direction {
        TransferDirection::Upload => {
            upload_chunk(&state, &transfer_id, &transfer, size, &headers, body).await
        }
        TransferDirection::Download => {
            // The download envelope is small JSON; collect
            // it under the signed-envelope cap.
            let Some(bytes) = body.read_all(SIGNED_ENVELOPE_BODY_LIMIT).await else {
                return error_response(ServerError::Malformed);
            };
            let Ok(envelope) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                return error_response(ServerError::Malformed);
            };
            let (Some(proof_value), Some(chunk_value)) = (
                envelope.get("proof").cloned(),
                envelope.get("chunk").cloned(),
            ) else {
                return error_response(ServerError::Malformed);
            };
            if envelope.as_object().is_none_or(|object| object.len() != 2) {
                return error_response(ServerError::Malformed);
            }
            let Ok(proof) = serde_json::from_value::<ProofOfPossession>(proof_value) else {
                return error_response(ServerError::Malformed);
            };
            let Ok(request) = serde_json::from_value::<
                musecutor_protocol::transfer::DownloadChunkRequest,
            >(chunk_value) else {
                return error_response(ServerError::Malformed);
            };
            if request.transfer_id != transfer_id {
                return error_response(ServerError::Malformed);
            }
            if request.length > musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "chunk_too_large",
                        "max_chunk_bytes": musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES,
                        "transfer_id": transfer_id,
                    })),
                )
                    .into_response();
            }
            let Ok(proof_bytes) = request.canonical_bytes() else {
                return error_response(ServerError::Malformed);
            };
            let path = format!("/v1/transfers/{transfer_id}/chunks");
            if let Err(err) = crate::proxy::verify_transfer_chunk(
                &state.store,
                &transfer.session.jti,
                &proof,
                &path,
                &proof_bytes,
                &transfer.info.purpose,
                now(),
            ) {
                return error_response(err);
            }
            // Bounds against the started size, after the
            // proof: an out-of-file range is a clean
            // refusal, never dispatched. Every chunk is
            // non-empty.
            if validate_chunk_range(request.offset, request.length, size).is_err() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "range_invalid",
                        "transfer_id": transfer_id,
                        "size": size,
                    })),
                )
                    .into_response();
            }
            let Some(events) = state.pending_transfers.begin_wait(&transfer_id) else {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({"error": "transfer_busy", "transfer_id": transfer_id})),
                )
                    .into_response();
            };
            // A download chunk streams its body after this
            // handler returns (#832), so it owns the waiter
            // and ends the wait itself.
            download_chunk(
                &state,
                &transfer_id,
                &transfer.session.machine,
                &transfer.session.user,
                &request,
                size,
                events,
            )
            .await
        }
    }
}

/// Abort one upload on a streamed chunk's final
/// length/hash mismatch (#833): pieces already flowed
/// before the hash completed, so the chunk cannot simply
/// refuse as retryable — the transfer aborts, the
/// executor deletes its temp and releases its slot on
/// the abort frame (control priority, ahead of any queued
/// pieces), nothing lands, the coordinator entry drops
/// with its abort audit exactly once, and the client
/// answers the abort record naming the fresh-start
/// remedy. The chunk-completing piece is withheld until
/// the hash verifies, so a mismatch never lands even on
/// the final chunk.
async fn abort_upload_hash_mismatch(
    state: &AppState,
    transfer_id: &str,
    machine: &str,
    user: &str,
) -> Response {
    use musecutor_protocol::transfer::TransferAbortReason;

    if let Some(running) = state.pending_transfers.abort_local(transfer_id) {
        record_transfer_audit(
            state,
            &running,
            running.bytes,
            Some(TransferAbortReason::HashMismatch.code()),
        );
    }
    // Best effort: an offline executor expires its state
    // and temp on the idle timeout instead.
    let _ = dispatch_transfer_message(
        state,
        machine,
        user,
        ChannelFrame::TransferAbort {
            transfer_id: transfer_id.to_owned(),
            reason: TransferAbortReason::HashMismatch,
        },
    )
    .await;
    transfer_abort_response(transfer_id, TransferAbortReason::HashMismatch)
}

/// Serve one upload chunk (#821, #833): read the
/// length-prefixed proof envelope first, verify the chunk
/// proof, and run the offer/pushback exchange before
/// consuming piece bytes. On pushback (or a landed
/// shortcut, or any refusal after the envelope) the
/// answer goes out while the client may still be sending
/// and the remaining body is drained and discarded — no
/// pieces flow. On accept, request-body bytes are
/// forwarded as exact-fill binary pieces (#830) as they
/// arrive while the chunk SHA-384 is computed
/// incrementally, so the client-to-coordinator and
/// coordinator-to-executor hops overlap; the
/// chunk-completing piece is withheld until the final
/// length and hash verify, and a mismatch aborts the
/// transfer (temp deleted, nothing lands) rather than
/// refusing a retryable chunk. A body that ends short of
/// the signed length is a retryable truncation: pieces
/// already fed reconcile by pushback on the client's
/// retry. The landed acknowledgement closes the transfer
/// on both sides at once (#825).
#[allow(clippy::too_many_lines)]
async fn upload_chunk(
    state: &AppState,
    transfer_id: &str,
    transfer: &crate::pending_transfers::TransferState,
    size: u64,
    headers: &HeaderMap,
    mut body: ChunkBody,
) -> Response {
    use musecutor_protocol::binary_transfer::{BinaryTransferPiece, exact_fill_tail_len};
    use musecutor_protocol::transfer::{
        MAX_UPLOAD_CHUNK_ENVELOPE_BYTES, UPLOAD_CHUNK_CONTENT_TYPE, UPLOAD_CHUNK_PREFIX_LEN_BYTES,
        validate_chunk_range,
    };
    use sha2::Digest as _;

    use crate::pending_transfers::TransferEvent;

    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let content_type = header(header::CONTENT_TYPE.as_str()).unwrap_or_default();
    if content_type
        .split(';')
        .next()
        .is_none_or(|kind| kind.trim() != UPLOAD_CHUNK_CONTENT_TYPE)
    {
        body.drain();
        return error_response(ServerError::Malformed);
    }
    // Explicit content length naming exactly the framed
    // body (#821), checked against the envelope and the
    // signed chunk length once the envelope is read.
    let Some(content_length) = header(header::CONTENT_LENGTH.as_str())
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|length| *length <= TRANSFER_CHUNK_BODY_LIMIT)
    else {
        body.drain();
        return error_response(ServerError::Malformed);
    };
    // One length-prefixed envelope segment (#821):
    // [u32 BE envelope length]
    // [{"proof": ProofOfPossession, "chunk": meta}]
    // [raw chunk bytes]. Only the envelope is read before
    // the offer; truncation, oversize envelope, and shape
    // mismatch refuse malformed before proof verification
    // records the nonce.
    let read_envelope = async {
        let prefix = body.read_exact(UPLOAD_CHUNK_PREFIX_LEN_BYTES).await?;
        let envelope_len = u32::from_be_bytes(prefix.try_into().ok()?) as usize;
        if envelope_len == 0 || envelope_len > MAX_UPLOAD_CHUNK_ENVELOPE_BYTES {
            return None;
        }
        let envelope_json = body.read_exact(envelope_len).await?;
        Some((envelope_len, envelope_json))
    };
    let Some(Some((envelope_len, envelope_json))) =
        tokio::time::timeout(TRANSFER_CHUNK_DEADLINE, read_envelope)
            .await
            .ok()
    else {
        body.drain();
        return error_response(ServerError::Malformed);
    };
    let Ok(envelope) = serde_json::from_slice::<UploadChunkEnvelope>(&envelope_json) else {
        body.drain();
        return error_response(ServerError::Malformed);
    };
    let proof = envelope.proof;
    let meta = envelope.chunk;
    if meta.transfer_id != transfer_id {
        body.drain();
        return error_response(ServerError::Malformed);
    }
    if meta.length > musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES {
        body.drain();
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "chunk_too_large",
                "max_chunk_bytes": musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES,
                "transfer_id": transfer_id,
            })),
        )
            .into_response();
    }
    if content_length
        != UPLOAD_CHUNK_PREFIX_LEN_BYTES
            + envelope_len
            + usize::try_from(meta.length).unwrap_or(usize::MAX)
    {
        body.drain();
        return error_response(ServerError::Malformed);
    }
    let Ok(proof_bytes) = meta.canonical_bytes() else {
        body.drain();
        return error_response(ServerError::Malformed);
    };
    // The proof verifies before any piece byte is
    // consumed; the signed chunk hash is checked
    // incrementally as the accepted body streams, so a
    // hash mismatch now aborts the transfer (#833) and
    // the nonce is burned either way.
    let path = format!("/v1/transfers/{transfer_id}/chunks");
    if let Err(err) = crate::proxy::verify_transfer_chunk(
        &state.store,
        &transfer.session.jti,
        &proof,
        &path,
        &proof_bytes,
        &transfer.info.purpose,
        now(),
    ) {
        body.drain();
        return error_response(err);
    }
    // Bounds against the started size, after the proof:
    // an out-of-file range is a clean refusal, never
    // dispatched. Every chunk is non-empty; uploads are
    // never zero-size.
    if validate_chunk_range(meta.offset, meta.length, size).is_err() {
        body.drain();
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "range_invalid",
                "transfer_id": transfer_id,
                "size": size,
            })),
        )
            .into_response();
    }
    if transfer.complete {
        // The landed acknowledgement arrived after its
        // chunk request timed out (#825): answer the
        // retried final chunk as landed from the
        // completed entry and drop it here instead of
        // dispatching to state that no longer exists. The
        // proof above already bound this chunk to the
        // admitting session, and no piece bytes are
        // consumed.
        release_landed_upload(state, transfer_id, size);
        body.drain();
        return transfer_json(serde_json::json!({
            "type": "ack",
            "ack": {
                "transfer_id": transfer_id,
                "next_offset": size,
                "landed": true,
            },
        }));
    }
    let Some(mut events) = state.pending_transfers.begin_wait(transfer_id) else {
        body.drain();
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "transfer_busy", "transfer_id": transfer_id})),
        )
            .into_response();
    };
    let machine = &transfer.session.machine;
    let user = &transfer.session.user;
    if let Err(code) = dispatch_transfer_message(
        state,
        machine,
        user,
        ChannelFrame::TransferOffer {
            transfer_id: transfer_id.to_owned(),
            offset: meta.offset,
            length: meta.length,
        },
    )
    .await
    {
        state.pending_transfers.end_wait(transfer_id);
        body.drain();
        return transfer_error_response(code, transfer_id);
    }
    state.pending_transfers.touch(transfer_id);
    // Offer answer: pushback (wanted != offered), accept
    // (wanted == offered), landed, or abort — all before
    // any piece byte is consumed.
    let offer_ack = loop {
        match recv_transfer_event(&mut events, TRANSFER_CHUNK_DEADLINE).await {
            Some(Some(TransferEvent::Ack(ack))) if ack.transfer_id == transfer_id => break ack,
            Some(Some(TransferEvent::Abort { reason, .. })) => {
                body.drain();
                return transfer_abort_response(transfer_id, reason);
            }
            Some(Some(_)) => {}
            Some(None) => {
                body.drain();
                return transfer_error_response("transfer_closed", transfer_id);
            }
            None => {
                state.pending_transfers.end_wait(transfer_id);
                body.drain();
                return transfer_error_response("executor_timeout", transfer_id);
            }
        }
    };
    if offer_ack.landed {
        release_landed_upload(state, transfer_id, size);
        body.drain();
        return transfer_json(serde_json::json!({"type": "ack", "ack": offer_ack}));
    }
    if offer_ack.next_offset != meta.offset {
        // Pushback: the answer goes out before the piece
        // bytes are consumed, no pieces flow, and the
        // remaining body is drained and discarded while
        // the client adjusts to the wanted offset.
        state.pending_transfers.end_wait(transfer_id);
        body.drain();
        return transfer_json(serde_json::json!({"type": "ack", "ack": offer_ack}));
    }
    // Accepted: stream the body into exact-fill binary
    // pieces as it arrives, hashing incrementally. A
    // piece is cut the moment its tail fills, except the
    // chunk-completing piece, which is withheld until
    // the body ends and the length and hash verify.
    let mut hasher = sha2::Sha384::new();
    let mut received: u64 = 0;
    let mut sent: u64 = 0;
    let mut buffer: Vec<u8> = Vec::new();
    let piece_tail = |sent: u64| {
        let remaining = usize::try_from(meta.length - sent).unwrap_or(usize::MAX);
        exact_fill_tail_len(transfer_id, meta.offset + sent, remaining).unwrap_or(remaining)
    };
    let mut tail = piece_tail(0);
    loop {
        // An executor abort mid-stream (a write failure,
        // revocation) ends the chunk without feeding
        // further pieces; the entry is already removed
        // and audited by the frame handler.
        match events.try_recv() {
            Ok(TransferEvent::Abort { reason, .. }) => {
                body.drain();
                return transfer_abort_response(transfer_id, reason);
            }
            Ok(_) | Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                body.drain();
                return transfer_error_response("transfer_closed", transfer_id);
            }
        }
        let Ok(Some(Ok(segment))) = tokio::time::timeout(
            crate::pending_transfers::TRANSFER_IDLE_TIMEOUT,
            body.next_segment(),
        )
        .await
        else {
            break;
        };
        received += segment.len() as u64;
        hasher.update(&segment);
        if received > meta.length {
            // More bytes than the signed length: a final
            // length mismatch after pieces may have
            // flowed, so the transfer aborts (#833).
            body.drain();
            return abort_upload_hash_mismatch(state, transfer_id, machine, user).await;
        }
        let mut slice: &[u8] = &segment;
        while !slice.is_empty() {
            if sent + tail as u64 == meta.length {
                // The chunk-completing piece: accumulate
                // it whole (at most one exact-fill tail)
                // and withhold it until the hash verifies.
                buffer.extend_from_slice(slice);
                break;
            }
            let want = tail - buffer.len();
            let take = want.min(slice.len());
            buffer.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
            if buffer.len() == tail {
                let piece = BinaryTransferPiece {
                    transfer_id: transfer_id.to_owned(),
                    offset: meta.offset + sent,
                    data: std::mem::take(&mut buffer),
                };
                sent += tail as u64;
                if let Err(code) =
                    dispatch_transfer_message(state, machine, user, ChannelMessage::Binary(piece))
                        .await
                {
                    // Retryable: the retry's offer pushback
                    // names wherever the executor got to.
                    state.pending_transfers.end_wait(transfer_id);
                    body.drain();
                    return transfer_error_response(code, transfer_id);
                }
                tail = piece_tail(sent);
            }
        }
        state.pending_transfers.touch(transfer_id);
    }
    if received != meta.length {
        // The body ended short of the signed length (a
        // disconnect or a stall past the idle timeout):
        // retryable, and pieces already fed reconcile by
        // pushback on the client's retry.
        state.pending_transfers.end_wait(transfer_id);
        return transfer_error_response("chunk_truncated", transfer_id);
    }
    if Base64UrlUnpadded::encode_string(&hasher.finalize()) != meta.sha384 {
        return abort_upload_hash_mismatch(state, transfer_id, machine, user).await;
    }
    // Length and hash verified: release the withheld
    // chunk-completing piece, then answer the executor's
    // next wanted offset, landed on the final byte.
    debug_assert_eq!(sent + buffer.len() as u64, meta.length);
    let piece = BinaryTransferPiece {
        transfer_id: transfer_id.to_owned(),
        offset: meta.offset + sent,
        data: buffer,
    };
    if let Err(code) =
        dispatch_transfer_message(state, machine, user, ChannelMessage::Binary(piece)).await
    {
        state.pending_transfers.end_wait(transfer_id);
        return transfer_error_response(code, transfer_id);
    }
    loop {
        match recv_transfer_event(&mut events, TRANSFER_CHUNK_DEADLINE).await {
            Some(Some(TransferEvent::Ack(ack))) if ack.transfer_id == transfer_id => {
                if ack.landed {
                    release_landed_upload(state, transfer_id, size);
                } else {
                    state.pending_transfers.end_wait(transfer_id);
                }
                return transfer_json(serde_json::json!({"type": "ack", "ack": ack}));
            }
            Some(Some(TransferEvent::Abort { reason, .. })) => {
                return transfer_abort_response(transfer_id, reason);
            }
            Some(Some(_)) => {}
            Some(None) => return transfer_error_response("transfer_closed", transfer_id),
            None => {
                state.pending_transfers.end_wait(transfer_id);
                return transfer_error_response("executor_timeout", transfer_id);
            }
        }
    }
}

/// Client download completion signal (#811):
/// `POST /v1/transfers/{transfer_id}/complete`.
///
/// The body is `{"proof": ProofOfPossession, "complete":
/// {transfer_id}}`; the proof is dual-signed fresh over
/// the completion body, bound to the admitting session
/// `jti`, this route, and the start purpose, so only the
/// session that started the download can signal it. The
/// signal is honoured only once the last byte already
/// arrived: the coordinator forwards `TransferComplete`
/// to the executor (releasing its concurrency slot),
/// drops its own entry, and records completion exactly
/// once. An unknown transfer is a 404 — a repeated
/// signal after release, which the client treats as
/// done — a premature or upload signal is a 409, and a
/// refused proof is a 401 dispatching nothing. Executor
/// offline answers a retryable error and keeps the
/// entry, so the client retries the signal; without
/// any signal the 60-second idle timeout still closes
/// both sides.
async fn transfer_complete(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    use musecutor_protocol::transfer::TransferDirection;

    sweep_expired_transfers(&state);
    let Some(transfer) = state.pending_transfers.state(&transfer_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "unknown_transfer", "transfer_id": transfer_id})),
        )
            .into_response();
    };
    let Ok(envelope) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return error_response(ServerError::Malformed);
    };
    let (Some(proof_value), Some(complete_value)) = (
        envelope.get("proof").cloned(),
        envelope.get("complete").cloned(),
    ) else {
        return error_response(ServerError::Malformed);
    };
    if envelope.as_object().is_none_or(|object| object.len() != 2) {
        return error_response(ServerError::Malformed);
    }
    let Ok(proof) = serde_json::from_value::<ProofOfPossession>(proof_value) else {
        return error_response(ServerError::Malformed);
    };
    let Ok(complete) =
        serde_json::from_value::<musecutor_protocol::transfer::DownloadComplete>(complete_value)
    else {
        return error_response(ServerError::Malformed);
    };
    if complete.transfer_id != transfer_id {
        return error_response(ServerError::Malformed);
    }
    let Ok(proof_bytes) = complete.canonical_bytes() else {
        return error_response(ServerError::Malformed);
    };
    let path = format!("/v1/transfers/{transfer_id}/complete");
    if let Err(err) = crate::proxy::verify_transfer_chunk(
        &state.store,
        &transfer.session.jti,
        &proof,
        &path,
        &proof_bytes,
        &transfer.info.purpose,
        now(),
    ) {
        return error_response(err);
    }
    if transfer.info.direction != TransferDirection::Download || !transfer.complete {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "not_complete", "transfer_id": transfer_id})),
        )
            .into_response();
    }
    if let Err(code) = dispatch_transfer_message(
        &state,
        &transfer.session.machine,
        &transfer.session.user,
        ChannelFrame::TransferComplete {
            transfer_id: transfer_id.clone(),
        },
    )
    .await
    {
        return transfer_error_response(code, &transfer_id);
    }
    // Release after dispatch: a repeated signal finds no
    // entry and answers 404, and the audit claim inside
    // the release keeps completion recorded exactly once
    // even against the last-byte audit.
    if let Some((running, Some(size))) = state
        .pending_transfers
        .release_completed(&transfer_id, &transfer.session.jti)
    {
        record_transfer_audit(&state, &running, size, None);
    }
    transfer_json(serde_json::json!({
        "type": "completed",
        "transfer_id": transfer_id,
    }))
}

/// Serve one download chunk (#808, #832): dispatch the
/// range, then stream each internal piece into the raw
/// HTTP body as it arrives instead of collecting the
/// whole chunk first, so the executor-to-coordinator and
/// coordinator-to-client hops overlap. The raw headers
/// and an explicit content length of exactly the
/// requested length go out with the first valid piece;
/// a failure before that piece (dispatch refusal, abort,
/// malformed piece, closed relay, deadline) still
/// answers the JSON error record, told apart from chunk
/// bytes by content type as before.
///
/// After the headers, a mid-stream abort, malformed
/// piece or acknowledgement, closed relay, or deadline
/// ends the body short of the explicit content length
/// with a stream error; the client refuses a short body
/// as a failed, retryable chunk and re-requests the
/// range, never treating the partial bytes as data. The
/// final byte is withheld until the range
/// acknowledgement validates, so every failure before
/// that acknowledgement — including one after the last
/// piece — ends the body short and stays signalable;
/// only then is the final byte released and the body
/// closed at exactly the content length. Progress was
/// recorded by the frame offers as pieces arrived, and
/// completion audits at the validating acknowledgement
/// for the final range, before the body closes, exactly
/// once as before.
///
/// This function owns the waiter: it ends the wait on a
/// pre-header answer, and the body task ends it when
/// the stream succeeds, fails, or the client
/// disconnects — before the final byte or the stream
/// error is queued, so a client that observes either
/// can retry the range without meeting `transfer_busy`.
#[allow(clippy::too_many_arguments)]
async fn download_chunk(
    state: &AppState,
    transfer_id: &str,
    machine: &str,
    user: &str,
    request: &musecutor_protocol::transfer::DownloadChunkRequest,
    size: u64,
    mut events: tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
) -> Response {
    use crate::pending_transfers::TransferEvent;

    if let Err(code) = dispatch_transfer_message(
        state,
        machine,
        user,
        ChannelFrame::TransferRange {
            transfer_id: transfer_id.to_owned(),
            offset: request.offset,
            length: request.length,
        },
    )
    .await
    {
        state.pending_transfers.end_wait(transfer_id);
        return transfer_error_response(code, transfer_id);
    }
    state.pending_transfers.touch(transfer_id);
    let deadline = Instant::now() + TRANSFER_CHUNK_DEADLINE;
    // Pre-header phase: wait for the first valid piece.
    // Binary pieces (#831) must continue the range
    // exactly; a stray piece from an earlier timed-out
    // attempt at another offset is dropped, one at the
    // expected offset is the same bytes, and an empty
    // piece carries no range byte and is dropped like a
    // stray. A piece overrunning the requested range is
    // malformed, as is an acknowledgement before any
    // piece: the range is non-empty, so it cannot
    // validate yet.
    let first = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match recv_transfer_event(&mut events, remaining).await {
            Some(Some(TransferEvent::Chunk(piece)))
                if piece.transfer_id == transfer_id
                    && piece.offset == request.offset
                    && !piece.data.is_empty() =>
            {
                if piece.data.len() as u64 > request.length {
                    state.pending_transfers.end_wait(transfer_id);
                    return transfer_error_response("malformed", transfer_id);
                }
                break piece.data;
            }
            Some(Some(TransferEvent::Chunk(_) | TransferEvent::Started(_))) => {}
            Some(Some(TransferEvent::Ack(_))) => {
                state.pending_transfers.end_wait(transfer_id);
                return transfer_error_response("malformed", transfer_id);
            }
            Some(Some(TransferEvent::Abort { reason, .. })) => {
                state.pending_transfers.end_wait(transfer_id);
                return transfer_abort_response(transfer_id, reason);
            }
            Some(None) => {
                state.pending_transfers.end_wait(transfer_id);
                return transfer_error_response("transfer_closed", transfer_id);
            }
            None => {
                state.pending_transfers.end_wait(transfer_id);
                return transfer_error_response("executor_timeout", transfer_id);
            }
        }
    };
    // Headers go out now, with the first piece streaming
    // behind them through a bounded body channel: a slow
    // client backpressures this task, and pieces already
    // offered wait in the bounded waiter channel. The
    // explicit content length is the requested length,
    // not a framework-derived body size, so a short
    // stream is detectable against it and the answer
    // never silently switches to chunked encoding.
    let (body_tx, body_rx) =
        tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(8);
    tokio::spawn(stream_download_body(
        state.clone(),
        transfer_id.to_owned(),
        request.offset,
        request.length,
        size,
        deadline,
        first,
        events,
        body_tx,
    ));
    let stream = futures_util::stream::unfold(body_rx, |mut body_rx| async move {
        body_rx.recv().await.map(|item| (item, body_rx))
    });
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                musecutor_protocol::transfer::DOWNLOAD_CHUNK_CONTENT_TYPE.to_owned(),
            ),
            (
                axum::http::HeaderName::from_static(
                    musecutor_protocol::transfer::DOWNLOAD_CHUNK_TRANSFER_ID_HEADER,
                ),
                transfer_id.to_owned(),
            ),
            (
                axum::http::HeaderName::from_static(
                    musecutor_protocol::transfer::DOWNLOAD_CHUNK_OFFSET_HEADER,
                ),
                request.offset.to_string(),
            ),
            (
                axum::http::header::CONTENT_LENGTH,
                request.length.to_string(),
            ),
            // Reverse proxies that buffer upstream
            // responses would otherwise hold pieces until
            // the chunk ends, defeating the streaming;
            // this header is the canonical per-response
            // opt-out, as on the NDJSON relay.
            (
                axum::http::HeaderName::from_static("x-accel-buffering"),
                "no".to_owned(),
            ),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Stream one download chunk body after its headers
/// (#832): send the first piece, then each exact-
/// continuation piece as it arrives, withholding the
/// final byte until the range acknowledgement
/// validates. Any abort, malformed piece or
/// acknowledgement, closed relay, or deadline before
/// that acknowledgement ends the body short of its
/// explicit content length with a stream error; the
/// waiter is released before the final byte or the
/// error is queued, and a client disconnect is noticed
/// through the body channel closing even while the
/// executor is silent.
#[allow(clippy::too_many_arguments)]
async fn stream_download_body(
    state: AppState,
    transfer_id: String,
    offset: u64,
    length: u64,
    size: u64,
    deadline: Instant,
    first: Vec<u8>,
    mut events: tokio::sync::mpsc::Receiver<crate::pending_transfers::TransferEvent>,
    body_tx: tokio::sync::mpsc::Sender<Result<axum::body::Bytes, std::io::Error>>,
) {
    use crate::pending_transfers::TransferEvent;

    let mut received = first.len() as u64;
    let mut held_final: Option<u8> = None;
    let mut to_send = first;
    if received == length {
        held_final = to_send.pop();
    }
    if !to_send.is_empty()
        && body_tx
            .send(Ok(axum::body::Bytes::from(to_send)))
            .await
            .is_err()
    {
        // The client disconnected before the first
        // piece landed; the range re-serves on retry.
        state.pending_transfers.end_wait(&transfer_id);
        return;
    }
    // End the body short: release the waiter first so
    // the client's retry is never `transfer_busy`,
    // then queue the stream error that truncates the
    // body against its explicit content length.
    macro_rules! fail_short {
        () => {{
            state.pending_transfers.end_wait(&transfer_id);
            let _ = body_tx
                .send(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "download chunk stream ended short",
                )))
                .await;
            return;
        }};
    }
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            fail_short!();
        }
        let event = tokio::select! {
            event = events.recv() => event,
            // A client disconnect is noticed even while
            // the executor is silent, through the body
            // channel closing.
            () = body_tx.closed() => {
                state.pending_transfers.end_wait(&transfer_id);
                return;
            }
            () = tokio::time::sleep(remaining) => fail_short!(),
        };
        match event {
            Some(TransferEvent::Chunk(piece))
                if piece.transfer_id == transfer_id
                    && piece.offset == offset + received
                    && !piece.data.is_empty() =>
            {
                if received + piece.data.len() as u64 > length {
                    fail_short!();
                }
                received += piece.data.len() as u64;
                let mut data = piece.data;
                if received == length {
                    held_final = data.pop();
                }
                if !data.is_empty()
                    && body_tx
                        .send(Ok(axum::body::Bytes::from(data)))
                        .await
                        .is_err()
                {
                    state.pending_transfers.end_wait(&transfer_id);
                    return;
                }
            }
            Some(TransferEvent::Chunk(_) | TransferEvent::Started(_)) => {}
            Some(TransferEvent::Ack(ack)) => {
                if ack.transfer_id != transfer_id
                    || ack.next_offset != offset + length
                    || received != length
                {
                    fail_short!();
                }
                if ack.next_offset >= size {
                    audit_transfer_complete(&state, &transfer_id, size);
                }
                state.pending_transfers.end_wait(&transfer_id);
                if let Some(byte) = held_final {
                    let _ = body_tx.send(Ok(axum::body::Bytes::from(vec![byte]))).await;
                }
                return;
            }
            Some(TransferEvent::Abort { .. }) | None => fail_short!(),
        }
    }
}

fn csrf_ok(token: &CsrfToken, presented: &str) -> bool {
    token.verify(presented).is_ok()
}

/// Old entry points (#676, #677): the server-rendered UI is
/// deleted, so its paths redirect to the next-UI equivalents,
/// preserving request deep links. Any query string (including
/// the former `?legacy=1` fallback) is ignored. The form
/// action endpoints are gone; actions live under
/// `/ui/next/api/`.
fn next_ui_redirect(path: &str) -> Response {
    axum::response::Redirect::to(path).into_response()
}

async fn ui_request_page(Path(request_id): Path<String>) -> Response {
    next_ui_redirect(&format!("/ui/next/requests/{request_id}"))
}

/// Why an approval did not land. `FreshAuthRequired` is the
/// stale-second-factor sudo case: the JSON API returns a 428
/// carrying the fresh-login redirect for the client to
/// follow (#611, #778).
enum ApproveFailure {
    FreshAuthRequired,
    Error(ServerError),
}

/// Approval core for the JSON action endpoint (#611): elevation availability, narrowing-only
/// intent validation, minting and notifications are identical
/// in one place; the handler only decodes and shapes the
/// response.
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

/// Deny core for the JSON action endpoint (#611),
/// including the Discord status edit. Returns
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

async fn ui_pending() -> Response {
    next_ui_redirect("/ui/next/pending")
}

async fn ui_sessions() -> Response {
    next_ui_redirect("/ui/next/sessions")
}

/// Revoke core for the JSON action endpoint (#611).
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

/// JSON action API for the next UI (#611), mounted under
/// `/ui/next/api/`. UI session cookie and CSRF authenticity
/// token discipline; the token travels in the JSON body
/// because `fetch()` posts no form. Failures are JSON with a
/// stable machine-readable `error`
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

async fn ui_audit() -> Response {
    next_ui_redirect("/ui/next/audit")
}

async fn ui_executors() -> Response {
    next_ui_redirect("/ui/next/executors")
}

/// JSON error for the next-UI snapshot API (#610): `fetch()`
/// callers get a stable machine-readable code, never the login
/// redirect the app shell uses.
fn next_json_error(status: StatusCode, error: &'static str) -> Response {
    (status, Json(ErrorBody { error })).into_response()
}

/// One pending session request in a next-UI snapshot: exactly
/// the fields the pending and approval screens show,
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
    /// Exact argv (#849), null when absent.
    argv: Option<Vec<String>>,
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
/// session cookie as the app shell; unauthenticated callers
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
                            argv: entry.argv,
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
    /// Exact argv (#849), null when absent.
    argv: Option<Vec<String>>,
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
    sweep_expired_transfers(&state);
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
                    // Actual root execution, matching the
                    // audit entry (#696, #807), never the
                    // session scope flag.
                    sudo: running.info.elevated,
                    elevated: running.info.elevated,
                    purpose: running.info.purpose,
                    command: running.info.command,
                    argv: running.info.argv,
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
                    // Transfers never elevate (#696, #807).
                    sudo: false,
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
        // Sub-second precision from the registration
        // instant (#875), not whole Unix seconds.
        duration_ms: Some(running.info.elapsed_ms()),
    };
    let recorded = lock_unpoisoned(&state.store).record_audit(
        &running.info.id,
        &running.jti,
        &running.machine,
        &running.user,
        // Transfers never elevate (#696, #807).
        false,
        &running.info.purpose,
        &command,
        // Transfers run no command (#849).
        None,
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
    queue: &mut PriorityQueue<ChannelMessage>,
    receiver: &std::sync::mpsc::Receiver<ChannelMessage>,
) {
    // Bounded backlog (#707): messages past the cap stay in
    // the bounded dispatch channel, where dispatch refuses
    // `dispatch_queue_full`, instead of accumulating here
    // behind a stalled socket.
    while queue.len() < crate::channel_registry::DISPATCH_QUEUE_CAP {
        let Ok(message) = receiver.try_recv() else {
            break;
        };
        queue.push(message_priority(&message), message);
    }
}

/// Queue one pump-generated reply (pong, stream/transfer ack)
/// in the bounded outbound backlog (#707). At the cap the
/// reply is dropped: a pong is superseded by the next
/// keepalive, and an ack's frame is resent by the executor
/// after reconnect, so neither loss wedges the transfer.
fn push_outbound(queue: &mut PriorityQueue<ChannelMessage>, frame: ChannelFrame) {
    if queue.len() < crate::channel_registry::DISPATCH_QUEUE_CAP {
        let message = ChannelMessage::from(frame);
        queue.push(message_priority(&message), message);
    }
}

/// Encode one outbound JSON channel frame, naming the real
/// cause on failure (#709): serialization failure and the
/// frame cap are different causes and the log must not
/// assert one for the other. Used for the pre-registration
/// greeting frames; the registered pump encodes channel
/// messages.
fn encode_channel_frame(
    transport: &mut musecutor_protocol::noise_channel::TransportState,
    frame: &ChannelFrame,
) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(frame)
        .map_err(|err| format!("channel frame serialization failed: {err}"))?;
    let len = json.len();
    musecutor_protocol::noise_channel::encrypt_json_frame(transport, &json).map_err(|_| {
        format!(
            "channel frame encode failed: {len} bytes over the {}-byte JSON frame cap",
            musecutor_protocol::noise_channel::MAX_JSON_FRAME_BYTES
        )
    })
}

/// Encode one outbound channel message (#830) as one
/// Noise message: a JSON frame under the JSON cap, or a
/// binary upload piece filling at most the 65,519-byte
/// maximum Noise plaintext. Download pieces arrive as
/// the same binary message type (#831) and are decoded
/// by the pump, never encoded here.
/// The failure log names the message class and, for JSON,
/// the cap (#709); a binary piece that does not encode is
/// malformed by construction and never reaches the wire.
fn encode_channel_message(
    transport: &mut musecutor_protocol::noise_channel::TransportState,
    message: &ChannelMessage,
) -> Result<Vec<u8>, String> {
    musecutor_protocol::noise_channel::encrypt_channel_message(transport, message).map_err(|_| {
        match message {
            ChannelMessage::Json(_) => format!(
                "channel frame encode failed: over the {}-byte JSON frame cap",
                musecutor_protocol::noise_channel::MAX_JSON_FRAME_BYTES
            ),
            ChannelMessage::Binary(_) => {
                "channel binary piece encode failed: malformed piece".to_owned()
            }
        }
    })
}

/// Whether a message is a control frame whose silent drop
/// would lose a cancellation, abort, or acknowledgement
/// (#709). A binary piece is never control.
fn is_control_message(message: &ChannelMessage) -> bool {
    match message {
        ChannelMessage::Json(frame) => matches!(
            **frame,
            ChannelFrame::Cancel { .. }
                | ChannelFrame::TransferAbort { .. }
                | ChannelFrame::Ack { .. }
                | ChannelFrame::StreamAck { .. }
                | ChannelFrame::TransferAck { .. }
        ),
        ChannelMessage::Binary(_) => false,
    }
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
                .offer_final(
                    source,
                    &command_id,
                    stream_final.clone(),
                    audit.as_ref().clone(),
                )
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
                    audit.argv.as_deref(),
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

/// Offer one executor binary download piece to the
/// waiting request for its transfer (#831), bound to
/// the authenticated instance the transfer was admitted
/// for (#542) like every transfer frame: a piece from
/// another instance is dropped and logged. No piece is
/// ever answered here — the range acknowledgement
/// terminates the chunk.
fn handle_binary_piece(
    state: &AppState,
    source: &FrameSource,
    piece: musecutor_protocol::binary_transfer::BinaryTransferPiece,
) {
    use crate::pending_transfers::OfferOutcome;

    let transfer_id = piece.transfer_id.clone();
    let outcome = state.pending_transfers.offer_chunk(source, piece);
    if outcome == OfferOutcome::WrongInstance {
        eprintln!(
            "musecutor-server: transfer piece for {transfer_id} from wrong instance {}/{} dropped",
            source.machine, source.user
        );
    }
}

/// Offer one executor transfer frame to the waiting
/// request for its transfer (#799). Started, piece, and
/// acknowledgement frames deliver to the waiter and record
/// progress; an abort delivers, removes the entry, and
/// records the coordinator audit entry exactly once.
/// Frames are bound to the authenticated instance the
/// transfer was admitted for (#542): a frame from another
/// instance is dropped and logged, so a forged
/// acknowledgement cannot confirm a landing that never
/// happened. No frame is ever answered here — the next
/// client chunk is the only continuation. Download
/// pieces arrive binary (#831) through
/// [`handle_binary_piece`].
fn handle_transfer_frame(state: &AppState, source: &FrameSource, frame: ChannelFrame) {
    use crate::pending_transfers::OfferOutcome;

    let (transfer_id, outcome) = match frame {
        ChannelFrame::TransferStarted { started } => {
            let transfer_id = started.transfer_id.clone();
            let outcome = state.pending_transfers.offer_started(source, started);
            (transfer_id, outcome)
        }
        ChannelFrame::TransferAck { ack } => {
            let transfer_id = ack.transfer_id.clone();
            let outcome = state.pending_transfers.offer_ack(source, ack);
            (transfer_id, outcome)
        }
        ChannelFrame::TransferAbort {
            transfer_id,
            reason,
        } => {
            let (outcome, running) =
                state
                    .pending_transfers
                    .offer_abort(source, &transfer_id, reason);
            if let Some(running) = running {
                record_transfer_audit(state, &running, running.bytes, Some(reason.code()));
            }
            (transfer_id, outcome)
        }
        _ => return,
    };
    if outcome == OfferOutcome::WrongInstance {
        eprintln!(
            "musecutor-server: transfer frame for {transfer_id} from wrong instance {}/{} dropped",
            source.machine, source.user
        );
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
    // Cap the WebSocket layer at one maximum Noise message
    // (65,535 wire bytes), not the 64 MiB/16 MiB library
    // defaults, so an unauthenticated peer cannot make the
    // coordinator buffer a multi-megabyte message before the
    // handshake (#344). The raised cap (#829) bounds
    // pre-registration buffering to one 65,535-byte message
    // per socket; the admission permit above is held through
    // registration, so at most the gated number of
    // pre-registration sockets can each buffer one, inside
    // the handshake deadline.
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
    let Ok(plain) = noise::decrypt_json_frame(&mut transport, &data) else {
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
    // may not parse. An executor announcing no protocol
    // version parses as 0, and a protocol-3 hello is refused
    // by name (#829).
    if let Some(refused) = protocol_refusal(protocol_version) {
        eprintln!(
            "channel refused for ({machine}, {user}): protocol_version_mismatch, executor protocol {protocol_version} (package {version}), coordinator requires protocol {PROTOCOL_VERSION}; upgrade both in lockstep"
        );
        if let Ok(ciphertext) = encode_channel_frame(&mut transport, &refused) {
            let _ = socket.send(Message::Binary(ciphertext.into())).await;
        }
        return None;
    }
    let welcome = ChannelFrame::Welcome {
        now: now(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
    };
    let Ok(ciphertext) = encode_channel_frame(&mut transport, &welcome) else {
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
    let (sender, receiver) = std::sync::mpsc::sync_channel::<ChannelMessage>(
        crate::channel_registry::DISPATCH_QUEUE_CAP,
    );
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
            None,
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
    // iteration, then the pump waits in `select!` on an
    // inbound socket frame, the dispatch `Notify`, or the
    // inactivity deadline: no polling timeout, and no lost
    // wakeup, because a dispatch during the drain or the
    // inbound handling stores a `Notify` permit that the next
    // wait consumes immediately, and a dispatch racing a ready
    // socket frame is picked up by the next drain either way.
    // Cancelling `socket.recv()` when another arm wins is
    // safe: it is a stream `poll_next`, and the previous
    // 100 ms timeout cancelled it on every idle iteration.
    // Only inbound frames move the inactivity deadline
    // (#883): outbound dispatch proves nothing about the
    // executor, so a busy coordinator cannot keep a gone
    // executor registered by talking at it.
    // Outbound messages wait in a priority backlog, mirroring
    // the executor writer: control first, then stream chunks,
    // stream finals, dispatch, transfer pieces, FIFO
    // within a class. The backlog re-drains after every send,
    // so control arriving mid-write jumps queued pieces; a
    // message already being written is never preempted.
    let inactivity_deadline = Duration::from_secs(state.config.channel_inactivity_deadline_secs);
    let mut inactive_until = tokio::time::Instant::now() + inactivity_deadline;
    let mut outbound = PriorityQueue::default();
    'pump: loop {
        drain_dispatch(&mut outbound, &receiver);
        while let Some(message) = outbound.pop() {
            let encoded = encode_channel_message(&mut transport, &message);
            let ciphertext = match encoded {
                Ok(ciphertext) => ciphertext,
                Err(cause) => {
                    // Dropped messages are never silent (#709):
                    // the log names the real cause, and a
                    // dropped control frame says so.
                    if is_control_message(&message) {
                        eprintln!("{cause}; dropped control frame {message:?}");
                    } else {
                        eprintln!("{cause}; failing its relay");
                    }
                    // Never silently drop a frame its relay is
                    // waiting on (#545): cancel the relay so the
                    // client fails fast instead of waiting out a
                    // deadline.
                    if let ChannelMessage::Json(frame) = &message {
                        match &**frame {
                            ChannelFrame::Dispatch { command_id, .. } => {
                                state.pending_streams.cancel(command_id);
                            }
                            // Transfer pieces are not
                            // cancelled here: the waiting
                            // chunk request times out
                            // retryably and the client retry
                            // reconciles (#799).
                            ChannelFrame::UploadStart { request } => {
                                state.pending_transfers.cancel(&request.body.transfer_id);
                            }
                            ChannelFrame::DownloadStart { request } => {
                                state.pending_transfers.cancel(&request.body.transfer_id);
                            }
                            _ => {}
                        }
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
            () = tokio::time::sleep_until(inactive_until) => {
                // No inbound frame inside the deadline: the
                // executor is gone or partitioned without a
                // close (#883). Exiting unregisters it and
                // starts the disconnect grace below, exactly
                // like a socket error.
                eprintln!(
                    "executor {machine}/{user} channel inactive for {}s: closing",
                    inactivity_deadline.as_secs()
                );
                break 'pump;
            }
            message = socket.recv() => message,
        };
        match message {
            Some(Ok(Message::Binary(data))) => {
                inactive_until = tokio::time::Instant::now() + inactivity_deadline;
                lock_unpoisoned(&state.channel_registry).touch(&machine, &user, generation, now());
                // Decrypt and classify one channel message
                // (#830): malformed binary framing or JSON
                // dispatches nothing and drops the
                // connection, like any decrypt failure.
                let Ok(message) = noise::decrypt_channel_message(&mut transport, &data) else {
                    break;
                };
                let frame =
                    match message {
                        // A binary download piece (#831)
                        // delivers to its transfer's waiter,
                        // bound to this authenticated
                        // instance like a transfer frame; a
                        // superseded generation injects
                        // nothing.
                        ChannelMessage::Binary(piece) => {
                            if !state.channel_registry.lock().is_ok_and(|registry| {
                                registry.is_current(&machine, &user, generation)
                            }) {
                                break;
                            }
                            handle_binary_piece(&state, &source, piece);
                            continue 'pump;
                        }
                        ChannelMessage::Json(frame) => frame,
                    };
                match *frame {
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
                    frame @ (ChannelFrame::TransferStarted { .. }
                    | ChannelFrame::TransferAck { .. }
                    | ChannelFrame::TransferAbort { .. }) => {
                        if !state
                            .channel_registry
                            .lock()
                            .is_ok_and(|registry| registry.is_current(&machine, &user, generation))
                        {
                            break;
                        }
                        handle_transfer_frame(&state, &source, frame);
                    }
                    _ => {}
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                // A keepalive ping is inbound activity like
                // any frame (#883): it resets the inactivity
                // deadline and advances last-seen, so an idle
                // but live executor stays registered and its
                // last-seen time stays honest.
                inactive_until = tokio::time::Instant::now() + inactivity_deadline;
                lock_unpoisoned(&state.channel_registry).touch(&machine, &user, generation, now());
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
            Some(Ok(_)) => {
                // Any other inbound frame (a pong) still
                // proves the peer is responsive (#883).
                inactive_until = tokio::time::Instant::now() + inactivity_deadline;
                lock_unpoisoned(&state.channel_registry).touch(&machine, &user, generation, now());
            }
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
        let grace = Duration::from_secs(state.config.executor_disconnect_grace_secs);
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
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
const UI_ACTION_BODY_LIMIT: usize = 4 * 1024;

/// Body cap for the command and transfer-start routes
/// (#384): a capability token, a dual-signed proof or
/// start body, and the command argv or transfer purpose.
/// The signed material is several KiB of base64url; 128
/// KiB leaves generous argv headroom while refusing an
/// unauthenticated caller a large buffered body before
/// verification runs.
const SIGNED_ENVELOPE_BODY_LIMIT: usize = 128 * 1024;

/// Body cap for one client chunk request (#799, #821):
/// the largest legitimate body is one framed upload chunk
/// (length prefix, envelope JSON, raw 4 MiB chunk);
/// download chunk envelopes are a few KiB. The cap bounds
/// the buffered body without refusing a full chunk.
const TRANSFER_CHUNK_BODY_LIMIT: usize =
    4 * 1024 * 1024 + musecutor_protocol::transfer::MAX_UPLOAD_CHUNK_ENVELOPE_BYTES + 4;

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
            post(ui_next_approve).layer(DefaultBodyLimit::max(UI_ACTION_BODY_LIMIT)),
        )
        .route(
            "/ui/next/api/requests/{request_id}/deny",
            post(ui_next_deny).layer(DefaultBodyLimit::max(UI_ACTION_BODY_LIMIT)),
        )
        .route(
            "/ui/next/api/sessions/{jti}/revoke",
            post(ui_next_revoke).layer(DefaultBodyLimit::max(UI_ACTION_BODY_LIMIT)),
        )
        .route(
            "/ui/next/api/logout",
            post(ui_next_logout).layer(DefaultBodyLimit::max(UI_ACTION_BODY_LIMIT)),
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
            post(transfer_chunks).layer(DefaultBodyLimit::max(TRANSFER_CHUNK_BODY_LIMIT)),
        )
        .route(
            "/v1/transfers/{transfer_id}/complete",
            post(transfer_complete).layer(DefaultBodyLimit::max(SIGNED_ENVELOPE_BODY_LIMIT)),
        )
        .route("/v1/channel", get(channel))
        .route("/ui/requests/{request_id}", get(ui_request_page))
        .route("/ui/audit", get(ui_audit))
        .route("/ui/executors", get(ui_executors))
        .route("/ui/sessions", get(ui_sessions))
        .route("/ui/pending", get(ui_pending))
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
        .route("/ui/next/icon-192.png", get(crate::next_ui::next_ui_icon))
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
            total_bytes: None,
            started_at: 0,
            started: Instant::now(),
        }
    }

    fn running_info() -> crate::pending_streams::RunningCommandInfo {
        crate::pending_streams::RunningCommandInfo {
            purpose: "Test.".to_owned(),
            command: "true".to_owned(),
            argv: Some(vec!["true".to_owned()]),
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
        // control first, then stream, then binary pieces,
        // then the transfer ack behind its pieces, FIFO
        // within a class (#830).
        let (sender, receiver) =
            std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
        let piece = |offset: u64| {
            ChannelMessage::Binary(musecutor_protocol::binary_transfer::BinaryTransferPiece {
                transfer_id: "t1".to_owned(),
                offset,
                data: b"x".to_vec(),
            })
        };
        sender.send(piece(0)).unwrap();
        sender
            .send(ChannelMessage::from(ChannelFrame::TransferAck {
                ack: musecutor_protocol::transfer::TransferAck {
                    transfer_id: "t1".to_owned(),
                    next_offset: 1,
                    landed: false,
                },
            }))
            .unwrap();
        sender.send(piece(1)).unwrap();
        sender
            .send(ChannelMessage::from(ChannelFrame::Stream {
                command_id: "c1".to_owned(),
                chunk: musecutor_protocol::stream::StreamChunk::new(
                    musecutor_protocol::stream::OutputStream::Stdout,
                    0,
                    b"x",
                ),
            }))
            .unwrap();
        sender
            .send(ChannelMessage::from(ChannelFrame::Cancel {
                command_id: "c1".to_owned(),
            }))
            .unwrap();
        sender
            .send(ChannelMessage::from(ChannelFrame::Ping { sequence: 7 }))
            .unwrap();
        let mut queue = PriorityQueue::default();
        drain_dispatch(&mut queue, &receiver);
        assert!(matches!(
            queue.pop(),
            Some(ChannelMessage::Json(frame))
                if matches!(*frame, ChannelFrame::Cancel { .. })
        ));
        assert!(matches!(
            queue.pop(),
            Some(ChannelMessage::Json(frame))
                if matches!(*frame, ChannelFrame::Ping { .. })
        ));
        assert!(matches!(
            queue.pop(),
            Some(ChannelMessage::Json(frame))
                if matches!(*frame, ChannelFrame::Stream { .. })
        ));
        // Control overtook the queued pieces; pieces keep
        // FIFO order and the ack stays behind them.
        for offset in [0, 1] {
            let Some(ChannelMessage::Binary(piece)) = queue.pop() else {
                panic!("binary piece expected");
            };
            assert_eq!(piece.offset, offset);
        }
        assert!(matches!(
            queue.pop(),
            Some(ChannelMessage::Json(frame))
                if matches!(*frame, ChannelFrame::TransferAck { .. })
        ));
        assert!(queue.is_empty());
    }

    #[test]
    fn binary_upload_pieces_fill_maximum_noise_plaintext() {
        use musecutor_protocol::binary_transfer::{
            MAX_BINARY_TRANSFER_PLAINTEXT_BYTES, exact_fill_tail_len,
        };

        // A full 4 MiB client chunk is 65 exact-fill binary
        // pieces for this transfer ID: every piece but the
        // last fills the 65,519-byte maximum Noise
        // plaintext exactly, offsets continue exactly, and
        // reassembly is byte-exact.
        let chunk = vec![0x5a_u8; 4 * 1024 * 1024];
        let pieces: Vec<ChannelMessage> = binary_upload_pieces("t1", 0, &chunk).collect();
        assert_eq!(pieces.len(), 65);
        let mut received = Vec::new();
        for (index, message) in pieces.iter().enumerate() {
            let ChannelMessage::Binary(piece) = message else {
                panic!("binary piece expected");
            };
            assert_eq!(piece.transfer_id, "t1");
            assert_eq!(piece.offset, received.len() as u64);
            if index + 1 < pieces.len() {
                assert_eq!(
                    piece.encode_plaintext().unwrap().len(),
                    MAX_BINARY_TRANSFER_PLAINTEXT_BYTES,
                    "piece {index} fills the maximum plaintext"
                );
                assert_eq!(
                    piece.data.len(),
                    exact_fill_tail_len("t1", piece.offset, usize::MAX).unwrap()
                );
            }
            received.extend_from_slice(&piece.data);
        }
        assert_eq!(received, chunk);

        // Ragged final piece carries the remainder, at the
        // chunk's starting offset.
        let first_tail = exact_fill_tail_len("t1", 4096, usize::MAX).unwrap();
        let ragged = vec![0xa5_u8; first_tail + 123];
        let pieces: Vec<ChannelMessage> = binary_upload_pieces("t1", 4096, &ragged).collect();
        assert_eq!(pieces.len(), 2);
        let ChannelMessage::Binary(first) = &pieces[0] else {
            panic!("binary piece expected");
        };
        assert_eq!(first.offset, 4096);
        assert_eq!(first.data.len(), first_tail);
        assert_eq!(
            first.encode_plaintext().unwrap().len(),
            MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
        );
        let ChannelMessage::Binary(last) = &pieces[1] else {
            panic!("binary piece expected");
        };
        assert_eq!(last.offset, 4096 + first_tail as u64);
        assert_eq!(last.data, vec![0xa5_u8; 123]);
        let mut received = first.data.clone();
        received.extend_from_slice(&last.data);
        assert_eq!(received, ragged);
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
        assert!(super::is_control_message(&ChannelMessage::from(
            ChannelFrame::Cancel {
                command_id: "c1".to_owned(),
            }
        )));
        assert!(super::is_control_message(&ChannelMessage::from(
            ChannelFrame::TransferAck {
                ack: musecutor_protocol::transfer::TransferAck {
                    transfer_id: "t".to_owned(),
                    next_offset: 0,
                    landed: false,
                },
            }
        )));
        assert!(!super::is_control_message(&ChannelMessage::from(
            ChannelFrame::Ping { sequence: 1 }
        )));
        assert!(!super::is_control_message(&ChannelMessage::Binary(
            musecutor_protocol::binary_transfer::BinaryTransferPiece {
                transfer_id: "t".to_owned(),
                offset: 0,
                data: b"x".to_vec(),
            }
        )));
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
                    landed: false,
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

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn transfer_frames_deliver_to_waiter_and_abort_audits() {
        use musecutor_protocol::transfer::{TransferAbortReason, TransferAck, TransferStarted};

        let state = test_state(tower_sessions::MemoryStore::default());
        state
            .pending_transfers
            .register(
                "t1",
                crate::pending_transfers::RelaySession {
                    jti: "jti-3".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                transfer_info(),
            )
            .unwrap();
        let mut events = state.pending_transfers.begin_wait("t1").unwrap();
        // Started records the download total for progress
        // (#798) and delivers to the start waiter.
        handle_transfer_frame(
            &state,
            &frame_source(),
            ChannelFrame::TransferStarted {
                started: TransferStarted {
                    transfer_id: "t1".to_owned(),
                    size: 5,
                    sha384: "A".repeat(64),
                    next_offset: 0,
                },
            },
        );
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_transfers::TransferEvent::Started(_))
        ));
        let running = state.pending_transfers.running_snapshot();
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].info.total_bytes, Some(5));
        // Binary pieces (#831) and acks deliver; progress
        // is the highest byte seen.
        handle_binary_piece(
            &state,
            &frame_source(),
            musecutor_protocol::binary_transfer::BinaryTransferPiece {
                transfer_id: "t1".to_owned(),
                offset: 0,
                data: b"hel".to_vec(),
            },
        );
        handle_binary_piece(
            &state,
            &frame_source(),
            musecutor_protocol::binary_transfer::BinaryTransferPiece {
                transfer_id: "t1".to_owned(),
                offset: 3,
                data: b"lo".to_vec(),
            },
        );
        handle_transfer_frame(
            &state,
            &frame_source(),
            ChannelFrame::TransferAck {
                ack: TransferAck {
                    transfer_id: "t1".to_owned(),
                    next_offset: 5,
                    landed: false,
                },
            },
        );
        match events.recv().await {
            Some(crate::pending_transfers::TransferEvent::Chunk(piece)) => {
                assert_eq!(piece.data, b"hel");
            }
            other => panic!("expected binary piece event, got {other:?}"),
        }
        match events.recv().await {
            Some(crate::pending_transfers::TransferEvent::Chunk(piece)) => {
                assert_eq!(piece.offset, 3);
                assert_eq!(piece.data, b"lo");
            }
            other => panic!("expected binary piece event, got {other:?}"),
        }
        assert!(matches!(
            events.recv().await,
            Some(crate::pending_transfers::TransferEvent::Ack(_))
        ));
        // Completion at the last byte leaves the running
        // snapshot; the audit claim fires exactly once.
        assert!(state.pending_transfers.running_snapshot().is_empty());
        let claimed = state.pending_transfers.claim_audit("t1").unwrap();
        record_transfer_audit(&state, &claimed, 5, None);
        assert!(state.pending_transfers.claim_audit("t1").is_none());
        // An abort removes the entry and audits its reason;
        // an unknown transfer's abort records nothing.
        state
            .pending_transfers
            .register(
                "t4",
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
        handle_transfer_frame(
            &state,
            &frame_source(),
            ChannelFrame::TransferAbort {
                transfer_id: "t4".to_owned(),
                reason: TransferAbortReason::PathNotFound,
            },
        );
        handle_transfer_frame(
            &state,
            &frame_source(),
            ChannelFrame::TransferAbort {
                transfer_id: "nope".to_owned(),
                reason: TransferAbortReason::PathNotFound,
            },
        );
        let entries = state.store.lock().unwrap().recent_audit(10).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].command_id, "audit-t4");
        assert_eq!(
            entries[0].rejection_reason.as_deref(),
            Some("path_not_found")
        );
        assert_eq!(entries[1].command_id, "audit-t1");
        assert!(entries[1].rejection_reason.is_none());
        assert_eq!(
            entries[1].completion.as_ref().map(|c| c.stdout_bytes),
            Some(5)
        );
    }

    #[tokio::test]
    async fn expired_transfer_audits_aborted_with_bytes() {
        // #799: an unanswered start expires on the start
        // deadline plus grace (190s), not the 60s idle
        // timeout; the sweep audits incomplete transfers
        // as expired with bytes moved, completed ones
        // silently.
        let state = test_state(tower_sessions::MemoryStore::default());
        let past = Instant::now()
            .checked_sub(Duration::from_secs(191))
            .unwrap();
        state
            .pending_transfers
            .register_at(
                "t-old",
                crate::pending_transfers::RelaySession {
                    jti: "jti-3".to_owned(),
                    machine: "host-a".to_owned(),
                    user: "carol".to_owned(),
                },
                transfer_info(),
                past,
            )
            .unwrap();
        sweep_expired_transfers(&state);
        assert!(state.pending_transfers.state("t-old").is_none());
        let entries = state.store.lock().unwrap().recent_audit(10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].rejection_reason.as_deref(), Some("expired"));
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
        state
            .pending_transfers
            .register("t1", transfer_session("jti-1"), transfer_info())
            .unwrap();
        let mut download_events = state.pending_transfers.begin_wait("t1").unwrap();
        state
            .pending_transfers
            .register("t2", transfer_session("jti-2"), transfer_info())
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
            Ok(ChannelMessage::Json(frame))
                if matches!(
                    &*frame,
                    ChannelFrame::Cancel { command_id } if command_id == "c1"
                )
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(ChannelMessage::Json(frame))
                if matches!(
                    &*frame,
                    ChannelFrame::TransferAbort {
                        transfer_id,
                        reason:
                            musecutor_protocol::transfer::TransferAbortReason::Cancelled,
                    } if transfer_id == "t1"
                )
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
            Some(ChannelMessage::Json(frame))
                if matches!(
                    &*frame,
                    ChannelFrame::Cancel { command_id } if command_id == "c1"
                )
        ));
        assert!(!state.pending_streams.cancel("c1"), "relay unregistered");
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
            argv: Some(vec!["true".to_owned()]),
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
        // 3 is the previous protocol version (#829): a peer
        // announcing it is refused by name, as are
        // pre-versioning (0) and future peers.
        for actual in [0, 3, PROTOCOL_VERSION + 1] {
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
    fn encode_channel_frame_is_one_noise_message_and_refuses_oversize() {
        // Coordinator outbound frames, welcome and refused
        // included, are one Noise message in one WebSocket
        // binary message (#829); an
        // oversize JSON frame refuses at encode naming the
        // JSON cap, consuming no nonce.
        use musecutor_protocol::noise_channel as noise;
        let (exec_priv, _) = noise::generate_static_keypair().unwrap();
        let (coord_priv, coord_pub) = noise::generate_static_keypair().unwrap();
        let mut initiator = noise::executor_handshake(&exec_priv, &coord_pub).unwrap();
        let mut responder = noise::coordinator_handshake(&coord_priv).unwrap();
        let mut buf = vec![0_u8; 4096];
        for step in 0..3 {
            if step % 2 == 0 {
                let n = initiator.write_message(&[], &mut buf).unwrap();
                responder.read_message(&buf[..n], &mut []).unwrap();
            } else {
                let n = responder.write_message(&[], &mut buf).unwrap();
                initiator.read_message(&buf[..n], &mut []).unwrap();
            }
        }
        let mut executor_side = noise::into_transport(initiator).unwrap();
        let mut coordinator_side = noise::into_transport(responder).unwrap();
        for frame in [
            ChannelFrame::Welcome {
                now: 42,
                version: "1.0.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
            },
            ChannelFrame::Refused {
                reason: "protocol_version_mismatch".to_owned(),
                expected_protocol_version: PROTOCOL_VERSION,
                actual_protocol_version: 3,
            },
            ChannelFrame::Ping { sequence: 7 },
        ] {
            let payload = encode_channel_frame(&mut coordinator_side, &frame).unwrap();
            // One Noise message: JSON plaintext plus the
            // 16-byte tag, no length prefix.
            assert_eq!(
                payload.len(),
                serde_json::to_vec(&frame).unwrap().len() + 16
            );
            let plain = noise::decrypt_json_frame(&mut executor_side, &payload).unwrap();
            let back: ChannelFrame = serde_json::from_slice(&plain).unwrap();
            assert_eq!(
                serde_json::to_string(&back).unwrap(),
                serde_json::to_string(&frame).unwrap()
            );
        }
        let oversize = ChannelFrame::Cancel {
            command_id: "x".repeat(noise::MAX_JSON_FRAME_BYTES),
        };
        let err = encode_channel_frame(&mut coordinator_side, &oversize).unwrap_err();
        assert!(err.contains("JSON frame cap"), "{err}");
        // The refusal consumed no nonce: the next frame the
        // executor receives still decrypts.
        let payload =
            encode_channel_frame(&mut coordinator_side, &ChannelFrame::Ping { sequence: 8 })
                .unwrap();
        let plain = noise::decrypt_json_frame(&mut executor_side, &payload).unwrap();
        assert!(matches!(
            serde_json::from_slice::<ChannelFrame>(&plain).unwrap(),
            ChannelFrame::Ping { sequence: 8 }
        ));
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

    /// A registered fake executor over a real socket (#883):
    /// Noise XK handshake and Hello exactly as the executor
    /// dial-out performs them, against a served router whose
    /// inactivity deadline and disconnect grace are scaled to
    /// seconds. Returns the state (for registry/relay
    /// assertions), the client socket, and the server task.
    async fn fake_executor_channel(
        inactivity_secs: u64,
        grace_secs: u64,
    ) -> (
        AppState,
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        tokio::task::JoinHandle<()>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use musecutor_protocol::noise_channel as noise;
        use tokio_tungstenite::tungstenite::Message as WsMessage;

        let (executor_private, executor_public) = noise::generate_static_keypair().unwrap();
        let (coordinator_private, coordinator_public) = noise::generate_static_keypair().unwrap();
        let mut state = test_state(tower_sessions::MemoryStore::default());
        let mut cfg = config();
        cfg.channel_inactivity_deadline_secs = inactivity_secs;
        cfg.executor_disconnect_grace_secs = grace_secs;
        state.config = Arc::new(cfg);
        state.channel_private_key = Some(Arc::new(coordinator_private));
        let mut executor_hex = String::with_capacity(64);
        for byte in executor_public {
            use std::fmt::Write as _;
            write!(executor_hex, "{byte:02x}").unwrap();
        }
        state.executor_allowlist = Arc::new(
            musecutor_protocol::allowlist::ExecutorAllowlist::parse(&format!(
                "host-b/carol={executor_hex}"
            ))
            .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router_state = state.clone();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router(router_state)).await;
        });
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/channel"))
            .await
            .unwrap();
        let mut handshake =
            noise::executor_handshake(&executor_private, &coordinator_public).unwrap();
        let mut buf = vec![0_u8; 4096];
        for step in 0..3 {
            if step % 2 == 0 {
                let written = handshake.write_message(&[], &mut buf).unwrap();
                socket
                    .send(WsMessage::Binary(buf[..written].to_vec().into()))
                    .await
                    .unwrap();
            } else {
                let Some(Ok(WsMessage::Binary(data))) = socket.next().await else {
                    panic!("handshake reply expected");
                };
                handshake.read_message(&data, &mut []).unwrap();
            }
        }
        assert!(handshake.is_handshake_finished());
        let mut transport = noise::into_transport(handshake).unwrap();
        let hello = ChannelFrame::Hello {
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            elevation_available: false,
            version: "0.0.0-test".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        };
        let ciphertext =
            noise::encrypt_json_frame(&mut transport, &serde_json::to_vec(&hello).unwrap())
                .unwrap();
        socket
            .send(WsMessage::Binary(ciphertext.into()))
            .await
            .unwrap();
        let Some(Ok(WsMessage::Binary(data))) = socket.next().await else {
            panic!("welcome expected");
        };
        let plain = noise::decrypt_json_frame(&mut transport, &data).unwrap();
        assert!(matches!(
            serde_json::from_slice::<ChannelFrame>(&plain).unwrap(),
            ChannelFrame::Welcome { .. }
        ));
        (state, socket, server)
    }

    async fn wait_until_registered(state: &AppState, want: bool) {
        for _ in 0..100 {
            if lock_unpoisoned(&state.channel_registry).is_connected("host-b", "carol") == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("executor registered={want} within deadline");
    }

    #[tokio::test]
    async fn silent_executor_channel_expires_and_grace_fails_relay() {
        // #883: an executor that registers and then goes
        // silent (vanished network, no close) is unregistered
        // at the inactivity deadline, and the existing
        // disconnect grace then fails its in-flight relay as
        // executor_disconnected instead of leaving the client
        // on the relay deadline.
        use futures_util::StreamExt;

        let (state, mut socket, server) = fake_executor_channel(1, 1).await;
        wait_until_registered(&state, true).await;
        let mut relay = state
            .pending_streams
            .register_for_session(
                "cmd-inactive",
                crate::pending_streams::RelaySession {
                    jti: "session-jti".to_owned(),
                    machine: "host-b".to_owned(),
                    user: "carol".to_owned(),
                },
                running_info(),
            )
            .unwrap();
        wait_until_registered(&state, false).await;
        // The coordinator closed its side of the socket.
        let closed = tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .expect("socket close within deadline");
        assert!(
            matches!(closed, None | Some(Err(_)))
                || matches!(
                    closed,
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))
                ),
            "coordinator closes the inactive channel, got {closed:?}"
        );
        // Grace expiry drops the relay and marks it
        // disconnected for its relay task.
        let ended = tokio::time::timeout(Duration::from_secs(5), relay.recv())
            .await
            .expect("relay ends within grace");
        assert!(ended.is_none(), "relay queue closed by grace");
        assert!(state.pending_streams.take_disconnected("cmd-inactive"));
        server.abort();
    }

    #[tokio::test]
    async fn ping_only_traffic_keeps_channel_alive_and_advances_last_seen() {
        // #883: WebSocket keepalive pings alone — no channel
        // frames — reset the inactivity deadline and advance
        // last-seen, so an idle but live executor is never
        // expired and its last-seen time stays honest.
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as WsMessage;

        let (state, mut socket, server) = fake_executor_channel(2, 15).await;
        wait_until_registered(&state, true).await;
        let initial_last_seen =
            lock_unpoisoned(&state.channel_registry).connected()[0].last_seen_at;
        // Ping for longer than the 2 s inactivity deadline.
        for _ in 0..10 {
            socket
                .send(WsMessage::Ping(Vec::new().into()))
                .await
                .unwrap();
            let pong = tokio::time::timeout(Duration::from_secs(5), socket.next())
                .await
                .expect("pong within deadline")
                .expect("socket open")
                .expect("pong frame");
            assert!(
                matches!(pong, WsMessage::Pong(_)),
                "ping answered with pong, got {pong:?}"
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let connected = lock_unpoisoned(&state.channel_registry).connected();
        assert_eq!(connected.len(), 1, "ping-only executor stays registered");
        assert!(
            connected[0].last_seen_at > initial_last_seen,
            "pings advance last-seen: {} -> {}",
            initial_last_seen,
            connected[0].last_seen_at
        );
        server.abort();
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
        // GET the next-UI shell: it sets the __Host- CSRF
        // cookie and embeds the authenticity token in a meta
        // tag.
        let response = app
            .clone()
            .oneshot(
                Request::get("/ui/next/pending")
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
            .split("name=\"csrf-token\" content=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("csrf token embedded")
            .to_owned();
        let logout = |cookie: String, csrf: String| {
            let app = app.clone();
            async move {
                app.oneshot(
                    Request::post("/ui/next/api/logout")
                        .header("cookie", cookie)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::json!({ "csrf": csrf }).to_string()))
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
                "wrong".to_owned()
            )
            .await,
            StatusCode::FORBIDDEN
        );
        // Matching double-submit token logs out.
        assert_eq!(
            logout(format!("{session_header}; {csrf_cookie}"), form_token).await,
            StatusCode::OK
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
                Request::get("/ui/next/pending")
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
            .split("name=\"csrf-token\" content=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("csrf token embedded")
            .to_owned();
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
        (),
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
                Some(&["uptime".to_owned()]),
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
                    argv: Some(vec!["tail".into(), "-f".into(), "fictional.log".into()]),
                    elevated: true,
                    started_at: at - 5,
                },
            )
            .unwrap();
        seed_running_transfer(state, at);
        let (sender, _receiver) =
            std::sync::mpsc::sync_channel(crate::channel_registry::DISPATCH_QUEUE_CAP);
        lock_unpoisoned(&state.channel_registry).register(
            "host-b",
            "carol",
            true,
            PROTOCOL_VERSION,
            "1.0.0",
            at,
            sender,
            Arc::new(tokio::sync::Notify::new()),
        );
        (token, running_events, ())
    }

    /// Seed one in-flight download for the running
    /// snapshot (#661, #798): started at 4096 total bytes,
    /// 1234 confirmed so far, so the card has a progress
    /// bar denominator.
    fn seed_running_transfer(state: &AppState, at: i64) {
        use musecutor_protocol::transfer::TransferStarted;

        state
            .pending_transfers
            .register(
                "transfer-running",
                crate::pending_transfers::RelaySession {
                    jti: "jti-1".to_owned(),
                    machine: "host-b".to_owned(),
                    user: "carol".to_owned(),
                },
                crate::pending_transfers::RunningTransferInfo {
                    id: "audit-transfer".to_owned(),
                    started_at: at - 9,
                    ..transfer_info()
                },
            )
            .unwrap();
        let source = FrameSource {
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            generation: 1,
        };
        state.pending_transfers.offer_started(
            &source,
            TransferStarted {
                transfer_id: "transfer-running".to_owned(),
                size: 4096,
                sha384: "A".repeat(64),
                next_offset: 0,
            },
        );
        state.pending_transfers.offer_chunk(
            &source,
            musecutor_protocol::binary_transfer::BinaryTransferPiece {
                transfer_id: "transfer-running".to_owned(),
                offset: 1229,
                data: b"hello".to_vec(),
            },
        );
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
        assert_eq!(entry["argv"], serde_json::json!(["uptime"]));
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
        assert_eq!(
            running["argv"],
            serde_json::json!(["tail", "-f", "fictional.log"])
        );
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
        // Transfers never elevate (#807): the seeded session
        // is sudo-capable, the transfer still reports no sudo.
        assert_eq!(transfer["sudo"], false);
        assert_eq!(transfer["direction"], "download");
        assert_eq!(transfer["purpose"], "Fetch the fictional report.");
        assert_eq!(transfer["path"], "/srv/report.txt");
        assert_eq!(transfer["bytes"], 1234);
        assert_eq!(transfer["total_bytes"], 4096);
        let executor = &bodies["/ui/next/api/executors"]["executors"][0];
        assert_eq!(executor["machine"], "host-b");
        assert_eq!(executor["elevation_available"], true);
        assert_eq!(executor["protocol_version"], 4);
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
            create_rate_limit_secs: crate::CREATE_RATE_LIMIT_SECS,
            executor_disconnect_grace_secs: crate::EXECUTOR_DISCONNECT_GRACE_SECS,
            channel_inactivity_deadline_secs: crate::CHANNEL_INACTIVITY_DEADLINE_SECS,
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
        // An oversized UI action post is refused the same way.
        let response = app
            .clone()
            .oneshot(
                Request::post("/ui/next/api/logout")
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        "{{\"csrf\":\"{}\"}}",
                        "x".repeat(UI_ACTION_BODY_LIMIT)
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
        // A chunk body declaring past the chunk cap
        // refuses 413 before anything is read (#833: the
        // body streams, so the route limit bounds it as
        // consumed rather than at extraction).
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/transfers/transfer-1/chunks")
                    .header("content-type", "application/octet-stream")
                    .header(
                        header::CONTENT_LENGTH,
                        (TRANSFER_CHUNK_BODY_LIMIT + 1).to_string(),
                    )
                    .body(Body::from("x"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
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
    async fn old_entry_points_redirect_and_form_endpoints_are_gone() {
        let app = router(test_state(tower_sessions::MemoryStore::default()));
        // Old entry points redirect to the next-UI equivalents
        // (deep link preserved), which then handle the login
        // redirect. The former `?legacy=1` fallback (#677) is
        // ignored like any other query string: no route serves
        // the deleted server-rendered pages.
        for (path, location) in [
            ("/ui/pending", "/ui/next/pending"),
            ("/ui/sessions", "/ui/next/sessions"),
            ("/ui/audit", "/ui/next/audit"),
            ("/ui/executors", "/ui/next/executors"),
            (
                "/ui/requests/some-request",
                "/ui/next/requests/some-request",
            ),
            ("/ui/pending?legacy=1", "/ui/next/pending"),
            ("/ui/sessions?legacy=1", "/ui/next/sessions"),
            ("/ui/audit?legacy=1", "/ui/next/audit"),
            ("/ui/executors?legacy=1", "/ui/next/executors"),
            (
                "/ui/requests/some-request?legacy=1",
                "/ui/next/requests/some-request",
            ),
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
        // The form action endpoints are deleted; actions live
        // under `/ui/next/api/` only.
        for path in [
            "/ui/logout",
            "/ui/requests/some-request/approve",
            "/ui/requests/some-request/deny",
            "/ui/sessions/some-jti/revoke",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from("csrf=x"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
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
        std::sync::mpsc::Receiver<ChannelMessage>,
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

    fn download_start_body(token: &str, jti: &str, nonce: u8) -> String {
        use musecutor_protocol::pop::sign_pop;
        use musecutor_protocol::transfer::{DownloadStart, TRANSFER_START_PATH};

        let verifying = crate::tests::session().verifying_key();
        let body = DownloadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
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

    fn upload_chunk_wire_body_request(transfer_id: &str, wire_body: Vec<u8>) -> Request<Body> {
        Request::post(format!("/v1/transfers/{transfer_id}/chunks"))
            .header(
                header::CONTENT_TYPE,
                musecutor_protocol::transfer::UPLOAD_CHUNK_CONTENT_TYPE,
            )
            .header(header::CONTENT_LENGTH, wire_body.len().to_string())
            .body(Body::from(wire_body))
            .unwrap()
    }

    fn upload_chunk_wire(
        jti: &str,
        transfer_id: &str,
        offset: u64,
        data: &[u8],
        nonce: u8,
        purpose: &str,
    ) -> Vec<u8> {
        use musecutor_protocol::pop::sign_pop;
        use musecutor_protocol::transfer::UploadChunkMeta;
        use sha2::{Digest, Sha384};

        let meta = UploadChunkMeta {
            transfer_id: transfer_id.to_owned(),
            offset,
            length: data.len() as u64,
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(data)),
        };
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            &format!("/v1/transfers/{transfer_id}/chunks"),
            &meta.canonical_bytes().unwrap(),
            now(),
            &[nonce; 16],
            purpose,
        )
        .unwrap();
        let envelope_json =
            serde_json::to_vec(&serde_json::json!({"proof": proof, "chunk": meta})).unwrap();
        let mut wire_body = Vec::with_capacity(4 + envelope_json.len() + data.len());
        wire_body.extend_from_slice(&u32::try_from(envelope_json.len()).unwrap().to_be_bytes());
        wire_body.extend_from_slice(&envelope_json);
        wire_body.extend_from_slice(data);
        wire_body
    }

    fn upload_chunk_request(
        jti: &str,
        transfer_id: &str,
        offset: u64,
        data: &[u8],
        nonce: u8,
        purpose: &str,
    ) -> Request<Body> {
        upload_chunk_wire_body_request(
            transfer_id,
            upload_chunk_wire(jti, transfer_id, offset, data, nonce, purpose),
        )
    }

    /// One upload chunk request whose body streams from a
    /// channel (#833), so a test can hold the body open
    /// while pieces flow or a pushback answer arrives.
    fn streaming_upload_request(
        transfer_id: &str,
        wire_len: usize,
        receiver: tokio::sync::mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
    ) -> Request<Body> {
        let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });
        Request::post(format!("/v1/transfers/{transfer_id}/chunks"))
            .header(
                header::CONTENT_TYPE,
                musecutor_protocol::transfer::UPLOAD_CHUNK_CONTENT_TYPE,
            )
            .header(header::CONTENT_LENGTH, wire_len.to_string())
            .body(Body::from_stream(stream))
            .unwrap()
    }

    /// Start one upload of `contents` against the fake
    /// executor and return everything a chunk test needs.
    async fn started_upload(
        contents: &[u8],
        nonce: u8,
    ) -> (
        axum::Router,
        Arc<crate::pending_transfers::PendingTransfers>,
        Arc<Mutex<Store>>,
        String,
        String,
        std::sync::mpsc::Receiver<ChannelMessage>,
    ) {
        use musecutor_protocol::transfer::TransferStarted;

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let store = Arc::clone(&state.store);
        let body = upload_body(contents);
        let transfer_id = body.transfer_id.clone();
        let app = router(state);
        let start = spawn_post(
            app.clone(),
            "/v1/transfers".to_owned(),
            upload_start_body(&token, &jti, contents, nonce),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::UploadStart { .. }
        ));
        pending.offer_started(
            &transfer_frame_source(),
            TransferStarted {
                transfer_id: transfer_id.clone(),
                size: contents.len() as u64,
                sha384: body.sha384.clone(),
                next_offset: 0,
            },
        );
        let value = response_json(start.await.unwrap()).await;
        assert_eq!(value["type"], "started");
        (app, pending, store, jti, transfer_id, frames)
    }

    fn download_chunk_body(
        jti: &str,
        transfer_id: &str,
        offset: u64,
        length: u64,
        nonce: u8,
    ) -> String {
        use musecutor_protocol::pop::sign_pop;
        use musecutor_protocol::transfer::DownloadChunkRequest;

        let request = DownloadChunkRequest {
            transfer_id: transfer_id.to_owned(),
            offset,
            length,
        };
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            &format!("/v1/transfers/{transfer_id}/chunks"),
            &request.canonical_bytes().unwrap(),
            now(),
            &[nonce; 16],
            "Transfer the report for review.",
        )
        .unwrap();
        serde_json::json!({"proof": proof, "chunk": request}).to_string()
    }

    fn download_complete_body(jti: &str, transfer_id: &str, nonce: u8, purpose: &str) -> String {
        use musecutor_protocol::pop::sign_pop;
        use musecutor_protocol::transfer::DownloadComplete;

        let complete = DownloadComplete {
            transfer_id: transfer_id.to_owned(),
        };
        let proof = sign_pop(
            &crate::tests::session(),
            jti,
            "POST",
            &format!("/v1/transfers/{transfer_id}/complete"),
            &complete.canonical_bytes().unwrap(),
            now(),
            &[nonce; 16],
            purpose,
        )
        .unwrap();
        serde_json::json!({"proof": proof, "complete": complete}).to_string()
    }

    async fn next_dispatched_message(
        receiver: &mut std::sync::mpsc::Receiver<ChannelMessage>,
    ) -> ChannelMessage {
        for _ in 0..500 {
            match receiver.try_recv() {
                Ok(message) => return message,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panic!("executor frame channel disconnected")
                }
            }
        }
        panic!("no executor message dispatched");
    }

    async fn next_dispatched_frame(
        receiver: &mut std::sync::mpsc::Receiver<ChannelMessage>,
    ) -> ChannelFrame {
        match next_dispatched_message(receiver).await {
            ChannelMessage::Json(frame) => *frame,
            ChannelMessage::Binary(piece) => {
                panic!("JSON frame expected, got binary piece {piece:?}")
            }
        }
    }

    async fn next_dispatched_piece(
        receiver: &mut std::sync::mpsc::Receiver<ChannelMessage>,
    ) -> musecutor_protocol::binary_transfer::BinaryTransferPiece {
        match next_dispatched_message(receiver).await {
            ChannelMessage::Binary(piece) => piece,
            ChannelMessage::Json(frame) => {
                panic!("binary piece expected, got JSON frame {frame:?}")
            }
        }
    }

    async fn response_json(response: Response) -> serde_json::Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn spawn_post(
        app: axum::Router,
        path: String,
        body: String,
    ) -> tokio::task::JoinHandle<Response> {
        tokio::spawn(async move {
            app.oneshot(Request::post(path).body(Body::from(body)).unwrap())
                .await
                .unwrap()
        })
    }

    fn spawn_post_request(
        app: axum::Router,
        request: Request<Body>,
    ) -> tokio::task::JoinHandle<Response> {
        tokio::spawn(async move { app.oneshot(request).await.unwrap() })
    }

    #[test]
    fn transfer_body_shapes_reject_unknown_fields() {
        let mut start: serde_json::Value =
            serde_json::from_str(&upload_start_body("token", "jti", b"hello", 71)).unwrap();
        assert!(serde_json::from_value::<TransferStartBody>(start.clone()).is_ok());
        start["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<TransferStartBody>(start).is_err());
        // The old download start offset field is refused
        // cleanly (#799).
        let mut download: serde_json::Value =
            serde_json::from_str(&download_start_body("token", "jti", 70)).unwrap();
        download["request"]["body"]["offset"] = serde_json::json!(2);
        assert!(serde_json::from_value::<TransferStartBody>(download).is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn upload_start_chunks_pushback_and_landing() {
        use musecutor_protocol::transfer::{TransferAck, TransferStarted};

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let store = Arc::clone(&state.store);
        let body = upload_body(b"hello");
        let transfer_id = body.transfer_id.clone();
        let app = router(state);
        let start = spawn_post(
            app.clone(),
            "/v1/transfers".to_owned(),
            upload_start_body(&token, &jti, b"hello", 72),
        );
        let frame = next_dispatched_frame(&mut frames).await;
        let ChannelFrame::UploadStart { request } = frame else {
            panic!("upload start expected, got {frame:?}");
        };
        assert_eq!(request.body, body);
        pending.offer_started(
            &transfer_frame_source(),
            TransferStarted {
                transfer_id: transfer_id.clone(),
                size: 5,
                sha384: body.sha384.clone(),
                next_offset: 0,
            },
        );
        let response = start.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = response_json(response).await;
        assert_eq!(value["type"], "started");
        assert_eq!(value["started"]["size"], 5);

        // Framing refusals (#821): truncated envelope
        // segment and oversize envelope segment refuse
        // malformed before proof verification and dispatch
        // nothing.
        for wire_body in [
            // Envelope length prefix only, segment truncated.
            vec![0, 0, 16, 0],
            // Envelope length past the cap.
            {
                let mut wire_body = Vec::new();
                wire_body.extend_from_slice(&65_536_u32.to_be_bytes());
                wire_body.extend_from_slice(b"{}");
                wire_body
            },
        ] {
            let response = app
                .clone()
                .oneshot(upload_chunk_wire_body_request(&transfer_id, wire_body))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(frames.try_recv().is_err());
        }
        // Tampered envelope metadata (offset moved after
        // signing): the proof no longer covers the metadata,
        // refused 401 dispatching nothing.
        let request = upload_chunk_request(
            &jti,
            &transfer_id,
            0,
            b"hello",
            39,
            "Transfer the report for review.",
        );
        let (_parts, body) = request.into_parts();
        let wire_body = axum::body::to_bytes(body, usize::MAX)
            .await
            .unwrap()
            .to_vec();
        let envelope_len = u32::from_be_bytes(wire_body[..4].try_into().unwrap()) as usize;
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&wire_body[4..4 + envelope_len]).unwrap();
        envelope["chunk"]["offset"] = serde_json::json!(1);
        let envelope_json = serde_json::to_vec(&envelope).unwrap();
        let mut tampered = Vec::new();
        tampered.extend_from_slice(&u32::try_from(envelope_json.len()).unwrap().to_be_bytes());
        tampered.extend_from_slice(&envelope_json);
        tampered.extend_from_slice(&wire_body[4 + envelope_len..]);
        let response = app
            .clone()
            .oneshot(upload_chunk_wire_body_request(&transfer_id, tampered))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(frames.try_recv().is_err());

        // A chunk proof for another purpose is refused and
        // dispatches nothing.
        let response = app
            .clone()
            .oneshot(upload_chunk_request(
                &jti,
                &transfer_id,
                0,
                b"hello",
                41,
                "Another purpose entirely.",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(frames.try_recv().is_err());

        // A chunk offered past the wanted offset pushes
        // back the wanted offset; no pieces flow.
        let chunk = spawn_post_request(
            app.clone(),
            upload_chunk_request(
                &jti,
                &transfer_id,
                3,
                b"lo",
                42,
                "Transfer the report for review.",
            ),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferOffer {
                offset: 3,
                length: 2,
                ..
            }
        ));
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 0,
                landed: false,
            },
        );
        let value = response_json(chunk.await.unwrap()).await;
        assert_eq!(value["type"], "ack");
        assert_eq!(value["ack"]["next_offset"], 0);
        assert!(frames.try_recv().is_err(), "pushback sends no pieces");

        // The wanted chunk: offer accepted, pieces fed
        // internally, landed ack at the last byte audits
        // completion exactly once.
        let chunk = spawn_post_request(
            app.clone(),
            upload_chunk_request(
                &jti,
                &transfer_id,
                0,
                b"hello",
                43,
                "Transfer the report for review.",
            ),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferOffer {
                offset: 0,
                length: 5,
                ..
            }
        ));
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 0,
                landed: false,
            },
        );
        let piece = next_dispatched_piece(&mut frames).await;
        assert_eq!(piece.transfer_id, transfer_id);
        assert_eq!(piece.offset, 0);
        assert_eq!(piece.data, b"hello");
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 5,
                landed: true,
            },
        );
        let value = response_json(chunk.await.unwrap()).await;
        assert_eq!(value["ack"]["next_offset"], 5);
        assert_eq!(value["ack"]["landed"], true);
        let entries = store.lock().unwrap().recent_audit(10).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].rejection_reason.is_none());
        assert_eq!(
            entries[0].completion.as_ref().map(|c| c.stdout_bytes),
            Some(5)
        );
        // Landing dropped the coordinator entry at once
        // (#825): a further chunk for the transfer is
        // unknown, dispatches nothing, and records no
        // second audit entry.
        assert!(pending.state(&transfer_id).is_none());
        let response = app
            .oneshot(upload_chunk_request(
                &jti,
                &transfer_id,
                0,
                b"hello",
                44,
                "Transfer the report for review.",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(frames.try_recv().is_err());
        assert_eq!(store.lock().unwrap().recent_audit(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn landed_ack_after_timeout_answers_retried_final_chunk() {
        use musecutor_protocol::transfer::{TransferAck, TransferStarted};

        // The landed acknowledgement arrives with no chunk
        // request waiting (its request timed out, #825):
        // the completed entry answers the retried final
        // chunk as landed without dispatching to the
        // executor, drops, and audits exactly once.
        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let store = Arc::clone(&state.store);
        let body = upload_body(b"hello");
        let transfer_id = body.transfer_id.clone();
        let app = router(state);
        let start = spawn_post(
            app.clone(),
            "/v1/transfers".to_owned(),
            upload_start_body(&token, &jti, b"hello", 75),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::UploadStart { .. }
        ));
        pending.offer_started(
            &transfer_frame_source(),
            TransferStarted {
                transfer_id: transfer_id.clone(),
                size: 5,
                sha384: body.sha384.clone(),
                next_offset: 0,
            },
        );
        assert_eq!(start.await.unwrap().status(), StatusCode::OK);
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 5,
                landed: true,
            },
        );
        let response = app
            .oneshot(upload_chunk_request(
                &jti,
                &transfer_id,
                0,
                b"hello",
                76,
                "Transfer the report for review.",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = response_json(response).await;
        assert_eq!(value["ack"]["next_offset"], 5);
        assert_eq!(value["ack"]["landed"], true);
        assert!(frames.try_recv().is_err(), "no dispatch to dropped state");
        assert!(pending.state(&transfer_id).is_none());
        let entries = store.lock().unwrap().recent_audit(10).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].rejection_reason.is_none());
    }

    #[tokio::test]
    async fn upload_full_cap_chunk_is_raw_body() {
        use musecutor_protocol::transfer::{TransferAck, TransferStarted};

        // One full-cap chunk (#821): the framed request
        // body is envelope prefix plus exactly 4 MiB raw chunk
        // bytes, not 5,592,408 base64url chars in JSON.
        let chunk_cap = musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES;
        let payload: Vec<u8> = (0..chunk_cap)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let body = upload_body(&payload);
        let transfer_id = body.transfer_id.clone();
        let app = router(state);
        let start = spawn_post(
            app.clone(),
            "/v1/transfers".to_owned(),
            upload_start_body(&token, &jti, &payload, 73),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::UploadStart { .. }
        ));
        pending.offer_started(
            &transfer_frame_source(),
            TransferStarted {
                transfer_id: transfer_id.clone(),
                size: chunk_cap,
                sha384: body.sha384.clone(),
                next_offset: 0,
            },
        );
        assert_eq!(start.await.unwrap().status(), StatusCode::OK);

        let request = upload_chunk_request(
            &jti,
            &transfer_id,
            0,
            &payload,
            74,
            "Transfer the report for review.",
        );
        let wire_body_len: u64 = request.headers()[header::CONTENT_LENGTH]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            wire_body_len > chunk_cap && wire_body_len <= chunk_cap + 17 * 1024 + 4,
            "framed body is envelope prefix plus the exact chunk: {wire_body_len}"
        );
        assert_eq!(
            request.headers()[header::CONTENT_TYPE],
            musecutor_protocol::transfer::UPLOAD_CHUNK_CONTENT_TYPE
        );
        let chunk = spawn_post_request(app, request);
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferOffer {
                offset: 0,
                length,
                ..
            } if length == chunk_cap
        ));
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 0,
                landed: false,
            },
        );
        // Exact-fill binary pieces (#830, about 65 for a
        // 4 MiB chunk) reassemble to exactly the payload.
        let mut received = Vec::new();
        let mut piece_count = 0;
        while (received.len() as u64) < chunk_cap {
            let piece = next_dispatched_piece(&mut frames).await;
            assert_eq!(piece.transfer_id, transfer_id);
            assert_eq!(piece.offset, received.len() as u64);
            if received.len() + piece.data.len() < payload.len() {
                assert_eq!(
                    piece.encode_plaintext().unwrap().len(),
                    musecutor_protocol::binary_transfer::MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
                );
            }
            received.extend_from_slice(&piece.data);
            piece_count += 1;
        }
        assert_eq!(piece_count, 65);
        assert_eq!(received, payload);
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: chunk_cap,
                landed: true,
            },
        );
        let value = response_json(chunk.await.unwrap()).await;
        assert_eq!(value["ack"]["next_offset"], chunk_cap);
        assert_eq!(value["ack"]["landed"], true);
    }

    #[tokio::test]
    async fn upload_chunk_streams_pieces_before_body_finishes_and_lands() {
        use musecutor_protocol::transfer::TransferAck;

        // #833: the envelope is verified and the offer
        // accepted before piece bytes are consumed, then
        // exact-fill pieces flow while the client body is
        // still open, so the two hops overlap. Landing
        // releases the coordinator entry at once (#825).
        let contents: Vec<u8> = (0..200_000_u32)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let (app, pending, store, jti, transfer_id, mut frames) =
            started_upload(&contents, 91).await;
        let wire = upload_chunk_wire(
            &jti,
            &transfer_id,
            0,
            &contents,
            92,
            "Transfer the report for review.",
        );
        let envelope_len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        let split = 4 + envelope_len + 100_000;
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let chunk = spawn_post_request(
            app,
            streaming_upload_request(&transfer_id, wire.len(), receiver),
        );
        sender
            .send(Ok(axum::body::Bytes::copy_from_slice(&wire[..split])))
            .await
            .unwrap();
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferOffer {
                offset: 0,
                length: 200_000,
                ..
            }
        ));
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 0,
                landed: false,
            },
        );
        // The first exact-fill piece reaches the executor
        // before the rest of the body is sent.
        let first = next_dispatched_piece(&mut frames).await;
        assert_eq!(first.offset, 0);
        assert_eq!(
            first.encode_plaintext().unwrap().len(),
            musecutor_protocol::binary_transfer::MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
        );
        assert!(!chunk.is_finished(), "body still open, chunk not answered");
        let mut reassembled = first.data;
        sender
            .send(Ok(axum::body::Bytes::copy_from_slice(&wire[split..])))
            .await
            .unwrap();
        drop(sender);
        while reassembled.len() < contents.len() {
            let piece = next_dispatched_piece(&mut frames).await;
            assert_eq!(piece.offset, reassembled.len() as u64);
            reassembled.extend_from_slice(&piece.data);
        }
        assert_eq!(reassembled, contents);
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: contents.len() as u64,
                landed: true,
            },
        );
        let value = response_json(chunk.await.unwrap()).await;
        assert_eq!(value["ack"]["landed"], true);
        assert!(
            pending.state(&transfer_id).is_none(),
            "landed slot released"
        );
        assert_eq!(store.lock().unwrap().recent_audit(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn upload_pushback_answers_before_body_finishes_no_pieces() {
        use musecutor_protocol::transfer::TransferAck;

        // #833: pushback answers after the envelope alone,
        // before any piece byte is consumed; the remaining
        // body is drained and discarded, feeding no pieces,
        // and the transfer stays live for the adjusted
        // chunk.
        let (app, pending, _store, jti, transfer_id, mut frames) =
            started_upload(b"hello", 93).await;
        let wire = upload_chunk_wire(
            &jti,
            &transfer_id,
            3,
            b"lo",
            94,
            "Transfer the report for review.",
        );
        let envelope_len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        let split = 4 + envelope_len;
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let chunk = spawn_post_request(
            app,
            streaming_upload_request(&transfer_id, wire.len(), receiver),
        );
        sender
            .send(Ok(axum::body::Bytes::copy_from_slice(&wire[..split])))
            .await
            .unwrap();
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferOffer {
                offset: 3,
                length: 2,
                ..
            }
        ));
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 0,
                landed: false,
            },
        );
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), chunk)
            .await
            .expect("pushback answers before the body finishes")
            .unwrap();
        let value = response_json(response).await;
        assert_eq!(value["type"], "ack");
        assert_eq!(value["ack"]["next_offset"], 0);
        assert!(frames.try_recv().is_err(), "pushback feeds no pieces");
        // The rest of the body drains without dispatching.
        sender
            .send(Ok(axum::body::Bytes::copy_from_slice(&wire[split..])))
            .await
            .unwrap();
        drop(sender);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(frames.try_recv().is_err(), "drained body feeds no pieces");
        assert!(pending.state(&transfer_id).is_some(), "transfer stays live");
    }

    #[tokio::test]
    async fn upload_hash_mismatch_aborts_and_lands_nothing() {
        use musecutor_protocol::transfer::{TransferAbortReason, TransferAck};

        // #833: pieces flow before the chunk hash
        // completes, so a final hash mismatch aborts the
        // transfer instead of refusing a retryable chunk.
        // The chunk-completing piece is withheld, the
        // abort frame deletes the executor temp and
        // releases its slot, nothing lands, and the
        // coordinator entry drops with one abort audit.
        let contents: Vec<u8> = (0..200_000_u32)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let (app, pending, store, jti, transfer_id, mut frames) =
            started_upload(&contents, 95).await;
        let mut wire = upload_chunk_wire(
            &jti,
            &transfer_id,
            0,
            &contents,
            96,
            "Transfer the report for review.",
        );
        *wire.last_mut().unwrap() ^= 1;
        let chunk = spawn_post_request(app, upload_chunk_wire_body_request(&transfer_id, wire));
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferOffer { .. }
        ));
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 0,
                landed: false,
            },
        );
        let mut piece_bytes = 0_usize;
        loop {
            match next_dispatched_message(&mut frames).await {
                ChannelMessage::Binary(piece) => {
                    assert_eq!(piece.offset, piece_bytes as u64);
                    piece_bytes += piece.data.len();
                }
                ChannelMessage::Json(frame) => {
                    assert!(
                        matches!(
                            *frame,
                            ChannelFrame::TransferAbort {
                                reason: TransferAbortReason::HashMismatch,
                                ..
                            }
                        ),
                        "abort frame expected, got {frame:?}"
                    );
                    break;
                }
            }
        }
        assert!(piece_bytes > 0, "pieces flowed before the hash completed");
        assert!(
            piece_bytes < contents.len(),
            "chunk-completing piece withheld: {piece_bytes} of {}",
            contents.len()
        );
        let value = response_json(chunk.await.unwrap()).await;
        assert_eq!(value["type"], "abort");
        assert_eq!(value["reason"], "hash_mismatch");
        assert!(pending.state(&transfer_id).is_none(), "entry dropped");
        let entries = store.lock().unwrap().recent_audit(10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].rejection_reason.as_deref(),
            Some("hash_mismatch")
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn download_start_range_chunk_and_progress() {
        use musecutor_protocol::binary_transfer::{
            BinaryTransferPiece, MAX_BINARY_TRANSFER_PLAINTEXT_BYTES, exact_fill_tail_len,
        };
        use musecutor_protocol::transfer::{TransferAck, TransferStarted};
        use sha2::{Digest, Sha384};

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let store = Arc::clone(&state.store);
        let transfer_id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let app = router(state);
        let start_body = download_start_body(&token, &jti, 61);
        let start = spawn_post(app.clone(), "/v1/transfers".to_owned(), start_body.clone());
        let frame = next_dispatched_frame(&mut frames).await;
        let ChannelFrame::DownloadStart { request } = frame else {
            panic!("download start expected, got {frame:?}");
        };
        assert_eq!(request.body.transfer_id, transfer_id);
        // Replaying the captured start refuses on the proof
        // nonce and dispatches nothing new.
        let replay = app
            .clone()
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(start_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        let chunk_cap = musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES;
        let size = chunk_cap + 5;
        pending.offer_started(
            &transfer_frame_source(),
            TransferStarted {
                transfer_id: transfer_id.clone(),
                size,
                sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(b"hello")),
                next_offset: 0,
            },
        );
        let value = response_json(start.await.unwrap()).await;
        assert_eq!(value["type"], "started");
        assert_eq!(value["started"]["size"], size);
        // Progress denominator is known from the start
        // answer (#798).
        let running = pending.running_snapshot();
        assert_eq!(running[0].info.total_bytes, Some(size));

        // An over-cap chunk refuses before dispatch.
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/chunks"))
                    .body(Body::from(download_chunk_body(
                        &jti,
                        &transfer_id,
                        0,
                        chunk_cap + 1,
                        45,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(response).await["error"], "chunk_too_large");
        assert!(frames.try_recv().is_err());

        // A premature completion signal is a 409 and
        // dispatches nothing; the entry survives.
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/complete"))
                    .body(Body::from(download_complete_body(
                        &jti,
                        &transfer_id,
                        44,
                        "Transfer the report for review.",
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(frames.try_recv().is_err());
        assert!(pending.state(&transfer_id).is_some());

        // One full-cap range reassembles internal pieces
        // into exactly the requested bytes, answered raw
        // (#808): a 4 MiB chunk is a 4 MiB body, not
        // 5,592,408 base64url chars in a JSON record.
        let payload: Vec<u8> = (0..chunk_cap)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let chunk = spawn_post(
            app.clone(),
            format!("/v1/transfers/{transfer_id}/chunks"),
            download_chunk_body(&jti, &transfer_id, 0, chunk_cap, 46),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferRange {
                offset: 0,
                length,
                ..
            } if length == chunk_cap
        ));
        // A stray piece at another offset (an earlier
        // timed-out attempt) is dropped by collection;
        // the exact pieces continue the range.
        pending.offer_chunk(
            &transfer_frame_source(),
            BinaryTransferPiece {
                transfer_id: transfer_id.clone(),
                offset: 1,
                data: b"stray".to_vec(),
            },
        );
        // Exact-fill binary pieces (#831): each full piece
        // fills the 65,519-byte maximum Noise plaintext,
        // a 4 MiB range is 65 pieces, and the ragged
        // final piece carries the remainder.
        let mut pos = 0_usize;
        let mut piece_count = 0_usize;
        while pos < payload.len() {
            let tail_len =
                exact_fill_tail_len(&transfer_id, pos as u64, payload.len() - pos).unwrap();
            let piece = BinaryTransferPiece {
                transfer_id: transfer_id.clone(),
                offset: pos as u64,
                data: payload[pos..pos + tail_len].to_vec(),
            };
            if pos + tail_len < payload.len() {
                assert_eq!(
                    piece.encode_plaintext().unwrap().len(),
                    MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
                );
            }
            pending.offer_chunk(&transfer_frame_source(), piece);
            pos += tail_len;
            piece_count += 1;
        }
        assert_eq!(piece_count, 65);
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: chunk_cap,
                landed: false,
            },
        );
        let response = chunk.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            musecutor_protocol::transfer::DOWNLOAD_CHUNK_CONTENT_TYPE
        );
        assert_eq!(
            response.headers()[musecutor_protocol::transfer::DOWNLOAD_CHUNK_TRANSFER_ID_HEADER],
            transfer_id.as_str()
        );
        assert_eq!(
            response.headers()[musecutor_protocol::transfer::DOWNLOAD_CHUNK_OFFSET_HEADER],
            "0"
        );
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            chunk_cap.to_string().as_str()
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.len() as u64, chunk_cap);
        assert_eq!(&body[..], &payload[..]);

        // The final range completes at the last byte: out
        // of the running snapshot.
        let chunk = spawn_post(
            app.clone(),
            format!("/v1/transfers/{transfer_id}/chunks"),
            download_chunk_body(&jti, &transfer_id, chunk_cap, 5, 47),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferRange {
                offset,
                length: 5,
                ..
            } if offset == chunk_cap
        ));
        // The final range's pieces arrive as binary
        // pieces carrying raw tails.
        pending.offer_chunk(
            &transfer_frame_source(),
            BinaryTransferPiece {
                transfer_id: transfer_id.clone(),
                offset: chunk_cap,
                data: b"hel".to_vec(),
            },
        );
        pending.offer_chunk(
            &transfer_frame_source(),
            BinaryTransferPiece {
                transfer_id: transfer_id.clone(),
                offset: chunk_cap + 3,
                data: b"lo".to_vec(),
            },
        );
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: size,
                landed: false,
            },
        );
        let response = chunk.await.unwrap();
        assert_eq!(
            response.headers()[musecutor_protocol::transfer::DOWNLOAD_CHUNK_OFFSET_HEADER],
            chunk_cap.to_string().as_str()
        );
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "5");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"hello");
        // Last byte completes: out of the running snapshot,
        // audit recorded once, entry held until the signal.
        assert!(pending.running_snapshot().is_empty());
        assert_eq!(store.lock().unwrap().recent_audit(10).unwrap().len(), 1);
        assert!(pending.state(&transfer_id).is_some());

        // A signal under another purpose (wrong-session
        // shape) is refused and releases nothing.
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/complete"))
                    .body(Body::from(download_complete_body(
                        &jti,
                        &transfer_id,
                        48,
                        "Another purpose entirely.",
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(frames.try_recv().is_err());
        assert!(pending.state(&transfer_id).is_some());

        // The completion signal forwards to the executor
        // and drops the coordinator entry at once, with no
        // second audit entry.
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/complete"))
                    .body(Body::from(download_complete_body(
                        &jti,
                        &transfer_id,
                        49,
                        "Transfer the report for review.",
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["type"], "completed");
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferComplete { .. }
        ));
        assert!(pending.state(&transfer_id).is_none());
        assert_eq!(store.lock().unwrap().recent_audit(10).unwrap().len(), 1);

        // Repeating the signal is a harmless 404.
        let response = app
            .oneshot(
                Request::post(format!("/v1/transfers/{transfer_id}/complete"))
                    .body(Body::from(download_complete_body(
                        &jti,
                        &transfer_id,
                        50,
                        "Transfer the report for review.",
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(frames.try_recv().is_err());
    }

    /// Start one download of `size` bytes against the fake
    /// executor and return everything a chunk test needs:
    /// the app, pending transfers, audit store, session
    /// `jti`, transfer ID, and the dispatched-frame
    /// receiver.
    async fn started_download(
        size: u64,
    ) -> (
        axum::Router,
        Arc<crate::pending_transfers::PendingTransfers>,
        Arc<Mutex<Store>>,
        String,
        String,
        std::sync::mpsc::Receiver<ChannelMessage>,
    ) {
        use musecutor_protocol::transfer::TransferStarted;
        use sha2::{Digest, Sha384};

        let (state, token, jti, mut frames) = approved_transfer_state(true);
        let pending = Arc::clone(&state.pending_transfers);
        let store = Arc::clone(&state.store);
        let transfer_id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let app = router(state);
        let start = spawn_post(
            app.clone(),
            "/v1/transfers".to_owned(),
            download_start_body(&token, &jti, 61),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::DownloadStart { .. }
        ));
        pending.offer_started(
            &transfer_frame_source(),
            TransferStarted {
                transfer_id: transfer_id.clone(),
                size,
                sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(b"helloworld")),
                next_offset: 0,
            },
        );
        let value = response_json(start.await.unwrap()).await;
        assert_eq!(value["type"], "started");
        assert_eq!(value["started"]["size"], size);
        (app, pending, store, jti, transfer_id, frames)
    }

    fn offer_download_piece(
        pending: &crate::pending_transfers::PendingTransfers,
        transfer_id: &str,
        offset: u64,
        data: &[u8],
    ) {
        pending.offer_chunk(
            &transfer_frame_source(),
            musecutor_protocol::binary_transfer::BinaryTransferPiece {
                transfer_id: transfer_id.to_owned(),
                offset,
                data: data.to_vec(),
            },
        );
    }

    #[tokio::test]
    async fn download_chunk_streams_first_piece_before_ack() {
        use futures_util::StreamExt as _;
        use musecutor_protocol::transfer::TransferAck;

        let (app, pending, store, jti, transfer_id, mut frames) = started_download(10).await;
        let chunk = spawn_post(
            app,
            format!("/v1/transfers/{transfer_id}/chunks"),
            download_chunk_body(&jti, &transfer_id, 0, 10, 81),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferRange {
                offset: 0,
                length: 10,
                ..
            }
        ));
        // The first piece alone releases the raw headers
        // with the explicit content length (#832): the
        // response and its first body bytes arrive before
        // the rest of the range and before the range
        // acknowledgement, where collection would have
        // held both until the ack.
        offer_download_piece(&pending, &transfer_id, 0, b"hello");
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), chunk)
            .await
            .expect("headers stream with the first piece")
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            musecutor_protocol::transfer::DOWNLOAD_CHUNK_CONTENT_TYPE
        );
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "10");
        assert_eq!(response.headers()["x-accel-buffering"], "no");
        let mut stream = response.into_body().into_data_stream();
        let first = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("first piece streams before the ack")
            .expect("body frame")
            .unwrap();
        assert_eq!(&first[..], b"hello");
        // The remainder streams behind it; the final byte
        // is released only once the ack validates, and
        // completion audits before the body closes.
        offer_download_piece(&pending, &transfer_id, 5, b"world");
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 10,
                landed: false,
            },
        );
        let mut rest = Vec::new();
        while let Some(frame) = stream.next().await {
            rest.extend_from_slice(&frame.unwrap());
        }
        assert_eq!(rest, b"world");
        assert!(pending.running_snapshot().is_empty());
        assert_eq!(store.lock().unwrap().recent_audit(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn download_chunk_truncated_stream_reserves_cleanly() {
        use futures_util::StreamExt as _;
        use musecutor_protocol::transfer::TransferAck;

        let (app, pending, store, jti, transfer_id, mut frames) = started_download(10).await;
        let chunk = spawn_post(
            app.clone(),
            format!("/v1/transfers/{transfer_id}/chunks"),
            download_chunk_body(&jti, &transfer_id, 0, 10, 82),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferRange { .. }
        ));
        offer_download_piece(&pending, &transfer_id, 0, b"hello");
        let response = chunk.await.unwrap();
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "10");
        let mut stream = response.into_body().into_data_stream();
        let first = stream.next().await.expect("body frame").unwrap();
        assert_eq!(&first[..], b"hello");
        // A malformed piece overrunning the range after
        // the headers ends the body short with a stream
        // error: 5 of the explicit 10 bytes, never a
        // complete-looking body the client could accept.
        offer_download_piece(&pending, &transfer_id, 5, b"world!");
        let truncated = stream.next().await.expect("stream error frame");
        assert!(truncated.is_err(), "truncated stream errors: {truncated:?}");
        drop(stream);
        // The waiter was released before the error was
        // queued, so the retried range re-serves cleanly
        // instead of meeting `transfer_busy`, and the
        // full body lands byte-exact.
        let retry = spawn_post(
            app,
            format!("/v1/transfers/{transfer_id}/chunks"),
            download_chunk_body(&jti, &transfer_id, 0, 10, 83),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferRange {
                offset: 0,
                length: 10,
                ..
            }
        ));
        offer_download_piece(&pending, &transfer_id, 0, b"hello");
        offer_download_piece(&pending, &transfer_id, 5, b"world");
        pending.offer_ack(
            &transfer_frame_source(),
            TransferAck {
                transfer_id: transfer_id.clone(),
                next_offset: 10,
                landed: false,
            },
        );
        let response = retry.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "10");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"helloworld");
        assert_eq!(store.lock().unwrap().recent_audit(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn download_chunk_abort_before_first_piece_answers_json() {
        use musecutor_protocol::transfer::TransferAbortReason;

        let (app, pending, _store, jti, transfer_id, mut frames) = started_download(10).await;
        let chunk = spawn_post(
            app,
            format!("/v1/transfers/{transfer_id}/chunks"),
            download_chunk_body(&jti, &transfer_id, 0, 10, 84),
        );
        assert!(matches!(
            next_dispatched_frame(&mut frames).await,
            ChannelFrame::TransferRange { .. }
        ));
        // No piece has streamed, so no raw headers were
        // sent: the abort still answers the JSON abort
        // record, told apart from chunk bytes by content
        // type (#832).
        pending.offer_abort(
            &transfer_frame_source(),
            &transfer_id,
            TransferAbortReason::Io,
        );
        let response = chunk.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let value = response_json(response).await;
        assert_eq!(value["type"], "abort");
        assert_eq!(value["transfer_id"], transfer_id);
        assert_eq!(value["reason"], "io");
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
        // Executor offline fails fast and frees the
        // registration.
        let (state, token, jti, _frames) = approved_transfer_state(false);
        let pending = Arc::clone(&state.pending_transfers);
        let transfer_id = Base64UrlUnpadded::encode_string(&[7; 16]);
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(download_start_body(&token, &jti, 62)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let value = response_json(response).await;
        assert_eq!(value["error"], "executor_offline");
        assert_eq!(value["verified"], true);
        assert!(
            pending
                .register(
                    &transfer_id,
                    crate::pending_transfers::RelaySession {
                        jti: jti.clone(),
                        machine: "host-b".to_owned(),
                        user: "carol".to_owned(),
                    },
                    transfer_info(),
                )
                .is_ok()
        );
        // A live transfer with the same ID is a conflict,
        // and nothing dispatches.
        let (state, token, jti, frames) = approved_transfer_state(true);
        state
            .pending_transfers
            .register(
                &Base64UrlUnpadded::encode_string(&[7; 16]),
                crate::pending_transfers::RelaySession {
                    jti: jti.clone(),
                    machine: "host-b".to_owned(),
                    user: "carol".to_owned(),
                },
                transfer_info(),
            )
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::post("/v1/transfers")
                    .body(Body::from(download_start_body(&token, &jti, 63)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(frames.try_recv().is_err());
        // A chunk for an unknown (or expired) transfer is
        // a 404.
        let (state, _token, jti, _frames) = approved_transfer_state(true);
        let response = router(state)
            .oneshot(upload_chunk_request(
                &jti,
                "unknown-transfer-id",
                0,
                b"x",
                45,
                "Transfer the report for review.",
            ))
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
}
