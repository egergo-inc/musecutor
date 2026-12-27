//! Live invalidation feed for the next coordinator UI (#612).
//!
//! One WebSocket per tab at `/ui/next/events`. The socket carries
//! no data and accepts no actions: the server pushes small
//! invalidation events with a monotonic revision counter whenever
//! pending requests, sessions, audit, executors, or running
//! commands change, and the
//! client refetches the authoritative JSON snapshot. The client
//! sends only `ping` and `subscribe` text frames. Upgrade requires
//! the UI session cookie and a same-origin `Origin` header, and the
//! server closes the socket when the UI session expires.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::sync::broadcast;

use crate::http::AppState;

/// Broadcast backlog per subscriber. Events are invalidations, so
/// a lagging tab only needs the newest revision; overflow answers
/// with a resync event naming every kind instead of queueing.
const EVENT_BACKLOG: usize = 64;

/// One screen family whose snapshot an event invalidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UiEventKind {
    /// Pending session requests changed.
    Pending,
    /// Issued sessions changed.
    Sessions,
    /// Audit entries changed.
    Audit,
    /// Connected executors changed.
    Executors,
    /// In-flight commands or their output changed (#624);
    /// the client refetches the running snapshot, whose
    /// capped recorded prefix is the live output view.
    Running,
}

impl UiEventKind {
    /// Every kind, for resync events.
    pub const ALL: [Self; 5] = [
        Self::Pending,
        Self::Sessions,
        Self::Audit,
        Self::Executors,
        Self::Running,
    ];
}

/// One invalidation event: the revision after the change and the
/// screen families it touched.
#[derive(Clone, Debug)]
pub struct UiEvent {
    /// Monotonic revision counter, bumped once per change.
    pub revision: u64,
    /// Screen families invalidated by the change.
    pub kinds: Vec<UiEventKind>,
}

/// Shared invalidation hub: revision counter plus broadcast fan-out
/// to every connected tab.
#[derive(Debug)]
pub struct UiEvents {
    revision: AtomicU64,
    sender: broadcast::Sender<UiEvent>,
}

impl Default for UiEvents {
    fn default() -> Self {
        Self::new()
    }
}

impl UiEvents {
    /// A hub at revision zero with no subscribers.
    #[must_use]
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(EVENT_BACKLOG);
        Self {
            revision: AtomicU64::new(0),
            sender,
        }
    }

    /// Current revision, for hello and pong frames.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    /// Record a change: bump the revision and fan the event out to
    /// every connected tab. Sending never blocks; with no tabs
    /// connected the event is dropped and only the counter moves.
    pub fn bump(&self, kinds: &[UiEventKind]) {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.sender.send(UiEvent {
            revision,
            kinds: kinds.to_vec(),
        });
    }

    fn subscribe(&self) -> broadcast::Receiver<UiEvent> {
        self.sender.subscribe()
    }
}

/// Whether the upgrade's `Origin` header names this coordinator:
/// present, an `http`/`https` origin without userinfo or path, and
/// its authority equal to the `Host` header. Browsers always send
/// `Origin` on a WebSocket upgrade, so a missing or foreign origin
/// is a cross-site attempt riding the session cookie (CSWSH) and
/// is refused before upgrade.
fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"));
    let Some(authority) = authority else {
        return false;
    };
    if authority.is_empty() || authority.contains(['/', '@', '?', '#']) {
        return false;
    }
    // A default port spelled on one side only still names the
    // same origin: `https://host` against `Host: host:443`.
    let strip_default = |value: &str| {
        value
            .strip_suffix(":443")
            .or_else(|| value.strip_suffix(":80"))
            .unwrap_or(value)
            .to_owned()
    };
    strip_default(authority).eq_ignore_ascii_case(&strip_default(host))
}

/// Wire shape of every server frame on the feed.
#[derive(Serialize)]
struct FeedFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'a str,
    revision: u64,
    #[serde(skip_serializing_if = "<[UiEventKind]>::is_empty")]
    kinds: &'a [UiEventKind],
}

fn frame(frame_type: &str, revision: u64, kinds: &[UiEventKind]) -> Message {
    let text = serde_json::to_string(&FeedFrame {
        frame_type,
        revision,
        kinds,
    })
    .unwrap_or_else(|_| "{\"type\":\"invalidate\",\"revision\":0}".to_owned());
    Message::Text(text.into())
}

/// `GET /ui/next/events`: authenticate the upgrade with the UI
/// session cookie, check the origin, then pump invalidations until
/// the client leaves or the UI session expires.
pub async fn events(
    State(state): State<AppState>,
    headers: HeaderMap,
    ui_session: tower_sessions::Session,
    upgrade: WebSocketUpgrade,
) -> Response {
    if !origin_ok(&headers) {
        return (StatusCode::FORBIDDEN, "bad origin").into_response();
    }
    let Some(session) = crate::ui::load_session(&ui_session, crate::http::now()).await else {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    };
    let events = std::sync::Arc::clone(&state.ui_events);
    let expires_at = session.expires_at;
    let session_store = state.session_store.clone();
    let session_id = ui_session.id();
    upgrade.on_upgrade(move |socket| pump(socket, events, session_store, session_id, expires_at))
}

/// Pump one tab's socket: hello with the current revision, then an
/// invalidate frame per change. Client text frames are only `ping`
/// (answered with `pong`) and `subscribe` (answered with a fresh
/// hello); anything else closes the socket, because no action is
/// accepted over this channel. The socket closes when the UI
/// session reaches its absolute expiry, whichever comes first.
/// Whether the UI session still exists in the store and is live.
/// Checked against the store record, not the upgrade request's
/// session handle: that handle caches its data, so a logout flush
/// would be invisible through it.
async fn session_still_live(
    store: &tower_sessions::MemoryStore,
    id: Option<tower_sessions::session::Id>,
) -> bool {
    use tower_sessions::SessionStore as _;
    let Some(id) = id else {
        return false;
    };
    let Ok(Some(record)) = store.load(&id).await else {
        return false;
    };
    record
        .data
        .get(crate::ui::SESSION_KEY)
        .and_then(|value| serde_json::from_value::<crate::ui::Session>(value.clone()).ok())
        .is_some_and(|session| {
            session.expires_at > crate::http::now() && session.principal.is_admin()
        })
}

async fn pump(
    socket: WebSocket,
    events: std::sync::Arc<UiEvents>,
    session_store: tower_sessions::MemoryStore,
    session_id: Option<tower_sessions::session::Id>,
    expires_at: i64,
) {
    let mut receiver = events.subscribe();
    let (mut sink, mut stream) = socket.split();
    if sink
        .send(frame("hello", events.revision(), &[]))
        .await
        .is_err()
    {
        return;
    }
    let expiry = tokio::time::sleep(Duration::from_secs(
        u64::try_from(expires_at.saturating_sub(crate::http::now())).unwrap_or(0),
    ));
    tokio::pin!(expiry);
    loop {
        tokio::select! {
            () = &mut expiry => {
                let _ = sink
                    .send(Message::Close(Some(CloseFrame {
                        code: 1000,
                        reason: "ui session expired".into(),
                    })))
                    .await;
                return;
            }
            event = receiver.recv() => match event {
                Ok(event) => {
                    // Logout or session invalidation ends the feed
                    // at the next change instead of streaming
                    // invalidations to a signed-out tab until the
                    // absolute expiry.
                    if !session_still_live(&session_store, session_id).await {
                        let _ = sink
                            .send(Message::Close(Some(CloseFrame {
                                code: 1000,
                                reason: "ui session ended".into(),
                            })))
                            .await;
                        return;
                    }
                    if sink
                        .send(frame("invalidate", event.revision, &event.kinds))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                // Lagged past the backlog: one resync naming every
                // kind at the current revision replaces the missed
                // events; the client refetches everything anyway.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    if sink
                        .send(frame("invalidate", events.revision(), &UiEventKind::ALL))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
            message = stream.next() => match message {
                Some(Ok(Message::Text(text))) if text.trim() == "ping" => {
                    if sink.send(frame("pong", events.revision(), &[])).await.is_err() {
                        return;
                    }
                }
                Some(Ok(Message::Text(text))) if text.trim() == "subscribe" => {
                    if sink.send(frame("hello", events.revision(), &[])).await.is_err() {
                        return;
                    }
                }
                Some(Ok(Message::Ping(payload))) => {
                    if sink.send(Message::Pong(payload)).await.is_err() {
                        return;
                    }
                }
                Some(Ok(Message::Pong(_))) => {}
                // Actions, binary frames, close, and transport
                // errors all end the socket.
                _ => return,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    use super::*;
    use crate::tests::{TOKEN, config};
    use crate::{Store, lock_unpoisoned};

    fn test_state(session_store: tower_sessions::MemoryStore) -> AppState {
        let ui_events = Arc::new(UiEvents::new());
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
            login_gate: Arc::new(crate::http::LoginGate::default()),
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
            channel_handshakes: Arc::new(crate::http::ChannelHandshakeGate::default()),
            ui_events,
            vapid: None,
        }
    }

    /// Seed an admin UI session expiring `ttl_secs` from real now
    /// and return its cookie header value.
    async fn seed_session(store: &tower_sessions::MemoryStore, ttl_secs: i64) -> String {
        let seed = tower_sessions::Session::new(
            None,
            Arc::new(store.clone()),
            Some(tower_sessions::Expiry::OnInactivity(
                time::Duration::seconds(crate::ui::SESSION_TTL_SECS),
            )),
        );
        // store_session stamps expiry as now + SESSION_TTL_SECS, so
        // seeding in the past yields a session about to expire.
        crate::ui::store_session(
            &seed,
            crate::ui::Principal {
                subject: "admin".to_owned(),
                username: Some("admin".to_owned()),
                groups: std::collections::HashSet::from(["admins".to_owned()]),
                auth_time: crate::http::now(),
                amr: std::collections::HashSet::from(["pwd".to_owned()]),
                acr: None,
            },
            crate::http::now() + ttl_secs - crate::ui::SESSION_TTL_SECS,
        )
        .await
        .unwrap();
        seed.save().await.unwrap();
        format!("musecutor_session={}", seed.id().unwrap())
    }

    /// Serve the real router on a loopback port; returns the
    /// address and the server task.
    async fn serve(state: AppState) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = crate::http::router(state)
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, task)
    }

    fn upgrade_request(
        addr: std::net::SocketAddr,
        cookie: Option<&str>,
        origin: Option<String>,
    ) -> tokio_tungstenite::tungstenite::http::Request<()> {
        let mut request = format!("ws://{addr}/ui/next/events")
            .into_client_request()
            .unwrap();
        if let Some(cookie) = cookie {
            request
                .headers_mut()
                .insert("cookie", cookie.parse().unwrap());
        }
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert("origin", origin.parse().unwrap());
        }
        request
    }

    async fn next_text<S>(socket: &mut S) -> String
    where
        S: StreamExt<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match socket.next().await {
                    Some(Ok(WsMessage::Text(text))) => return text.to_string(),
                    Some(Ok(_)) => {}
                    other => panic!("socket ended waiting for text: {other:?}"),
                }
            }
        })
        .await
        .expect("frame within deadline")
    }

    #[test]
    fn origin_must_match_host() {
        let headers = |origin: Option<&str>, host: Option<&str>| {
            let mut map = HeaderMap::new();
            if let Some(origin) = origin {
                map.insert(axum::http::header::ORIGIN, origin.parse().unwrap());
            }
            if let Some(host) = host {
                map.insert(axum::http::header::HOST, host.parse().unwrap());
            }
            map
        };
        assert!(origin_ok(&headers(
            Some("https://musecutor.example"),
            Some("musecutor.example")
        )));
        assert!(origin_ok(&headers(
            Some("http://127.0.0.1:8125"),
            Some("127.0.0.1:8125")
        )));
        assert!(!origin_ok(&headers(
            Some("https://evil.example"),
            Some("musecutor.example")
        )));
        assert!(!origin_ok(&headers(None, Some("musecutor.example"))));
        assert!(!origin_ok(&headers(
            Some("https://musecutor.example@evil.example"),
            Some("musecutor.example")
        )));
        assert!(origin_ok(&headers(
            Some("https://musecutor.example"),
            Some("musecutor.example:443")
        )));
        assert!(origin_ok(&headers(
            Some("http://musecutor.example:80"),
            Some("musecutor.example")
        )));
        assert!(!origin_ok(&headers(
            Some("https://musecutor.example:8443"),
            Some("musecutor.example")
        )));
        assert!(!origin_ok(&headers(
            Some("https://musecutor.example/path"),
            Some("musecutor.example")
        )));
    }

    #[tokio::test]
    async fn upgrade_requires_session_and_same_origin() {
        let session_store = tower_sessions::MemoryStore::default();
        let cookie = seed_session(&session_store, crate::ui::SESSION_TTL_SECS).await;
        let (addr, server) = serve(test_state(session_store)).await;
        let origin = format!("http://{addr}");

        // No session cookie: refused before upgrade.
        let refused =
            tokio_tungstenite::connect_async(upgrade_request(addr, None, Some(origin.clone())))
                .await;
        assert!(refused.is_err(), "unauthenticated upgrade must fail");

        // Foreign origin with a valid session: refused (CSWSH).
        let refused = tokio_tungstenite::connect_async(upgrade_request(
            addr,
            Some(&cookie),
            Some("https://evil.example".to_owned()),
        ))
        .await;
        assert!(refused.is_err(), "cross-origin upgrade must fail");

        // Missing origin with a valid session: refused.
        let refused =
            tokio_tungstenite::connect_async(upgrade_request(addr, Some(&cookie), None)).await;
        assert!(refused.is_err(), "origin-less upgrade must fail");

        // Same origin plus session: hello carries the revision.
        let (mut socket, _) =
            tokio_tungstenite::connect_async(upgrade_request(addr, Some(&cookie), Some(origin)))
                .await
                .unwrap();
        let hello: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
        assert_eq!(hello["type"], "hello");
        assert_eq!(hello["revision"], 0);
        server.abort();
    }

    #[tokio::test]
    async fn deny_through_real_path_pushes_invalidation() {
        let session_store = tower_sessions::MemoryStore::default();
        let cookie = seed_session(&session_store, crate::ui::SESSION_TTL_SECS).await;
        let state = test_state(session_store);
        // Seed a pending request in the store the router serves.
        // Seed at wall time: deny only bumps on a real
        // pending-to-denied transition (#687), so the seeded
        // request must still be pending at handler time.
        lock_unpoisoned(&state.store)
            .create_request(
                &config(),
                TOKEN,
                &crate::http::request_at_wall_now(false),
                None,
                None,
                crate::http::now(),
            )
            .unwrap();
        let (addr, server) = serve(state).await;
        let origin = format!("http://{addr}");
        let (mut socket, _) =
            tokio_tungstenite::connect_async(upgrade_request(addr, Some(&cookie), Some(origin)))
                .await
                .unwrap();
        let hello: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
        assert_eq!(hello["revision"], 0);

        // Client ping is answered; actions are not accepted.
        socket.send(WsMessage::Text("ping".into())).await.unwrap();
        let pong: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
        assert_eq!(pong["type"], "pong");

        // Deny through the real form path (session + CSRF), which
        // must bump the feed with a pending invalidation.
        let client = reqwest_lite(addr);
        let (csrf_cookie, form_token) = client.csrf(&cookie).await;
        let status = client
            .post_form(
                "/ui/requests/req-1/deny",
                &format!("{cookie}; {csrf_cookie}"),
                &format!("csrf={}", urlencoding(&form_token)),
            )
            .await;
        assert_eq!(status, 200, "deny through the real path");

        let event: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
        assert_eq!(event["type"], "invalidate");
        assert_eq!(event["revision"], 1);
        assert_eq!(event["kinds"], serde_json::json!(["pending"]));
        server.abort();
    }

    #[tokio::test]
    async fn logout_ends_feed_at_next_change() {
        let session_store = tower_sessions::MemoryStore::default();
        let cookie = seed_session(&session_store, crate::ui::SESSION_TTL_SECS).await;
        let state = test_state(session_store);
        let events = Arc::clone(&state.ui_events);
        let (addr, server) = serve(state).await;
        let origin = format!("http://{addr}");
        let (mut socket, _) =
            tokio_tungstenite::connect_async(upgrade_request(addr, Some(&cookie), Some(origin)))
                .await
                .unwrap();
        let _hello = next_text(&mut socket).await;

        // Log out through the real form path, then a change lands:
        // the signed-out tab is closed, not sent the invalidation.
        let client = reqwest_lite(addr);
        let (csrf_cookie, form_token) = client.csrf(&cookie).await;
        let status = client
            .post_form(
                "/ui/logout",
                &format!("{cookie}; {csrf_cookie}"),
                &format!("csrf={}", urlencoding(&form_token)),
            )
            .await;
        assert_eq!(status, 303, "logout through the real path");
        events.bump(&[UiEventKind::Pending]);

        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match socket.next().await {
                    Some(Ok(WsMessage::Close(_)) | Err(_)) | None => return true,
                    Some(Ok(WsMessage::Text(text))) => {
                        panic!("signed-out tab received a frame: {text}")
                    }
                    Some(Ok(_)) => {}
                }
            }
        })
        .await
        .expect("close within deadline");
        assert!(closed);
        server.abort();
    }

    #[tokio::test]
    async fn socket_closes_at_session_expiry() {
        let session_store = tower_sessions::MemoryStore::default();
        let cookie = seed_session(&session_store, 1).await;
        let (addr, server) = serve(test_state(session_store)).await;
        let origin = format!("http://{addr}");
        let (mut socket, _) =
            tokio_tungstenite::connect_async(upgrade_request(addr, Some(&cookie), Some(origin)))
                .await
                .unwrap();
        let _hello = next_text(&mut socket).await;
        // Within a few seconds the server closes for expiry rather
        // than holding the socket past the session.
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match socket.next().await {
                    Some(Ok(WsMessage::Close(_)) | Err(_)) | None => return true,
                    Some(Ok(_)) => {}
                }
            }
        })
        .await
        .expect("close within deadline");
        assert!(closed);
        server.abort();
    }

    /// Minimal HTTP/1.1 client for the form path, mirroring the
    /// raw-socket style of the channel tests: no new dependency
    /// for two requests.
    struct ReqwestLite(std::net::SocketAddr);

    fn reqwest_lite(addr: std::net::SocketAddr) -> ReqwestLite {
        ReqwestLite(addr)
    }

    impl ReqwestLite {
        async fn raw(&self, request: &str) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(self.0).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            let mut buf = [0_u8; 4096];
            loop {
                match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(read)) => {
                        response.extend_from_slice(&buf[..read]);
                        let text = String::from_utf8_lossy(&response);
                        if text.contains("\r\n\r\n")
                            && (text.contains("name=csrf value=")
                                || text.starts_with("HTTP/1.1 200")
                                || text.contains("\r\n0\r\n\r\n"))
                        {
                            // Headers plus the small body arrived;
                            // the audit page and the deny reply are
                            // both far below one read in practice,
                            // but keep reading until a short read.
                            if read < buf.len() {
                                break;
                            }
                        }
                    }
                    Ok(Err(err)) => panic!("read failed: {err}"),
                }
            }
            String::from_utf8_lossy(&response).into_owned()
        }

        /// GET the audit page and extract the CSRF cookie and the
        /// embedded form token, as a browser would submit them.
        async fn csrf(&self, cookie: &str) -> (String, String) {
            let response = self
                .raw(&format!(
                    "GET /ui/audit?legacy=1 HTTP/1.1\r\nHost: {}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n",
                    self.0
                ))
                .await;
            let csrf_cookie = response
                .lines()
                .filter_map(|line| line.strip_prefix("set-cookie: "))
                .find(|value| value.starts_with("__Host-musecutor_csrf="))
                .expect("csrf cookie set")
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let form_token = response
                .split("name=csrf value='")
                .nth(1)
                .and_then(|rest| rest.split('\'').next())
                .expect("form token embedded")
                .replace("&#x2f;", "/")
                .replace("&#x2F;", "/")
                .replace("&#x2b;", "+")
                .replace("&#x2B;", "+");
            (csrf_cookie, form_token)
        }

        async fn post_form(&self, path: &str, cookie: &str, body: &str) -> u16 {
            let response = self
                .raw(&format!(
                    "POST {path} HTTP/1.1\r\nHost: {}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    self.0,
                    body.len()
                ))
                .await;
            response
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse().ok())
                .expect("status line")
        }
    }

    fn urlencoding(value: &str) -> String {
        let mut out = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(byte as char);
                }
                _ => {
                    use std::fmt::Write as _;
                    let _ = write!(out, "%{byte:02X}");
                }
            }
        }
        out
    }
}
