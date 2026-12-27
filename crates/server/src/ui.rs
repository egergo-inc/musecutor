use std::collections::HashSet;

use musecutor_protocol::types::HybridPublicKey;
use serde::{Deserialize, Serialize};

use crate::channel_registry::ConnectedExecutor;
use crate::{
    AuditCompletion, AuditRecord, RegistryRecord, RequestStatus, ServerError, Store, StoredRequest,
};

/// Application session lifetime in seconds.
pub const SESSION_TTL_SECS: i64 = 15 * 60;
/// Maximum age of second-factor authentication for sudo approval.
pub const SUDO_FRESH_AUTH_SECS: i64 = 5 * 60;
/// How far in the future `auth_time` may lie before it stops
/// counting as fresh: small provider/coordinator clock skew is
/// tolerated, a far-future `auth_time` is malformed or forged
/// and fails closed instead of reading as a negative age.
pub const SUDO_AUTH_TIME_FUTURE_SKEW_SECS: i64 = 60;
/// Group required for approval access.
pub const ADMIN_GROUP: &str = "admins";

/// Render Unix seconds human-readable in UTC for the UI
/// pages, e.g. `2026-12-25 07:45:43 UTC`; stored values
/// stay Unix seconds. An out-of-range timestamp renders
/// as its raw value rather than failing the page.
#[must_use]
pub fn format_unix_utc(unix_secs: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(unix_secs) {
        Ok(at) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            at.year(),
            u8::from(at.month()),
            at.day(),
            at.hour(),
            at.minute(),
            at.second()
        ),
        Err(_) => unix_secs.to_string(),
    }
}

/// Authenticated principal from the OIDC layer.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Principal {
    /// Subject identifier.
    pub subject: String,
    /// Provider username (`preferred_username`), when asserted.
    /// Display only; `subject` stays the identity key (#627).
    #[serde(default)]
    pub username: Option<String>,
    /// Group memberships.
    pub groups: HashSet<String>,
    /// Authentication time, Unix seconds.
    pub auth_time: i64,
    /// Authentication method references, e.g. `pwd`, `totp`, `webauthn`.
    pub amr: HashSet<String>,
    /// Authentication context class reference (`acr`), when the
    /// provider asserted one.
    #[serde(default)]
    pub acr: Option<String>,
}

impl Principal {
    /// Whether the principal is in the admins group.
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.groups.contains(ADMIN_GROUP)
    }

    /// Fresh second factor for sudo approval: `auth_time`
    /// inside the freshness window (missing `auth_time` maps
    /// to 0 and fails), a second-factor `amr`
    /// value, and, when a two-factor `acr` is configured, an
    /// asserted `acr` exactly equal to it. Requesting
    /// `acr_values` at login is not enforcement; this check is.
    /// All three claims are provider-asserted, so this guards a
    /// hijacked application session or password-only login, not
    /// a compromised provider (#423).
    fn has_fresh_second_factor(&self, now: i64, required_acr: Option<&str>) -> bool {
        self.sudo_fresh_until(now, required_acr)
            .is_some_and(|until| now <= until)
    }

    /// Unix second through which this principal's second
    /// factor counts as fresh for sudo approval, or `None`
    /// when no second factor was asserted (or the configured
    /// `acr` does not match, or `auth_time` is implausibly
    /// far in the future) so re-authentication is required
    /// regardless of the clock. The next UI shows this so
    /// its approve button can signal a coming re-auth
    /// before the click instead of after it (#629); the
    /// approval gate itself stays `has_fresh_second_factor`.
    pub(crate) fn sudo_fresh_until(&self, now: i64, required_acr: Option<&str>) -> Option<i64> {
        let second_factor =
            self.amr.contains("totp") || self.amr.contains("webauthn") || self.amr.contains("mfa");
        if !second_factor
            || required_acr.is_some_and(|required| self.acr.as_deref() != Some(required))
            || self.auth_time > now.saturating_add(SUDO_AUTH_TIME_FUTURE_SKEW_SECS)
        {
            return None;
        }
        Some(self.auth_time.saturating_add(SUDO_FRESH_AUTH_SECS))
    }
}

/// One application session, stored as tower-sessions data.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Session {
    /// Authenticated principal.
    pub principal: Principal,
    /// Absolute expiry time, Unix seconds. Checked on every load
    /// in addition to the store inactivity expiry.
    pub expires_at: i64,
}

/// Session-data key for the application session.
pub(crate) const SESSION_KEY: &str = "ui_session";

/// tower-sessions layer for the approval UI: in-memory store,
/// `musecutor_session` cookie scoped to `/ui`, `Secure`, `HttpOnly`,
/// SameSite=Lax, 15-minute inactivity expiry.
#[must_use]
pub fn session_layer(
    store: tower_sessions::MemoryStore,
) -> tower_sessions::SessionManagerLayer<tower_sessions::MemoryStore> {
    tower_sessions::SessionManagerLayer::new(store)
        .with_name("musecutor_session")
        .with_path("/ui")
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(tower_sessions::cookie::SameSite::Lax)
        .with_expiry(tower_sessions::Expiry::OnInactivity(
            time::Duration::seconds(SESSION_TTL_SECS),
        ))
}

/// Store a fresh application session for an admin principal,
/// cycling the session id against fixation. The layer persists
/// it and sets the cookie.
///
/// # Errors
///
/// Returns [`ServerError::Unauthorized`] for non-admins and
/// [`ServerError::Store`] when the session store fails.
pub async fn store_session(
    session: &tower_sessions::Session,
    principal: Principal,
    now: i64,
) -> Result<(), ServerError> {
    if !principal.is_admin() {
        return Err(ServerError::Unauthorized);
    }
    session.cycle_id().await.map_err(|_| ServerError::Store)?;
    session
        .insert(
            SESSION_KEY,
            Session {
                principal,
                expires_at: now + SESSION_TTL_SECS,
            },
        )
        .await
        .map_err(|_| ServerError::Store)
}

/// Load the live application session, if any: present, unexpired
/// in absolute terms, and still an admin.
pub async fn load_session(session: &tower_sessions::Session, now: i64) -> Option<Session> {
    session
        .get::<Session>(SESSION_KEY)
        .await
        .ok()
        .flatten()
        .filter(|session| session.expires_at > now && session.principal.is_admin())
}

/// Hybrid session-key fingerprint shown to the approver.
#[must_use]
pub fn fingerprint(request: &StoredRequest) -> String {
    let ed: [u8; 32] = request
        .ed25519_public_key
        .clone()
        .try_into()
        .unwrap_or([0; 32]);
    let ml: [u8; 1952] = request
        .ml_dsa_65_public_key
        .clone()
        .try_into()
        .unwrap_or([0; 1952]);
    HybridPublicKey {
        ed25519: ed,
        ml_dsa_65: Box::new(ml),
    }
    .thumbprint()
    .to_base64url()
}

/// Approval page template, auto-escaped by minijinja.
const APPROVAL_TEMPLATE: &str = "<!doctype html><title>Approve session</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>\
    <h1>Approve session</h1><dl>\
    <dt>Machine</dt><dd>{{ machine }}</dd>\
    <dt>User</dt><dd>{{ user }}</dd>\
    <dt>Sudo</dt><dd>{{ sudo }}</dd>\
    <dt>TTL seconds</dt><dd>{{ ttl_secs }}</dd>\
    <dt>Purpose</dt><dd>{{ purpose }}</dd>\
    <dt>Session key fingerprint</dt><dd>{{ fingerprint }}</dd>\
    <dt>Requestor IP</dt><dd>{{ requestor_ip }}</dd>\
    <dt>Peer IP</dt><dd>{{ peer_ip }}</dd></dl>\
    <form method=\"post\" action=\"/ui/requests/{{ request_id }}/approve\">\
    <input type=\"hidden\" name=\"csrf\" value=\"{{ csrf_token }}\">\
    <label>TTL seconds <input name=\"ttl_secs\" type=\"number\" value=\"{{ ttl_secs }}\"></label>\
    <label>Sudo <input name=\"sudo\" type=\"checkbox\"{% if sudo %} checked{% endif %}></label>\
    <button type=\"submit\">Approve</button></form>\
    {% if sudo %}<p><a href=\"/ui/login?fresh=1&return_to=/ui/requests/{{ request_id }}?legacy=1\">Re-authenticate for sudo approval</a></p>{% endif %}\
    <form method=\"post\" action=\"/ui/requests/{{ request_id }}/deny\">\
    <input type=\"hidden\" name=\"csrf\" value=\"{{ csrf_token }}\">\
    <button type=\"submit\">Deny</button></form>";

/// Render the pending-request approval page.
#[must_use]
pub fn render_pending(request: &StoredRequest, csrf_token: &str) -> String {
    let mut env = minijinja::Environment::new();
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    env.render_str(
        APPROVAL_TEMPLATE,
        minijinja::context!(
            machine => &request.machine,
            user => &request.user,
            sudo => request.sudo,
            ttl_secs => request.ttl_secs,
            purpose => &request.purpose,
            fingerprint => fingerprint(request),
            requestor_ip => request.requestor_ip.as_deref().unwrap_or("unknown"),
            peer_ip => request.peer_ip.as_deref().unwrap_or("unknown"),
            request_id => &request.request_id,
            csrf_token => csrf_token,
        ),
    )
    .unwrap_or_else(|_| "<!doctype html><title>Error</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>rendering failed".to_owned())
}

const AUDIT_TEMPLATE: &str = r"<!doctype html>
<title>musecutor audit</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>
<nav><a href='/ui/pending?legacy=1'>Pending</a> <a href='/ui/sessions?legacy=1'>Sessions</a> <a href='/ui/audit?legacy=1'>Audit</a> <a href='/ui/executors?legacy=1'>Executors</a> <form method=post action=/ui/logout style=display:inline><input type=hidden name=csrf value='{{ csrf_token }}'><button>Log out</button></form></nav><h1>Audit log</h1>
<table>
<tr><th>Time</th><th>Machine</th><th>User</th><th>Sudo</th><th>Purpose</th><th>Command</th><th>Outcome</th><th>Stdout</th><th>Stderr</th><th>Output</th></tr>
{% for entry in entries %}<tr><td>{{ entry.at }}</td><td>{{ entry.machine }}</td><td>{{ entry.user }}</td><td>{{ entry.sudo }}</td><td>{{ entry.purpose }}</td><td><code>{{ entry.command }}</code></td><td>{{ entry.outcome }}</td><td>{{ entry.stdout }}</td><td>{{ entry.stderr }}</td><td>{% if entry.has_output %}<details><summary>show</summary>{% if entry.stdout_output %}<p>stdout{% if entry.stdout_truncated %} (truncated at 64 KiB){% endif %}</p><pre>{{ entry.stdout_output }}</pre>{% endif %}{% if entry.stderr_output %}<p>stderr{% if entry.stderr_truncated %} (truncated at 64 KiB){% endif %}</p><pre>{{ entry.stderr_output }}</pre>{% endif %}</details>{% else %}—{% endif %}</td></tr>
{% endfor %}</table>
";

/// Render the audit log page, newest first. All fields HTML-escaped.
#[must_use]
pub fn render_audit(entries: &[AuditRecord], csrf_token: &str) -> String {
    let mut env = minijinja::Environment::new();
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    let rows: Vec<minijinja::Value> = entries
        .iter()
        .map(|entry| {
            // Decode each recorded output once (#552): the
            // page previously base64-decoded every stream up
            // to four times per entry.
            let stdout_output = audit_output(entry, true);
            let stderr_output = audit_output(entry, false);
            minijinja::Value::from_pairs([
                ("at", minijinja::Value::from(format_unix_utc(entry.at))),
                ("machine", minijinja::Value::from(entry.machine.clone())),
                ("user", minijinja::Value::from(entry.user.clone())),
                ("sudo", minijinja::Value::from(entry.sudo)),
                ("purpose", minijinja::Value::from(entry.purpose.clone())),
                ("command", minijinja::Value::from(entry.command.clone())),
                ("outcome", minijinja::Value::from(audit_outcome(entry))),
                (
                    "stdout",
                    minijinja::Value::from(audit_stream_summary(entry, true)),
                ),
                (
                    "stderr",
                    minijinja::Value::from(audit_stream_summary(entry, false)),
                ),
                (
                    "has_output",
                    minijinja::Value::from(stdout_output.is_some() || stderr_output.is_some()),
                ),
                (
                    "stdout_output",
                    minijinja::Value::from(stdout_output.unwrap_or_default()),
                ),
                (
                    "stderr_output",
                    minijinja::Value::from(stderr_output.unwrap_or_default()),
                ),
                (
                    "stdout_truncated",
                    minijinja::Value::from(
                        entry
                            .completion
                            .as_ref()
                            .is_some_and(|c| c.stdout_truncated),
                    ),
                ),
                (
                    "stderr_truncated",
                    minijinja::Value::from(
                        entry
                            .completion
                            .as_ref()
                            .is_some_and(|c| c.stderr_truncated),
                    ),
                ),
            ])
        })
        .collect();
    env.render_str(
        AUDIT_TEMPLATE,
        minijinja::context!(entries => rows, csrf_token => csrf_token),
    )
    .unwrap_or_else(|_| "<!doctype html><title>Error</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>rendering failed".to_owned())
}

/// Outcome cell for one audit entry (#367): the exit code when
/// the command exited, the kill reason when it did not, and an
/// em dash when the entry carries no completion metadata.
fn audit_outcome(entry: &AuditRecord) -> String {
    if let Some(reason) = &entry.rejection_reason {
        return format!("rejected: {reason}");
    }
    let Some(completion) = &entry.completion else {
        return "\u{2014}".to_owned();
    };
    let mut outcome = match completion.exit_code {
        Some(code) => format!("exit {code}"),
        None => "no exit code".to_owned(),
    };
    if completion.timed_out {
        outcome.push_str(", timed out");
    }
    if completion.cancelled {
        outcome.push_str(", cancelled");
    }
    outcome
}

/// Recorded output content for one stream (#405), decoded
/// lossy for display; the template HTML-escapes it. Binary
/// output renders with replacement characters; the stored
/// base64url and stream hash remain the exact record.
fn audit_output(entry: &AuditRecord, stdout: bool) -> Option<String> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let completion = entry.completion.as_ref()?;
    let encoded = if stdout {
        completion.stdout_base64url.as_ref()?
    } else {
        completion.stderr_base64url.as_ref()?
    };
    let decoded = Base64UrlUnpadded::decode_vec(encoded).ok()?;
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

/// Per-stream cell for one audit entry (#367): byte count and
/// SHA-384 identity. An em dash when the
/// entry carries no completion metadata, and no hash suffix
/// when the executor's reported hash was dropped as malformed.
fn audit_stream_summary(entry: &AuditRecord, stdout: bool) -> String {
    let Some(completion) = &entry.completion else {
        return "\u{2014}".to_owned();
    };
    let (bytes, hash) = stream_parts(completion, stdout);
    match hash {
        Some(hash) => format!("{bytes} bytes, sha384 {hash}"),
        None => format!("{bytes} bytes"),
    }
}

fn stream_parts(completion: &AuditCompletion, stdout: bool) -> (u64, Option<&str>) {
    if stdout {
        (
            completion.stdout_bytes,
            completion.stdout_sha384_hex.as_deref(),
        )
    } else {
        (
            completion.stderr_bytes,
            completion.stderr_sha384_hex.as_deref(),
        )
    }
}

const SESSIONS_TEMPLATE: &str = "<!doctype html><title>musecutor sessions</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>\
<nav><a href='/ui/pending?legacy=1'>Pending</a> <a href='/ui/sessions?legacy=1'>Sessions</a> <a href='/ui/audit?legacy=1'>Audit</a> <a href='/ui/executors?legacy=1'>Executors</a> <form method=post action=/ui/logout style=display:inline><input type=hidden name=csrf value='{{ csrf_token }}'><button>Log out</button></form></nav><h1>Approved sessions</h1><table><tr><th>Issued<th>Machine<th>User<th>Sudo<th>Purpose<th>Approver<th>Activity<th>Status<th>Expires<th></tr>\
{% for s in sessions %}<tr><td>{{ s.issued_at }}<td>{{ s.machine }}<td>{{ s.user }}<td>{{ s.sudo }}<td>{{ s.purpose }}<td>{{ s.approver }}<td>{{ s.activity }}<td>{{ s.status }}<td>{{ s.expires_at }}<td>{% if s.status == 'active' %}<form method=post action='/ui/sessions/{{ s.jti }}/revoke'><input type=hidden name=csrf_token value='{{ csrf_token }}'><button>Revoke</button></form>{% endif %}</tr>{% endfor %}</table>";

/// Render the approved-sessions page with revoke forms. The status
/// column is derived at `now` (Unix seconds), so expired sessions
/// read `expired` and offer no revoke form. All values are
/// HTML-escaped by the template engine.
#[must_use]
pub fn render_sessions(sessions: &[RegistryRecord], csrf_token: &str, now: i64) -> String {
    let mut env = minijinja::Environment::new();
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    let rows: Vec<minijinja::Value> = sessions
        .iter()
        .map(|session| {
            minijinja::Value::from_pairs([
                ("jti", minijinja::Value::from(session.jti.clone())),
                (
                    "issued_at",
                    minijinja::Value::from(format_unix_utc(session.issued_at)),
                ),
                ("machine", minijinja::Value::from(session.machine.clone())),
                ("user", minijinja::Value::from(session.user.clone())),
                ("sudo", minijinja::Value::from(session.sudo)),
                ("purpose", minijinja::Value::from(session.purpose.clone())),
                (
                    "approver",
                    minijinja::Value::from(
                        session
                            .approver_username
                            .clone()
                            .or_else(|| session.approver_subject.clone())
                            .unwrap_or_else(|| "unknown".to_owned()),
                    ),
                ),
                (
                    "activity",
                    minijinja::Value::from(match session.last_command_at {
                        Some(at) => format!(
                            "{} command{} · last {}",
                            session.command_count,
                            if session.command_count == 1 { "" } else { "s" },
                            format_unix_utc(at)
                        ),
                        None => "no commands yet".to_owned(),
                    }),
                ),
                (
                    "status",
                    minijinja::Value::from(session.effective_status(now)),
                ),
                (
                    "expires_at",
                    minijinja::Value::from(format_unix_utc(session.expires_at)),
                ),
            ])
        })
        .collect();
    env.render_str(
        SESSIONS_TEMPLATE,
        minijinja::context!(sessions => rows, csrf_token => csrf_token),
    )
    .unwrap_or_else(|_| "<!doctype html><title>Error</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>rendering failed".to_owned())
}

const PENDING_TEMPLATE: &str = "<!doctype html><title>musecutor pending</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>\
<nav><a href='/ui/pending?legacy=1'>Pending</a> <a href='/ui/sessions?legacy=1'>Sessions</a> <a href='/ui/audit?legacy=1'>Audit</a> <a href='/ui/executors?legacy=1'>Executors</a> <form method=post action=/ui/logout style=display:inline><input type=hidden name=csrf value='{{ csrf_token }}'><button>Log out</button></form></nav><h1>Pending session requests</h1><table><tr><th>Created<th>Machine<th>User<th>Sudo<th>TTL<th>Purpose<th>From<th></tr>\
{% for r in requests %}<tr><td>{{ r.created_at }}<td>{{ r.machine }}<td>{{ r.user }}<td>{{ r.sudo }}<td>{{ r.ttl_secs }}<td>{{ r.purpose }}<td>{{ r.requestor_ip }}<td><a href='/ui/requests/{{ r.request_id }}?legacy=1'>Review</a></tr>{% endfor %}</table>";

/// Render the pending-requests page. All values are HTML-escaped.
#[must_use]
pub fn render_pending_list(requests: &[StoredRequest], csrf_token: &str) -> String {
    let mut env = minijinja::Environment::new();
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    let rows: Vec<minijinja::Value> = requests
        .iter()
        .map(|request| {
            minijinja::Value::from_pairs([
                (
                    "request_id",
                    minijinja::Value::from(request.request_id.clone()),
                ),
                (
                    "created_at",
                    minijinja::Value::from(format_unix_utc(request.created_at)),
                ),
                ("machine", minijinja::Value::from(request.machine.clone())),
                ("user", minijinja::Value::from(request.user.clone())),
                ("sudo", minijinja::Value::from(request.sudo)),
                ("ttl_secs", minijinja::Value::from(request.ttl_secs)),
                ("purpose", minijinja::Value::from(request.purpose.clone())),
                (
                    "requestor_ip",
                    minijinja::Value::from(request.requestor_ip.clone().unwrap_or_default()),
                ),
            ])
        })
        .collect();
    env.render_str(
        PENDING_TEMPLATE,
        minijinja::context!(requests => rows, csrf_token => csrf_token),
    )
    .unwrap_or_else(|_| "<!doctype html><title>Error</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>rendering failed".to_owned())
}

const EXECUTORS_TEMPLATE: &str = "<!doctype html><title>musecutor executors</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>\
<nav><a href='/ui/pending?legacy=1'>Pending</a> <a href='/ui/sessions?legacy=1'>Sessions</a> <a href='/ui/audit?legacy=1'>Audit</a> <a href='/ui/executors?legacy=1'>Executors</a> <form method=post action=/ui/logout style=display:inline><input type=hidden name=csrf value='{{ csrf_token }}'><button>Log out</button></form></nav><h1>Connected executors</h1>{% if executors %}<table><tr><th>Machine<th>User<th>Elevation<th>Protocol<th>Version<th>Connected since<th>Last seen</tr>\
{% for e in executors %}<tr><td>{{ e.machine }}<td>{{ e.user }}<td>{{ e.elevation_available }}<td>{{ e.protocol_version }}<td>{{ e.package_version }}<td>{{ e.connected_at }}<td>{{ e.last_seen_at }}</tr>{% endfor %}</table>{% else %}<p>No executors connected.</p>{% endif %}";

/// Render the connected-executors page. Timestamps render
/// human-readable in UTC, matching the other UI pages. All
/// values are HTML-escaped by the template engine.
#[must_use]
pub fn render_executors(executors: &[ConnectedExecutor], csrf_token: &str) -> String {
    let mut env = minijinja::Environment::new();
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    let rows: Vec<minijinja::Value> = executors
        .iter()
        .map(|executor| {
            minijinja::Value::from_pairs([
                ("machine", minijinja::Value::from(executor.machine.clone())),
                ("user", minijinja::Value::from(executor.user.clone())),
                (
                    "elevation_available",
                    minijinja::Value::from(executor.elevation_available),
                ),
                (
                    "protocol_version",
                    minijinja::Value::from(executor.protocol_version),
                ),
                (
                    "package_version",
                    minijinja::Value::from(executor.package_version.clone()),
                ),
                (
                    "connected_at",
                    minijinja::Value::from(format_unix_utc(executor.connected_at)),
                ),
                (
                    "last_seen_at",
                    minijinja::Value::from(format_unix_utc(executor.last_seen_at)),
                ),
            ])
        })
        .collect();
    env.render_str(
        EXECUTORS_TEMPLATE,
        minijinja::context!(executors => rows, csrf_token => csrf_token),
    )
    .unwrap_or_else(|_| "<!doctype html><title>Error</title><link rel='icon' href='/ui/next/favicon.svg' type='image/svg+xml'>rendering failed".to_owned())
}

/// A validated approval, possibly narrowed. Minting consumes this.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalIntent {
    /// Request being approved.
    pub request_id: String,
    /// Effective TTL after narrowing.
    pub ttl_secs: i64,
    /// Effective sudo flag after narrowing.
    pub sudo: bool,
    /// Approver subject from the OIDC principal (#431).
    pub approver_subject: String,
    /// Approver username from the OIDC principal, when asserted
    /// (#627); display only.
    pub approver_username: Option<String>,
    /// Approver `auth_time`, Unix seconds (#431).
    pub approver_auth_time: i64,
    /// Approver `amr` values, sorted (#431).
    pub approver_amr: Vec<String>,
    /// Approver `acr`, when asserted (#431).
    pub approver_acr: Option<String>,
}

/// Validate an approve action: pending state, narrowing only,
/// and fresh second factor (including the configured
/// two-factor `acr`, when one is configured) when the
/// effective scope has sudo.
/// CSRF is verified by the `axum_csrf` layer in the HTTP handler.
///
/// # Errors
///
/// Returns [`ServerError`] for non-pending request, widening, or
/// missing fresh second factor.
pub fn approve(
    store: &mut Store,
    session: &Session,
    request_id: &str,
    ttl_secs: i64,
    sudo: bool,
    required_acr: Option<&str>,
    now: i64,
) -> Result<ApprovalIntent, ServerError> {
    let request = store
        .get_request(request_id, now)?
        .ok_or(ServerError::Malformed)?;
    if request.status != RequestStatus::Pending {
        return Err(ServerError::Malformed);
    }
    if ttl_secs <= 0 || ttl_secs > request.ttl_secs || (sudo && !request.sudo) {
        return Err(ServerError::Policy);
    }
    if sudo && !session.principal.has_fresh_second_factor(now, required_acr) {
        return Err(ServerError::Unauthorized);
    }
    let mut approver_amr: Vec<String> = session.principal.amr.iter().cloned().collect();
    approver_amr.sort();
    Ok(ApprovalIntent {
        request_id: request_id.to_owned(),
        ttl_secs,
        sudo,
        approver_subject: session.principal.subject.clone(),
        approver_username: session.principal.username.clone(),
        approver_auth_time: session.principal.auth_time,
        approver_amr,
        approver_acr: session.principal.acr.clone(),
    })
}

/// Apply a deny action. CSRF is verified by the `axum_csrf`
/// layer in the HTTP handler.
///
/// # Errors
///
/// Returns [`ServerError`] for storage failure.
pub fn deny(store: &mut Store, request_id: &str, now: i64) -> Result<bool, ServerError> {
    store.deny_request(request_id, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{NOW, TOKEN, config, request};

    fn principal(groups: &[&str], amr: &[&str], auth_time: i64) -> Principal {
        Principal {
            subject: "carol-subject".to_owned(),
            username: Some("carol".to_owned()),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            auth_time,
            amr: amr.iter().map(|a| (*a).to_owned()).collect(),
            acr: None,
        }
    }

    #[test]
    fn principal_without_username_field_deserializes() {
        // UI sessions stored before #627 carry no username.
        let principal: Principal = serde_json::from_value(serde_json::json!({
            "subject": "carol-subject",
            "groups": ["admins"],
            "auth_time": NOW,
            "amr": ["pwd"],
        }))
        .unwrap();
        assert_eq!(principal.username, None);
        assert!(principal.is_admin());
    }

    fn session_for(groups: &[&str], amr: &[&str], auth_time: i64) -> Session {
        Session {
            principal: principal(groups, amr, auth_time),
            expires_at: NOW + SESSION_TTL_SECS,
        }
    }

    fn store_with_pending(sudo: bool) -> Store {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(sudo, None), None, None, NOW)
            .unwrap();
        store
    }

    #[tokio::test]
    async fn sessions_require_admins_and_expire_absolutely() {
        let store = std::sync::Arc::new(tower_sessions::MemoryStore::default());
        let session = tower_sessions::Session::new(None, store, None);
        assert_eq!(
            store_session(&session, principal(&["users"], &["pwd"], NOW), NOW).await,
            Err(ServerError::Unauthorized)
        );
        store_session(&session, principal(&["admins"], &["pwd"], NOW), NOW)
            .await
            .unwrap();
        assert!(load_session(&session, NOW).await.is_some());
        assert!(
            load_session(&session, NOW + SESSION_TTL_SECS + 1)
                .await
                .is_none()
        );
    }

    #[test]
    fn sudo_fresh_until_matches_the_approval_gate() {
        // Fresh second factor: fresh through auth_time + window.
        let fresh = principal(&["admins"], &["pwd", "totp"], NOW - 60);
        assert_eq!(
            fresh.sudo_fresh_until(NOW, None),
            Some(NOW - 60 + SUDO_FRESH_AUTH_SECS)
        );
        assert!(fresh.has_fresh_second_factor(NOW, None));
        // Stale second factor: the deadline is in the past,
        // so the UI can still tell it apart from never-fresh.
        let stale = principal(
            &["admins"],
            &["pwd", "totp"],
            NOW - SUDO_FRESH_AUTH_SECS - 1,
        );
        assert_eq!(stale.sudo_fresh_until(NOW, None), Some(NOW - 1));
        assert!(!stale.has_fresh_second_factor(NOW, None));
        // Password-only, wrong acr, and far-future auth_time
        // have no freshness deadline at all.
        let pwd = principal(&["admins"], &["pwd"], NOW);
        assert_eq!(pwd.sudo_fresh_until(NOW, None), None);
        assert_eq!(fresh.sudo_fresh_until(NOW, Some("urn:2fa")), None);
        let future = principal(
            &["admins"],
            &["pwd", "totp"],
            NOW + SUDO_AUTH_TIME_FUTURE_SKEW_SECS + 1,
        );
        assert_eq!(future.sudo_fresh_until(NOW, None), None);
        assert!(!future.has_fresh_second_factor(NOW, None));
    }

    #[test]
    fn nav_logout_form_carries_csrf() {
        for html in [
            render_audit(&[], "tok123"),
            render_pending_list(&[], "tok123"),
            render_sessions(&[], "tok123", NOW),
            render_executors(&[], "tok123"),
        ] {
            assert!(html.contains("action=/ui/logout"), "{html}");
            assert!(html.contains("name=csrf value='tok123'"), "{html}");
        }
    }

    #[test]
    fn sessions_page_shows_purpose_escaped() {
        let session = RegistryRecord {
            jti: "jti-1".to_owned(),
            request_id: "req-1".to_owned(),
            request_hash: vec![],
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Check <b>uptime</b> before reboot.".to_owned(),
            cnf_thumbprint: "thumb".to_owned(),
            ed25519_public_key: vec![],
            ml_dsa_65_public_key: vec![],
            status: "active".to_owned(),
            issued_at: NOW,
            expires_at: NOW + 1800,
            approver_subject: Some("approver-<b>1</b>".to_owned()),
            approver_auth_time: Some(NOW),
            approver_amr: Some("pwd,totp".to_owned()),
            approver_acr: None,
            approver_username: Some("alice-<b>".to_owned()),
            command_count: 0,
            last_command_at: None,
        };
        let html = render_sessions(&[session], "tok123", NOW);
        assert!(html.contains("<th>Purpose"), "{html}");
        assert!(html.contains("<th>Approver"), "{html}");
        // Username wins over subject, escaped (#627).
        assert!(html.contains("alice-&lt;b&gt;"), "{html}");
        assert!(!html.contains("approver-&lt;b&gt;1"), "{html}");
        assert!(html.contains("<th>Activity"), "{html}");
        assert!(html.contains("no commands yet"), "{html}");
        assert!(
            html.contains("Check &lt;b&gt;uptime&lt;&#x2f;b&gt; before reboot."),
            "{html}"
        );
    }

    #[test]
    fn ui_timestamps_render_human_readable_utc() {
        assert_eq!(format_unix_utc(NOW), "2023-11-14 22:13:20 UTC");
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00 UTC");
        let session = RegistryRecord {
            jti: "jti-1".to_owned(),
            request_id: "req-1".to_owned(),
            request_hash: vec![],
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Check uptime before reboot.".to_owned(),
            cnf_thumbprint: "thumb".to_owned(),
            ed25519_public_key: vec![],
            ml_dsa_65_public_key: vec![],
            status: "active".to_owned(),
            issued_at: NOW,
            expires_at: NOW + 1800,
            approver_subject: Some("approver-<b>1</b>".to_owned()),
            approver_auth_time: Some(NOW),
            approver_amr: Some("pwd,totp".to_owned()),
            approver_acr: None,
            approver_username: None,
            command_count: 0,
            last_command_at: None,
        };
        let html = render_sessions(&[session], "tok123", NOW);
        assert!(html.contains("2023-11-14 22:13:20 UTC"), "{html}");
        assert!(html.contains("2023-11-14 22:43:20 UTC"), "{html}");
        assert!(!html.contains(&NOW.to_string()), "{html}");
        let audit = render_audit(
            &[AuditRecord {
                id: 1,
                command_id: String::new(),
                at: NOW,
                jti: "jti-1".to_owned(),
                machine: "host-a".to_owned(),
                user: "carol".to_owned(),
                sudo: false,
                purpose: "Check uptime before reboot.".to_owned(),
                command: "uptime".to_owned(),
                rejection_reason: Some(
                    "audit log write failed: No space left on device".to_owned(),
                ),
                completion: None,
            }],
            "tok123",
        );
        assert!(audit.contains("2023-11-14 22:13:20 UTC"), "{audit}");
        // No completion metadata: outcome and stream cells are
        // em dashes, not invented values.
        assert!(audit.contains("<td>\u{2014}</td>"), "{audit}");
        // Rejected entries say so, with the executor's reason,
        // and purpose and command are separate cells.
        assert!(
            audit.contains("rejected: audit log write failed: No space left on device"),
            "{audit}"
        );
        assert!(
            audit.contains("<td>Check uptime before reboot.</td><td><code>uptime</code></td>"),
            "{audit}"
        );
    }

    #[test]
    fn audit_page_shows_completion_metadata_and_output() {
        let hash = "ab".repeat(48);
        let audit = render_audit(
            &[AuditRecord {
                id: 1,
                command_id: String::new(),
                at: NOW,
                jti: "jti-1".to_owned(),
                machine: "host-a".to_owned(),
                user: "carol".to_owned(),
                sudo: false,
                purpose: "Check uptime before reboot.".to_owned(),
                command: "uptime".to_owned(),
                rejection_reason: None,
                completion: Some(AuditCompletion {
                    exit_code: None,
                    timed_out: true,
                    cancelled: false,
                    stdout_bytes: 5,
                    stderr_bytes: 0,
                    stdout_sha384_hex: Some(hash.clone()),
                    stderr_sha384_hex: None,
                    stdout_base64url: Some("aGVsbG8".to_owned()),
                    stderr_base64url: None,
                    stdout_truncated: true,
                    stderr_truncated: false,
                    duration_ms: Some(1240),
                }),
            }],
            "tok123",
        );
        assert!(audit.contains("<th>Outcome</th>"), "{audit}");
        assert!(audit.contains("no exit code, timed out"), "{audit}");
        assert!(
            audit.contains(&format!("5 bytes, sha384 {hash}")),
            "{audit}"
        );
        assert!(audit.contains("<td>0 bytes</td>"), "{audit}");
        assert!(audit.contains("<pre>hello</pre>"), "{audit}");
        assert!(audit.contains("truncated at 64 KiB"), "{audit}");
    }

    #[test]
    fn sessions_page_derives_expired_and_revoked_status() {
        let session = |jti: &str, status: &str, expires_at: i64| RegistryRecord {
            jti: jti.to_owned(),
            request_id: "req-1".to_owned(),
            request_hash: vec![],
            machine: "host-a".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            purpose: "Check uptime before reboot.".to_owned(),
            cnf_thumbprint: "thumb".to_owned(),
            ed25519_public_key: vec![],
            ml_dsa_65_public_key: vec![],
            status: status.to_owned(),
            issued_at: NOW - 7200,
            expires_at,
            approver_subject: None,
            approver_auth_time: None,
            approver_amr: None,
            approver_acr: None,
            approver_username: None,
            command_count: 0,
            last_command_at: None,
        };
        let sessions = [
            session("jti-live", "active", NOW + 1800),
            session("jti-expired", "active", NOW),
            session("jti-revoked", "revoked", NOW - 3600),
        ];
        assert_eq!(sessions[0].effective_status(NOW), "active");
        assert_eq!(sessions[1].effective_status(NOW), "expired");
        assert_eq!(sessions[2].effective_status(NOW), "revoked");
        let html = render_sessions(&sessions, "tok123", NOW);
        assert!(html.contains("<td>active<td>"), "{html}");
        assert!(html.contains("<td>expired<td>"), "{html}");
        assert!(html.contains("<td>revoked<td>"), "{html}");
        assert!(html.contains("/ui/sessions/jti-live/revoke"), "{html}");
        assert!(!html.contains("/ui/sessions/jti-expired/revoke"), "{html}");
        assert!(!html.contains("/ui/sessions/jti-revoked/revoke"), "{html}");
    }

    #[test]
    fn approve_narrows_but_never_widens() {
        let mut store = store_with_pending(true);
        let session = session_for(&["admins"], &["pwd", "totp"], NOW);
        let intent = approve(&mut store, &session, "req-1", 900, false, None, NOW).unwrap();
        assert_eq!(intent.ttl_secs, 900);
        assert!(!intent.sudo);
        assert_eq!(
            approve(&mut store, &session, "req-1", 7200, true, None, NOW,),
            Err(ServerError::Policy)
        );
    }

    #[test]
    fn sudo_approval_requires_fresh_second_factor() {
        let mut store = store_with_pending(true);
        // Fresh password-only authentication is not a second factor.
        let session = session_for(&["admins"], &["pwd"], NOW);
        assert_eq!(
            approve(&mut store, &session, "req-1", 1800, true, None, NOW),
            Err(ServerError::Unauthorized)
        );
        // Each accepted second-factor `amr` value approves at
        // both freshness-window edges.
        for amr in ["totp", "webauthn", "mfa"] {
            for auth_time in [NOW, NOW - SUDO_FRESH_AUTH_SECS] {
                let session = session_for(&["admins"], &["pwd", amr], auth_time);
                assert!(
                    approve(&mut store, &session, "req-1", 1800, true, None, NOW).is_ok(),
                    "{amr} at {auth_time}"
                );
            }
        }
        // One second past the window, missing `auth_time` (0),
        // and an unrecognised `amr` value all fail closed.
        for (amr, auth_time) in [
            ("totp", NOW - SUDO_FRESH_AUTH_SECS - 1),
            ("totp", 0),
            ("sms", NOW),
        ] {
            let session = session_for(&["admins"], &["pwd", amr], auth_time);
            assert_eq!(
                approve(&mut store, &session, "req-1", 1800, true, None, NOW),
                Err(ServerError::Unauthorized),
                "{amr} at {auth_time}"
            );
        }
        // A far-future `auth_time` is not a negative age that
        // reads as fresh forever; only the small clock-skew
        // allowance passes (#423).
        let session = session_for(
            &["admins"],
            &["pwd", "totp"],
            NOW + SUDO_AUTH_TIME_FUTURE_SKEW_SECS,
        );
        assert!(approve(&mut store, &session, "req-1", 1800, true, None, NOW).is_ok());
        for auth_time in [
            NOW + SUDO_AUTH_TIME_FUTURE_SKEW_SECS + 1,
            NOW + 86_400,
            i64::MAX,
        ] {
            let session = session_for(&["admins"], &["pwd", "totp"], auth_time);
            assert_eq!(
                approve(&mut store, &session, "req-1", 1800, true, None, NOW),
                Err(ServerError::Unauthorized),
                "auth_time {auth_time}"
            );
        }
    }

    #[test]
    fn sudo_approval_enforces_configured_acr() {
        let mut store = store_with_pending(true);
        let required = Some("urn:example:level:two_factor");
        // Configured `acr` with none asserted, or a different
        // one asserted, refuses even with fresh `amr` evidence:
        // requesting `acr_values` is not enforcement (#423).
        for acr in [None, Some("urn:example:level:password".to_owned())] {
            let mut session = session_for(&["admins"], &["pwd", "totp"], NOW);
            session.principal.acr = acr;
            assert_eq!(
                approve(&mut store, &session, "req-1", 1800, true, required, NOW),
                Err(ServerError::Unauthorized)
            );
        }
        // The exact configured `acr` approves; with none
        // configured the asserted value is not consulted.
        let mut session = session_for(&["admins"], &["pwd", "totp"], NOW);
        session.principal.acr = Some("urn:example:level:two_factor".to_owned());
        assert!(approve(&mut store, &session, "req-1", 1800, true, required, NOW).is_ok());
        assert!(approve(&mut store, &session, "req-1", 1800, true, None, NOW).is_ok());
        // Non-sudo approval never consults second-factor claims.
        let session = session_for(&["admins"], &["pwd"], 0);
        assert!(approve(&mut store, &session, "req-1", 1800, false, required, NOW).is_ok());
    }

    #[test]
    fn page_shows_scope_purpose_and_fingerprint() {
        let mut store = store_with_pending(false);
        let pending = store.pending_request(NOW).unwrap().unwrap();
        let page = render_pending(&pending, "csrf-1");
        assert!(page.contains("host-b"));
        assert!(page.contains("Check host-b uptime"));
        assert!(page.contains(&fingerprint(&pending)));
        assert!(page.contains("/ui/requests/req-1/approve"));
        assert!(page.contains("/ui/requests/req-1/deny"));
        assert!(page.contains("csrf-1"));
    }

    #[test]
    fn sudo_page_offers_fresh_reauthentication_returning_here() {
        let mut store = store_with_pending(true);
        let pending = store.pending_request(NOW).unwrap().unwrap();
        let page = render_pending(&pending, "csrf-1");
        assert!(
            page.contains("/ui/login?fresh=1&return_to=/ui/requests/req-1?legacy=1"),
            "{page}"
        );
        // Non-sudo approval is unchanged: no re-authentication link.
        let mut store = store_with_pending(false);
        let pending = store.pending_request(NOW).unwrap().unwrap();
        let page = render_pending(&pending, "csrf-1");
        assert!(!page.contains("fresh=1"), "{page}");
    }

    #[test]
    fn executors_page_lists_instances_and_empty_state() {
        let empty = render_executors(&[], "tok123");
        assert!(empty.contains("No executors connected."), "{empty}");
        let executors = [ConnectedExecutor {
            machine: "host-a".to_owned(),
            user: "alice".to_owned(),
            elevation_available: true,
            protocol_version: 1,
            package_version: "0.1.0".to_owned(),
            connected_at: 100,
            last_seen_at: 300,
        }];
        let page = render_executors(&executors, "tok123");
        assert!(page.contains("host-a"), "{page}");
        assert!(page.contains("alice"), "{page}");
        assert!(page.contains("<td>1<td>0.1.0"), "{page}");
        assert!(page.contains("<td>1970-01-01 00:01:40 UTC"), "{page}");
        assert!(page.contains("<td>1970-01-01 00:05:00 UTC"), "{page}");
        assert!(!page.contains("No executors connected."), "{page}");
    }

    #[test]
    fn page_escapes_html_in_request_fields() {
        let mut store = store_with_pending(false);
        let mut pending = store.pending_request(NOW).unwrap().unwrap();
        pending.purpose = "<script>alert(1)</script>".to_owned();
        pending.machine = "\"><img src=x>".to_owned();
        let page = render_pending(&pending, "csrf-1");
        assert!(!page.contains("<script>"));
        assert!(page.contains("&lt;script&gt;"));
        assert!(!page.contains("\"><img"));
    }
}
