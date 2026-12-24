use std::collections::{HashMap, HashSet};

use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::types::HybridPublicKey;

use crate::{AuditRecord, RegistryRecord, RequestStatus, ServerError, Store, StoredRequest};

/// Application session lifetime in seconds.
pub const SESSION_TTL_SECS: i64 = 15 * 60;
/// Maximum age of second-factor authentication for sudo approval.
pub const SUDO_FRESH_AUTH_SECS: i64 = 5 * 60;
/// Group required for approval access.
pub const ADMIN_GROUP: &str = "admins";

/// Authenticated principal from the OIDC layer.
#[derive(Clone, Debug)]
pub struct Principal {
    /// Subject identifier.
    pub subject: String,
    /// Group memberships.
    pub groups: HashSet<String>,
    /// Authentication time, Unix seconds.
    pub auth_time: i64,
    /// Authentication method references, e.g. `pwd`, `totp`, `webauthn`.
    pub amr: HashSet<String>,
}

impl Principal {
    fn is_admin(&self) -> bool {
        self.groups.contains(ADMIN_GROUP)
    }

    fn has_fresh_second_factor(&self, now: i64) -> bool {
        now - self.auth_time <= SUDO_FRESH_AUTH_SECS
            && (self.amr.contains("totp")
                || self.amr.contains("webauthn")
                || self.amr.contains("mfa"))
    }
}

/// One application session.
#[derive(Clone, Debug)]
pub struct Session {
    /// Authenticated principal.
    pub principal: Principal,
    /// CSRF token required on action POSTs.
    pub csrf_token: String,
    /// Expiry time, Unix seconds.
    pub expires_at: i64,
}

/// In-memory application sessions.
#[derive(Default)]
pub struct Sessions {
    by_token: HashMap<String, Session>,
}

fn random_token() -> Result<String, ServerError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| ServerError::Store)?;
    Ok(Base64UrlUnpadded::encode_string(&bytes))
}

impl Sessions {
    /// Create a session for an admin principal. Returns the cookie
    /// value and the `Set-Cookie` header value.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Unauthorized`] for non-admins.
    pub fn create(
        &mut self,
        principal: Principal,
        now: i64,
    ) -> Result<(String, String), ServerError> {
        if !principal.is_admin() {
            return Err(ServerError::Unauthorized);
        }
        let token = random_token()?;
        let session = Session {
            principal,
            csrf_token: random_token()?,
            expires_at: now + SESSION_TTL_SECS,
        };
        self.by_token.insert(token.clone(), session);
        let cookie = format!(
            "musecutor_session={token}; Secure; HttpOnly; SameSite=Lax; Path=/ui; Max-Age={SESSION_TTL_SECS}"
        );
        Ok((token, cookie))
    }

    /// Destroy a session by cookie value.
    pub fn destroy(&mut self, token: &str) {
        self.by_token.remove(token);
    }

    /// Look up a live session by cookie value.
    #[must_use]
    pub fn get(&self, token: &str, now: i64) -> Option<&Session> {
        self.by_token
            .get(token)
            .filter(|session| session.expires_at > now && session.principal.is_admin())
    }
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
const APPROVAL_TEMPLATE: &str = "<!doctype html><title>Approve session</title>\
    <h1>Approve session</h1><dl>\
    <dt>Machine</dt><dd>{{ machine }}</dd>\
    <dt>User</dt><dd>{{ user }}</dd>\
    <dt>Sudo</dt><dd>{{ sudo }}</dd>\
    <dt>TTL seconds</dt><dd>{{ ttl_secs }}</dd>\
    <dt>Purpose</dt><dd>{{ purpose }}</dd>\
    <dt>Session key fingerprint</dt><dd>{{ fingerprint }}</dd>\
    <dt>Requestor IP</dt><dd>{{ requestor_ip }}</dd></dl>\
    <form method=\"post\" action=\"/ui/requests/{{ request_id }}/approve\">\
    <input type=\"hidden\" name=\"csrf\" value=\"{{ csrf_token }}\">\
    <label>TTL seconds <input name=\"ttl_secs\" type=\"number\" value=\"{{ ttl_secs }}\"></label>\
    <label>Sudo <input name=\"sudo\" type=\"checkbox\"{% if sudo %} checked{% endif %}></label>\
    <button type=\"submit\">Approve</button></form>\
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
            request_id => &request.request_id,
            csrf_token => csrf_token,
        ),
    )
    .unwrap_or_else(|_| "<!doctype html><title>Error</title>rendering failed".to_owned())
}

const AUDIT_TEMPLATE: &str = r"<!doctype html>
<title>musecutor audit</title>
<nav><a href=/ui/pending>Pending</a> <a href=/ui/sessions>Sessions</a> <a href=/ui/audit>Audit</a> <form method=post action=/ui/logout style=display:inline><input type=hidden name=csrf value='{{ csrf_token }}'><button>Log out</button></form></nav><h1>Audit log</h1>
<table>
<tr><th>Time</th><th>Machine</th><th>User</th><th>Sudo</th><th>Purpose</th><th>Command</th></tr>
{% for entry in entries %}<tr><td>{{ entry.at }}</td><td>{{ entry.machine }}</td><td>{{ entry.user }}</td><td>{{ entry.sudo }}</td><td>{{ entry.purpose }}</td><td><code>{{ entry.command }}</code></td></tr>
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
            minijinja::Value::from_pairs([
                ("at", minijinja::Value::from(entry.at)),
                ("machine", minijinja::Value::from(entry.machine.clone())),
                ("user", minijinja::Value::from(entry.user.clone())),
                ("sudo", minijinja::Value::from(entry.sudo)),
                ("purpose", minijinja::Value::from(entry.purpose.clone())),
                ("command", minijinja::Value::from(entry.command.clone())),
            ])
        })
        .collect();
    env.render_str(
        AUDIT_TEMPLATE,
        minijinja::context!(entries => rows, csrf_token => csrf_token),
    )
    .unwrap_or_else(|_| "<!doctype html><title>Error</title>rendering failed".to_owned())
}

const SESSIONS_TEMPLATE: &str = "<!doctype html><title>musecutor sessions</title>\
<nav><a href=/ui/pending>Pending</a> <a href=/ui/sessions>Sessions</a> <a href=/ui/audit>Audit</a> <form method=post action=/ui/logout style=display:inline><input type=hidden name=csrf value='{{ csrf_token }}'><button>Log out</button></form></nav><h1>Approved sessions</h1><table><tr><th>Issued<th>Machine<th>User<th>Sudo<th>Status<th>Expires<th></tr>\
{% for s in sessions %}<tr><td>{{ s.issued_at }}<td>{{ s.machine }}<td>{{ s.user }}<td>{{ s.sudo }}<td>{{ s.status }}<td>{{ s.expires_at }}<td>{% if s.status == 'active' %}<form method=post action='/ui/sessions/{{ s.jti }}/revoke'><input type=hidden name=csrf_token value='{{ csrf_token }}'><button>Revoke</button></form>{% endif %}</tr>{% endfor %}</table>";

/// Render the approved-sessions page with revoke forms. All values
/// are HTML-escaped by the template engine.
#[must_use]
pub fn render_sessions(sessions: &[RegistryRecord], csrf_token: &str) -> String {
    let mut env = minijinja::Environment::new();
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    let rows: Vec<minijinja::Value> = sessions
        .iter()
        .map(|session| {
            minijinja::Value::from_pairs([
                ("jti", minijinja::Value::from(session.jti.clone())),
                ("issued_at", minijinja::Value::from(session.issued_at)),
                ("machine", minijinja::Value::from(session.machine.clone())),
                ("user", minijinja::Value::from(session.user.clone())),
                ("sudo", minijinja::Value::from(session.sudo)),
                ("status", minijinja::Value::from(session.status.clone())),
                ("expires_at", minijinja::Value::from(session.expires_at)),
            ])
        })
        .collect();
    env.render_str(
        SESSIONS_TEMPLATE,
        minijinja::context!(sessions => rows, csrf_token => csrf_token),
    )
    .unwrap_or_else(|_| "<!doctype html><title>Error</title>rendering failed".to_owned())
}

const PENDING_TEMPLATE: &str = "<!doctype html><title>musecutor pending</title>\
<nav><a href=/ui/pending>Pending</a> <a href=/ui/sessions>Sessions</a> <a href=/ui/audit>Audit</a> <form method=post action=/ui/logout style=display:inline><input type=hidden name=csrf value='{{ csrf_token }}'><button>Log out</button></form></nav><h1>Pending session requests</h1><table><tr><th>Created<th>Machine<th>User<th>Sudo<th>TTL<th>Purpose<th>From<th></tr>\
{% for r in requests %}<tr><td>{{ r.created_at }}<td>{{ r.machine }}<td>{{ r.user }}<td>{{ r.sudo }}<td>{{ r.ttl_secs }}<td>{{ r.purpose }}<td>{{ r.requestor_ip }}<td><a href='/ui/requests/{{ r.request_id }}'>Review</a></tr>{% endfor %}</table>";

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
                ("created_at", minijinja::Value::from(request.created_at)),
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
    .unwrap_or_else(|_| "<!doctype html><title>Error</title>rendering failed".to_owned())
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
}

/// Check a presented CSRF token against the session.
///
/// # Errors
///
/// Returns [`ServerError::Unauthorized`] on mismatch.
pub fn check_csrf(session: &Session, presented: &str) -> Result<(), ServerError> {
    let mut diff = session.csrf_token.len() ^ presented.len();
    for (a, b) in session.csrf_token.bytes().zip(presented.bytes()) {
        diff |= usize::from(a ^ b);
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(ServerError::Unauthorized)
    }
}

/// Validate an approve action: CSRF, pending state, narrowing only,
/// and fresh second factor when the effective scope has sudo.
///
/// # Errors
///
/// Returns [`ServerError`] for CSRF failure, non-pending request,
/// widening, or missing fresh second factor.
pub fn approve(
    store: &mut Store,
    session: &Session,
    csrf: &str,
    request_id: &str,
    ttl_secs: i64,
    sudo: bool,
    now: i64,
) -> Result<ApprovalIntent, ServerError> {
    check_csrf(session, csrf)?;
    let request = store
        .get_request(request_id, now)?
        .ok_or(ServerError::Malformed)?;
    if request.status != RequestStatus::Pending {
        return Err(ServerError::Malformed);
    }
    if ttl_secs <= 0 || ttl_secs > request.ttl_secs || (sudo && !request.sudo) {
        return Err(ServerError::Policy);
    }
    if sudo && !session.principal.has_fresh_second_factor(now) {
        return Err(ServerError::Unauthorized);
    }
    Ok(ApprovalIntent {
        request_id: request_id.to_owned(),
        ttl_secs,
        sudo,
    })
}

/// Apply a deny action after CSRF validation.
///
/// # Errors
///
/// Returns [`ServerError`] for CSRF failure or storage failure.
pub fn deny(
    store: &mut Store,
    session: &Session,
    csrf: &str,
    request_id: &str,
    now: i64,
) -> Result<bool, ServerError> {
    check_csrf(session, csrf)?;
    store.deny_request(request_id, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{NOW, TOKEN, config, request};

    fn principal(groups: &[&str], amr: &[&str], auth_time: i64) -> Principal {
        Principal {
            subject: "egergo".to_owned(),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            auth_time,
            amr: amr.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    fn store_with_pending(sudo: bool) -> Store {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(sudo, None), None, NOW)
            .unwrap();
        store
    }

    #[test]
    fn sessions_require_admins_and_set_cookie_flags() {
        let mut sessions = Sessions::default();
        assert_eq!(
            sessions.create(principal(&["users"], &["pwd"], NOW), NOW),
            Err(ServerError::Unauthorized)
        );
        let (token, cookie) = sessions
            .create(principal(&["admins"], &["pwd"], NOW), NOW)
            .unwrap();
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(sessions.get(&token, NOW).is_some());
        assert!(sessions.get(&token, NOW + SESSION_TTL_SECS + 1).is_none());
    }

    #[test]
    fn nav_logout_form_carries_csrf() {
        for html in [
            render_audit(&[], "tok123"),
            render_pending_list(&[], "tok123"),
            render_sessions(&[], "tok123"),
        ] {
            assert!(html.contains("action=/ui/logout"), "{html}");
            assert!(html.contains("name=csrf value='tok123'"), "{html}");
        }
    }

    #[test]
    fn approve_narrows_but_never_widens() {
        let mut store = store_with_pending(true);
        let mut sessions = Sessions::default();
        let (token, _) = sessions
            .create(principal(&["admins"], &["pwd", "totp"], NOW), NOW)
            .unwrap();
        let session = sessions.get(&token, NOW).unwrap().clone();
        let intent = approve(
            &mut store,
            &session,
            &session.csrf_token.clone(),
            "req-1",
            900,
            false,
            NOW,
        )
        .unwrap();
        assert_eq!(intent.ttl_secs, 900);
        assert!(!intent.sudo);
        assert_eq!(
            approve(
                &mut store,
                &session,
                &session.csrf_token.clone(),
                "req-1",
                7200,
                true,
                NOW,
            ),
            Err(ServerError::Policy)
        );
        assert_eq!(
            approve(&mut store, &session, "wrong", "req-1", 900, false, NOW),
            Err(ServerError::Unauthorized)
        );
    }

    #[test]
    fn sudo_approval_requires_fresh_second_factor() {
        let mut store = store_with_pending(true);
        let mut sessions = Sessions::default();
        let (token, _) = sessions
            .create(principal(&["admins"], &["pwd"], NOW), NOW)
            .unwrap();
        let session = sessions.get(&token, NOW).unwrap().clone();
        assert_eq!(
            approve(
                &mut store,
                &session,
                &session.csrf_token.clone(),
                "req-1",
                1800,
                true,
                NOW,
            ),
            Err(ServerError::Unauthorized)
        );
    }

    #[test]
    fn page_shows_scope_purpose_and_fingerprint() {
        let mut store = store_with_pending(false);
        let pending = store.pending_request(NOW).unwrap().unwrap();
        let page = render_pending(&pending, "csrf-1");
        assert!(page.contains("moshke"));
        assert!(page.contains("Check moshke uptime"));
        assert!(page.contains(&fingerprint(&pending)));
        assert!(page.contains("/ui/requests/req-1/approve"));
        assert!(page.contains("/ui/requests/req-1/deny"));
        assert!(page.contains("csrf-1"));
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
