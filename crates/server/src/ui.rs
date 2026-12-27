use std::collections::HashSet;

use musecutor_protocol::types::HybridPublicKey;
use serde::{Deserialize, Serialize};

use crate::{RequestStatus, ServerError, Store, StoredRequest};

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
}
