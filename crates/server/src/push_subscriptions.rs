//! Web-push subscription store (#673, split from #654).
//!
//! Coordinator storage foundation only: no routes, service
//! worker, or push sending reach this module yet. Subscriptions
//! are keyed by endpoint, recorded per approver identity, and
//! validated at the store boundary so a malformed subscription
//! can never reach the sender task. Which identities may
//! subscribe is enforced by the API task; the store records the
//! identity it is given, within its bounds.

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rusqlite::params;

use crate::{ServerError, Store};

/// Maximum stored push subscriptions across all identities.
/// Approvers subscribe per browser/device, so the legitimate
/// count is small; the bound keeps a spammed subscribe endpoint
/// from growing the table without limit.
pub const MAX_PUSH_SUBSCRIPTIONS: i64 = 256;
/// Maximum push endpoint length in bytes.
pub const MAX_PUSH_ENDPOINT_LEN: usize = 2048;
/// Maximum approver identity length in bytes.
pub const MAX_PUSH_IDENTITY_LEN: usize = 256;

/// One stored web-push subscription.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushSubscription {
    /// Approver identity that subscribed this endpoint.
    pub identity: String,
    /// Push-service endpoint URL, unique across the store.
    pub endpoint: String,
    /// Subscription `p256dh` key, unpadded base64url of the
    /// 65-byte uncompressed P-256 point.
    pub p256dh: String,
    /// Subscription `auth` secret, unpadded base64url of 16
    /// bytes. Stored for payload encryption; never logged.
    pub auth: String,
    /// First subscribe time, Unix seconds.
    pub created_at: i64,
    /// Most recent subscribe time, Unix seconds.
    pub last_seen_at: i64,
}

/// Validate a push endpoint: an https URL with a host, no
/// userinfo, no fragment, no whitespace or control characters,
/// within the size cap. The endpoint is later sent a `POST` by the
/// coordinator, so anything that could smuggle credentials or
/// a second authority into that request is refused here.
fn validate_endpoint(endpoint: &str) -> Result<(), ServerError> {
    if endpoint.is_empty()
        || endpoint.len() > MAX_PUSH_ENDPOINT_LEN
        || endpoint
            .bytes()
            .any(|byte| byte <= b' ' || byte == 0x7f || byte == b'#')
    {
        return Err(ServerError::Coded("push_endpoint_invalid"));
    }
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return Err(ServerError::Coded("push_endpoint_invalid"));
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(ServerError::Coded("push_endpoint_invalid"));
    }
    // Host, optionally with a numeric port; IPv6 literals keep
    // their brackets. Empty host, empty port, and non-numeric
    // port are refused.
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, tail)) = bracketed.split_once(']') else {
            return Err(ServerError::Coded("push_endpoint_invalid"));
        };
        if !tail.is_empty()
            && !tail
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(ServerError::Coded("push_endpoint_invalid"));
        }
        host
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(ServerError::Coded("push_endpoint_invalid"));
                }
                host
            }
            None => authority,
        }
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':' | b'_'))
    {
        return Err(ServerError::Coded("push_endpoint_invalid"));
    }
    Ok(())
}

/// Validate one subscription key: unpadded base64url decoding
/// to exactly `expected_len` bytes, re-encoding to the same
/// string so padded or non-canonical forms are refused.
fn validate_key(key: &str, expected_len: usize) -> Result<Vec<u8>, ServerError> {
    let decoded =
        Base64UrlUnpadded::decode_vec(key).map_err(|_| ServerError::Coded("push_key_invalid"))?;
    if decoded.len() != expected_len || Base64UrlUnpadded::encode_string(&decoded) != key {
        return Err(ServerError::Coded("push_key_invalid"));
    }
    Ok(decoded)
}

fn validate_identity(identity: &str) -> Result<(), ServerError> {
    if identity.is_empty()
        || identity.len() > MAX_PUSH_IDENTITY_LEN
        || identity.chars().any(char::is_control)
    {
        return Err(ServerError::Coded("push_identity_invalid"));
    }
    Ok(())
}

impl Store {
    /// Insert or refresh one subscription. Re-subscribing the
    /// same endpoint updates identity and keys and the
    /// last-seen time instead of duplicating the row; the
    /// creation time is preserved.
    ///
    /// # Errors
    ///
    /// Returns a coded [`ServerError`] for an invalid endpoint,
    /// key, or identity, `push_subscription_limit` when a new
    /// endpoint would exceed [`MAX_PUSH_SUBSCRIPTIONS`], and
    /// [`ServerError::Store`] on storage failure.
    pub fn upsert_push_subscription(
        &mut self,
        identity: &str,
        endpoint: &str,
        p256dh: &str,
        auth: &str,
        now: i64,
    ) -> Result<(), ServerError> {
        validate_identity(identity)?;
        validate_endpoint(endpoint)?;
        let point = validate_key(p256dh, 65)?;
        if point.first() != Some(&0x04) {
            // p256dh is an uncompressed P-256 point; a compressed
            // or hybrid form cannot drive RFC 8291 encryption.
            return Err(ServerError::Coded("push_key_invalid"));
        }
        validate_key(auth, 16)?;

        let tx = self.conn.transaction().map_err(|_| ServerError::Store)?;
        let existing: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM push_subscriptions WHERE endpoint = ?1)",
                params![endpoint],
                |row| row.get(0),
            )
            .map_err(|_| ServerError::Store)?;
        if !existing {
            let count: i64 = tx
                .query_row("SELECT count(*) FROM push_subscriptions", [], |row| {
                    row.get(0)
                })
                .map_err(|_| ServerError::Store)?;
            if count >= MAX_PUSH_SUBSCRIPTIONS {
                return Err(ServerError::Coded("push_subscription_limit"));
            }
        }
        tx.execute(
            "INSERT INTO push_subscriptions
                 (endpoint, identity, p256dh, auth, created_at, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(endpoint) DO UPDATE SET
                 identity = excluded.identity,
                 p256dh = excluded.p256dh,
                 auth = excluded.auth,
                 last_seen_at = excluded.last_seen_at",
            params![endpoint, identity, p256dh, auth, now],
        )
        .map_err(|_| ServerError::Store)?;
        tx.commit().map_err(|_| ServerError::Store)
    }

    /// Delete one subscription by endpoint, returning whether a
    /// row was removed. This is both the unsubscribe operation
    /// and, through [`Store::prune_push_subscription`], the
    /// push-service 404/410 prune.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn delete_push_subscription(&mut self, endpoint: &str) -> Result<bool, ServerError> {
        let removed = self
            .conn
            .execute(
                "DELETE FROM push_subscriptions WHERE endpoint = ?1",
                params![endpoint],
            )
            .map_err(|_| ServerError::Store)?;
        Ok(removed > 0)
    }

    /// Prune one subscription by endpoint after the push
    /// service reports it gone (404/410), returning whether a
    /// row was removed.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn prune_push_subscription(&mut self, endpoint: &str) -> Result<bool, ServerError> {
        self.delete_push_subscription(endpoint)
    }

    /// Every stored subscription, oldest first, for the sender
    /// task. Bounded by [`MAX_PUSH_SUBSCRIPTIONS`] at insert.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn list_push_subscriptions(&self) -> Result<Vec<PushSubscription>, ServerError> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT identity, endpoint, p256dh, auth, created_at, last_seen_at
                 FROM push_subscriptions
                 ORDER BY created_at, endpoint",
            )
            .map_err(|_| ServerError::Store)?;
        let rows = statement
            .query_map([], |row| {
                Ok(PushSubscription {
                    identity: row.get(0)?,
                    endpoint: row.get(1)?,
                    p256dh: row.get(2)?,
                    auth: row.get(3)?,
                    created_at: row.get(4)?,
                    last_seen_at: row.get(5)?,
                })
            })
            .map_err(|_| ServerError::Store)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| ServerError::Store)
    }
}

/// VAPID keypair held by the coordinator (#674): the private
/// key is a raw 32-byte P-256 scalar in an owner-only file,
/// read through the same key-file discipline as the issuer
/// seeds; the public key is derived and served to the UI as
/// the `applicationServerKey`. Rotation is replacing the file
/// and restarting, after which browsers re-subscribe against
/// the new public key. No key material is logged.
pub struct VapidKey {
    signing_key: p256::ecdsa::SigningKey,
    public_key_base64url: String,
    subject: String,
}

impl VapidKey {
    /// Generate a fresh private scalar and its public key
    /// (#768): rejection-sampled through the curve library, so
    /// the scalar is always in range — raw random bytes could
    /// fall outside it and be refused at load. Returns the raw
    /// 32-byte scalar for the owner-only key file and the
    /// public key in the form the UI serves.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] when randomness fails.
    pub fn generate() -> Result<([u8; 32], String), ServerError> {
        use p256::elliptic_curve::sec1::ToSec1Point as _;
        let mut bytes = [0_u8; 32];
        let secret = loop {
            getrandom::fill(&mut bytes).map_err(|_| ServerError::Store)?;
            if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
                break secret;
            }
        };
        let public = secret.public_key().to_sec1_point(false);
        Ok((bytes, Base64UrlUnpadded::encode_string(public.as_bytes())))
    }

    /// Build from the raw 32-byte private scalar. Zero and
    /// out-of-range scalars are refused by the curve library.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Malformed`] for a wrong-length or
    /// invalid scalar.
    pub fn from_private_bytes(bytes: &[u8], subject: &str) -> Result<Self, ServerError> {
        use p256::elliptic_curve::sec1::ToSec1Point as _;
        if bytes.len() != 32 {
            return Err(ServerError::Malformed);
        }
        let secret = p256::SecretKey::from_slice(bytes).map_err(|_| ServerError::Malformed)?;
        let public = secret.public_key().to_sec1_point(false);
        if !(subject.starts_with("mailto:") || subject.starts_with("https://"))
            || subject.len() > 256
            || subject.chars().any(char::is_control)
        {
            return Err(ServerError::Malformed);
        }
        Ok(Self {
            signing_key: p256::ecdsa::SigningKey::from(secret),
            public_key_base64url: Base64UrlUnpadded::encode_string(public.as_bytes()),
            subject: subject.to_owned(),
        })
    }

    /// Public key as unpadded base64url of the 65-byte
    /// uncompressed point, the form `pushManager.subscribe`
    /// takes as `applicationServerKey` after decoding.
    #[must_use]
    pub fn public_key_base64url(&self) -> &str {
        &self.public_key_base64url
    }

    /// Contact URI (`mailto:` or `https:`) carried as the
    /// VAPID JWT `sub` claim.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Signing key for the VAPID JWT in the sender task.
    #[must_use]
    pub fn signing_key(&self) -> &p256::ecdsa::SigningKey {
        &self.signing_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p256dh() -> String {
        let mut point = vec![0x04_u8];
        point.extend_from_slice(&[7_u8; 64]);
        Base64UrlUnpadded::encode_string(&point)
    }

    fn auth() -> String {
        Base64UrlUnpadded::encode_string(&[9_u8; 16])
    }

    #[test]
    fn vapid_public_key_derives_from_private_scalar() {
        let key = VapidKey::from_private_bytes(&[7_u8; 32], "mailto:ops@example.test").unwrap();
        let decoded = Base64UrlUnpadded::decode_vec(key.public_key_base64url()).unwrap();
        assert_eq!(decoded.len(), 65);
        assert_eq!(decoded[0], 0x04);
        assert!(VapidKey::from_private_bytes(&[0_u8; 32], "mailto:ops@example.test").is_err());
        assert!(VapidKey::from_private_bytes(&[7_u8; 31], "mailto:ops@example.test").is_err());
    }

    #[test]
    fn generated_vapid_scalar_round_trips_through_the_loader() {
        let (bytes, public) = VapidKey::generate().unwrap();
        assert_ne!(bytes, [0_u8; 32]);
        let key = VapidKey::from_private_bytes(&bytes, "mailto:ops@example.test").unwrap();
        assert_eq!(key.public_key_base64url(), public);
        let decoded = Base64UrlUnpadded::decode_vec(&public).unwrap();
        assert_eq!(decoded.len(), 65);
        assert_eq!(decoded[0], 0x04);
    }

    #[test]
    fn upsert_is_idempotent_and_updates_in_place() {
        let mut store = Store::in_memory().unwrap();
        let endpoint = "https://push.example.test/send/abc";
        store
            .upsert_push_subscription("alice", endpoint, &p256dh(), &auth(), 100)
            .unwrap();
        // Same endpoint, new identity and keys: one row, creation
        // preserved, last-seen refreshed.
        let mut point = vec![0x04_u8];
        point.extend_from_slice(&[8_u8; 64]);
        let new_key = Base64UrlUnpadded::encode_string(&point);
        store
            .upsert_push_subscription("bob", endpoint, &new_key, &auth(), 200)
            .unwrap();
        let listed = store.list_push_subscriptions().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].identity, "bob");
        assert_eq!(listed[0].p256dh, new_key);
        assert_eq!(listed[0].created_at, 100);
        assert_eq!(listed[0].last_seen_at, 200);

        assert!(store.delete_push_subscription(endpoint).unwrap());
        assert!(!store.delete_push_subscription(endpoint).unwrap());
        assert_eq!(store.list_push_subscriptions().unwrap(), []);
    }

    #[test]
    fn prune_removes_by_endpoint() {
        let mut store = Store::in_memory().unwrap();
        store
            .upsert_push_subscription(
                "alice",
                "https://push.example.test/send/gone",
                &p256dh(),
                &auth(),
                100,
            )
            .unwrap();
        store
            .upsert_push_subscription(
                "alice",
                "https://push.example.test/send/live",
                &p256dh(),
                &auth(),
                101,
            )
            .unwrap();
        assert!(
            store
                .prune_push_subscription("https://push.example.test/send/gone")
                .unwrap()
        );
        let listed = store.list_push_subscriptions().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].endpoint, "https://push.example.test/send/live");
    }

    #[test]
    fn endpoint_validation_refuses_non_https_userinfo_and_fragment() {
        let mut store = Store::in_memory().unwrap();
        for endpoint in [
            "http://push.example.test/send/abc",
            "https://user@push.example.test/send/abc",
            "https://user:pass@push.example.test/send/abc",
            "https://push.example.test/send/abc#fragment",
            "https:///send/abc",
            "https://push.example.test:port/send/abc",
            "https://push.example.test:/send/abc",
            "https://push example.test/send/abc",
            "",
        ] {
            assert_eq!(
                store
                    .upsert_push_subscription("alice", endpoint, &p256dh(), &auth(), 100)
                    .unwrap_err(),
                ServerError::Coded("push_endpoint_invalid"),
                "{endpoint}"
            );
        }
        let overlong = format!("https://push.example.test/{}", "a".repeat(2048));
        assert_eq!(
            store
                .upsert_push_subscription("alice", &overlong, &p256dh(), &auth(), 100)
                .unwrap_err(),
            ServerError::Coded("push_endpoint_invalid")
        );
        // A port and a query string are legitimate endpoint shape.
        store
            .upsert_push_subscription(
                "alice",
                "https://push.example.test:8443/send/abc?token=x",
                &p256dh(),
                &auth(),
                100,
            )
            .unwrap();
        assert_eq!(store.list_push_subscriptions().unwrap().len(), 1);
    }

    #[test]
    fn key_validation_refuses_wrong_lengths_and_padding() {
        let mut store = Store::in_memory().unwrap();
        let endpoint = "https://push.example.test/send/abc";
        let short_point = Base64UrlUnpadded::encode_string(&[0x04_u8; 64]);
        let compressed = {
            let mut point = vec![0x02_u8];
            point.extend_from_slice(&[7_u8; 64]);
            Base64UrlUnpadded::encode_string(&point)
        };
        for bad_p256dh in [short_point.as_str(), compressed.as_str(), "not base64!", ""] {
            assert_eq!(
                store
                    .upsert_push_subscription("alice", endpoint, bad_p256dh, &auth(), 100)
                    .unwrap_err(),
                ServerError::Coded("push_key_invalid"),
                "{bad_p256dh}"
            );
        }
        let padded = format!("{}=", auth());
        let short_auth = Base64UrlUnpadded::encode_string(&[9_u8; 15]);
        for bad_auth in [padded.as_str(), short_auth.as_str(), ""] {
            assert_eq!(
                store
                    .upsert_push_subscription("alice", endpoint, &p256dh(), bad_auth, 100)
                    .unwrap_err(),
                ServerError::Coded("push_key_invalid"),
                "{bad_auth}"
            );
        }
        assert_eq!(store.list_push_subscriptions().unwrap(), []);
    }

    #[test]
    fn identity_and_count_bounds_are_enforced() {
        let mut store = Store::in_memory().unwrap();
        for identity in ["", &"a".repeat(257), "alice\nbob"] {
            assert_eq!(
                store
                    .upsert_push_subscription(
                        identity,
                        "https://push.example.test/send/abc",
                        &p256dh(),
                        &auth(),
                        100,
                    )
                    .unwrap_err(),
                ServerError::Coded("push_identity_invalid")
            );
        }
        for index in 0..MAX_PUSH_SUBSCRIPTIONS {
            store
                .upsert_push_subscription(
                    "alice",
                    &format!("https://push.example.test/send/{index}"),
                    &p256dh(),
                    &auth(),
                    100,
                )
                .unwrap();
        }
        assert_eq!(
            store
                .upsert_push_subscription(
                    "alice",
                    "https://push.example.test/send/one-too-many",
                    &p256dh(),
                    &auth(),
                    100,
                )
                .unwrap_err(),
            ServerError::Coded("push_subscription_limit")
        );
        // Refreshing an existing endpoint still works at the cap.
        store
            .upsert_push_subscription(
                "alice",
                "https://push.example.test/send/0",
                &p256dh(),
                &auth(),
                200,
            )
            .unwrap();
    }
}
