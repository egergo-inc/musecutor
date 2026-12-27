//! Web-push sending (#675, split from #654): RFC 8291 payload
//! encryption, RFC 8292 VAPID authentication, and delivery to
//! every stored subscription when a session request becomes
//! pending, plus a resolve push when it is approved, denied,
//! or expires (#771) so the service worker can close the
//! pending notification even with no tab open.
//!
//! The payloads are minimal — the pending payload carries
//! machine, user, sudo flag, and request identifier, the
//! resolve payload only the request identifier and a resolved
//! marker. Purpose text is not included, since the payload
//! transits a third-party push service, and is fetched on
//! open. Send failures never block request creation,
//! approval, denial, or expiry; subscriptions the push
//! service reports gone (404/410) are pruned on both paths.

use std::time::Duration;

use aes_gcm::aead::{Aead as _, KeyInit as _};
use base64ct::{Base64UrlUnpadded, Encoding as _};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use sha2::Sha256;

use crate::push_subscriptions::{PushSubscription, VapidKey};
use crate::{ServerError, StoredRequest};

/// Push TTL in seconds: bounded by the five-minute pending
/// lifetime, so a stale notification is not delivered after
/// the request it announces has expired.
pub const PUSH_TTL_SECS: i64 = crate::PENDING_EXPIRY_SECS;
/// Resolve-push TTL in seconds (#771): closing a stale
/// notification is only useful promptly, so a resolve push
/// the push service cannot deliver within a minute is
/// discarded instead of lingering in its queue.
pub const RESOLVED_PUSH_TTL_SECS: i64 = 60;
/// VAPID JWT lifetime in seconds, inside the RFC 8292
/// 24-hour maximum.
const VAPID_EXPIRY_SECS: i64 = 12 * 60 * 60;
/// Total budget for one push-service POST, matching the
/// webhook notifier's bound.
const PUSH_TIMEOUT: Duration = Duration::from_secs(10);
/// RFC 8188 record size carried in the encryption header;
/// the payload is far below one record.
const RECORD_SIZE: u32 = 4096;

/// Encrypt `plaintext` for one subscription per RFC 8291
/// (`aes128gcm` content encoding, RFC 8188), with a fresh
/// ephemeral keypair and salt per message.
///
/// # Errors
///
/// Returns [`ServerError::Malformed`] when the subscription
/// keys do not decode to a valid P-256 point and auth secret,
/// and [`ServerError::Store`] when randomness or encryption
/// fails.
pub fn encrypt_payload(
    subscription: &PushSubscription,
    plaintext: &[u8],
) -> Result<Vec<u8>, ServerError> {
    let ua_public =
        Base64UrlUnpadded::decode_vec(&subscription.p256dh).map_err(|_| ServerError::Malformed)?;
    let auth_secret =
        Base64UrlUnpadded::decode_vec(&subscription.auth).map_err(|_| ServerError::Malformed)?;
    let ua_key =
        p256::PublicKey::from_sec1_bytes(&ua_public).map_err(|_| ServerError::Malformed)?;

    let mut ephemeral_bytes = [0_u8; 32];
    let ephemeral = loop {
        getrandom::fill(&mut ephemeral_bytes).map_err(|_| ServerError::Store)?;
        if let Ok(secret) = p256::SecretKey::from_slice(&ephemeral_bytes) {
            break secret;
        }
    };
    let mut salt = [0_u8; 16];
    getrandom::fill(&mut salt).map_err(|_| ServerError::Store)?;
    encrypt_with(&ua_key, &auth_secret, &ephemeral, &salt, plaintext)
}

/// Deterministic core of [`encrypt_payload`], split out so
/// the RFC 8291 Appendix A test vector can pin every byte.
fn encrypt_with(
    ua_key: &p256::PublicKey,
    auth_secret: &[u8],
    ephemeral: &p256::SecretKey,
    salt: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, ServerError> {
    let as_public = ephemeral.public_key().to_sec1_point(false);
    let ua_public = ua_key.to_sec1_point(false);
    let shared = p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), ua_key.as_affine());

    // RFC 8291 section 3.3: combine the ECDH secret with the
    // auth secret into the input keying material.
    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(ua_public.as_bytes());
    key_info.extend_from_slice(as_public.as_bytes());
    let mut ikm = [0_u8; 32];
    Hkdf::<Sha256>::new(Some(auth_secret), shared.raw_secret_bytes().as_slice())
        .expand(&key_info, &mut ikm)
        .map_err(|_| ServerError::Store)?;

    // RFC 8188 section 2.3: derive the content encryption key
    // and nonce from the salt and IKM.
    let hkdf = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0_u8; 16];
    hkdf.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .map_err(|_| ServerError::Store)?;
    let mut nonce = [0_u8; 12];
    hkdf.expand(b"Content-Encoding: nonce\0", &mut nonce)
        .map_err(|_| ServerError::Store)?;

    // Single record: plaintext plus the 0x02 last-record
    // padding delimiter, AES-128-GCM sealed.
    let mut record = Vec::with_capacity(plaintext.len() + 1);
    record.extend_from_slice(plaintext);
    record.push(0x02);
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(&cek).map_err(|_| ServerError::Store)?;
    let ciphertext = cipher
        .encrypt(aes_gcm::Nonce::from_slice(&nonce), record.as_slice())
        .map_err(|_| ServerError::Store)?;

    let mut body = Vec::with_capacity(86 + ciphertext.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(65);
    body.extend_from_slice(as_public.as_bytes());
    body.extend_from_slice(&ciphertext);
    Ok(body)
}

/// Origin (`scheme://host[:port]`) of a push endpoint, the
/// VAPID JWT audience.
fn endpoint_origin(endpoint: &str) -> Option<String> {
    let rest = endpoint.strip_prefix("https://")?;
    let authority = rest.split(['/', '?']).next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!("https://{authority}"))
}

/// RFC 8292 VAPID JWT for one endpoint: ES256 over
/// `aud`/`exp`/`sub`, the signature in raw `r || s` form.
fn vapid_jwt(vapid: &VapidKey, endpoint: &str, now: i64) -> Result<String, ServerError> {
    use p256::ecdsa::signature::Signer as _;

    let audience = endpoint_origin(endpoint).ok_or(ServerError::Malformed)?;
    let header = Base64UrlUnpadded::encode_string(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = serde_json::json!({
        "aud": audience,
        "exp": now + VAPID_EXPIRY_SECS,
        "sub": vapid.subject(),
    });
    let claims = Base64UrlUnpadded::encode_string(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{claims}");
    let signature: p256::ecdsa::Signature = vapid.signing_key().sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        Base64UrlUnpadded::encode_string(&signature.to_bytes())
    ))
}

/// Outcome of one push-service POST.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PushOutcome {
    /// Push service accepted the message.
    Delivered,
    /// Push service reported the subscription gone (404/410);
    /// the caller prunes it.
    Gone,
    /// Any other failure; the subscription is kept.
    Failed,
}

/// Send one encrypted payload to one subscription with the
/// given push-service `TTL` in seconds. Urgency is `high` on
/// both paths: the pending push must wake the device to
/// announce the request, the resolve push to close its
/// notification before it is acted on stale. Never logs the
/// endpoint, which is a capability URL.
#[must_use]
pub fn send_one(
    vapid: &VapidKey,
    subscription: &PushSubscription,
    payload: &[u8],
    ttl_secs: i64,
    now: i64,
) -> PushOutcome {
    let (Ok(body), Ok(jwt)) = (
        encrypt_payload(subscription, payload),
        vapid_jwt(vapid, &subscription.endpoint, now),
    ) else {
        return PushOutcome::Failed;
    };
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(PUSH_TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .new_agent();
    let response = agent
        .post(&subscription.endpoint)
        .header("TTL", ttl_secs.to_string())
        .header("Urgency", "high")
        .header("Content-Encoding", "aes128gcm")
        .header("Content-Type", "application/octet-stream")
        .header(
            "Authorization",
            format!("vapid t={jwt}, k={}", vapid.public_key_base64url()),
        )
        .send(&body);
    match response {
        Ok(response) if (200..300).contains(&response.status().as_u16()) => PushOutcome::Delivered,
        Ok(response) if matches!(response.status().as_u16(), 404 | 410) => PushOutcome::Gone,
        Ok(response) => {
            eprintln!(
                "web-push send failed: push service status {}",
                response.status()
            );
            PushOutcome::Failed
        }
        Err(err) => {
            eprintln!("web-push send failed: {err}");
            PushOutcome::Failed
        }
    }
}

/// Minimal pending-request payload: no purpose text, which
/// would transit a third-party push service.
#[must_use]
pub fn pending_payload(request: &StoredRequest) -> Vec<u8> {
    serde_json::json!({
        "request_id": request.request_id,
        "machine": request.machine,
        "user": request.user,
        "sudo": request.sudo,
    })
    .to_string()
    .into_bytes()
}

/// Minimal resolve payload (#771): only the request
/// identifier and a resolved marker, so the service worker
/// closes the notification with the matching
/// `musecutor-request-{id}` tag and shows nothing new. No
/// machine, user, sudo flag, or purpose text: the close
/// needs none of them.
#[must_use]
pub fn resolved_payload(request_id: &str) -> Vec<u8> {
    serde_json::json!({
        "request_id": request_id,
        "resolved": true,
    })
    .to_string()
    .into_bytes()
}

/// Deliver one payload to every subscription through `send`,
/// pruning each subscription the push service reports gone
/// (404/410) through `prune`; other failures keep the
/// subscription. Shared by the pending and resolve paths so
/// pruning cannot drift between them. The sender is injected
/// so tests can prove the pruning without a push service.
pub fn deliver(
    subscriptions: &[PushSubscription],
    mut send: impl FnMut(&PushSubscription) -> PushOutcome,
    mut prune: impl FnMut(&str),
) {
    for subscription in subscriptions {
        if send(subscription) == PushOutcome::Gone {
            prune(&subscription.endpoint);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(text: &str) -> Vec<u8> {
        Base64UrlUnpadded::decode_vec(text).unwrap()
    }

    #[test]
    fn rfc8291_appendix_a_vector_matches() {
        // RFC 8291 Appendix A inputs and Section 5 result.
        let ua_public = b64(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        );
        let ua_key = p256::PublicKey::from_sec1_bytes(&ua_public).unwrap();
        let ephemeral =
            p256::SecretKey::from_slice(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
                .unwrap();
        let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = encrypt_with(
            &ua_key,
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            &ephemeral,
            &salt,
            b"When I grow up, I want to be a watermelon",
        )
        .unwrap();
        assert_eq!(body.len(), 144);
        // Header: salt, record size 4096, key length 65, the
        // application server public key.
        assert_eq!(&body[..16], salt.as_slice());
        assert_eq!(&body[16..20], &4096_u32.to_be_bytes());
        assert_eq!(body[20], 65);
        assert_eq!(
            &body[21..86],
            b64("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
                .as_slice()
        );
        // Ciphertext from Appendix A.
        assert_eq!(
            Base64UrlUnpadded::encode_string(&body[86..]),
            "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"
        );
    }

    #[test]
    fn vapid_jwt_is_es256_with_audience_expiry_subject() {
        use p256::ecdsa::signature::Verifier as _;

        let vapid = VapidKey::from_private_bytes(&[7_u8; 32], "mailto:ops@example.test").unwrap();
        let jwt = vapid_jwt(&vapid, "https://push.example.test:8443/send/abc", 1_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: serde_json::Value = serde_json::from_slice(&b64(parts[0])).unwrap();
        assert_eq!(header, serde_json::json!({"typ": "JWT", "alg": "ES256"}));
        let claims: serde_json::Value = serde_json::from_slice(&b64(parts[1])).unwrap();
        assert_eq!(claims["aud"], "https://push.example.test:8443");
        assert_eq!(claims["exp"], 1_000 + VAPID_EXPIRY_SECS);
        assert_eq!(claims["sub"], "mailto:ops@example.test");
        let signature = p256::ecdsa::Signature::from_slice(&b64(parts[2])).unwrap();
        vapid
            .signing_key()
            .verifying_key()
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
            .unwrap();
    }

    #[test]
    fn payload_carries_no_purpose() {
        let request = StoredRequest {
            request_id: "req-1".to_owned(),
            machine: "host-a".to_owned(),
            user: "alice".to_owned(),
            sudo: true,
            ttl_secs: 3600,
            purpose: "secret purpose text".to_owned(),
            ed25519_public_key: Vec::new(),
            ml_dsa_65_public_key: Vec::new(),
            status: crate::RequestStatus::Pending,
            created_at: 0,
            expires_at: 300,
            requestor_ip: None,
            peer_ip: None,
            discord_message_id: None,
        };
        let payload = String::from_utf8(pending_payload(&request)).unwrap();
        assert!(!payload.contains("secret purpose"), "{payload}");
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(parsed["request_id"], "req-1");
        assert_eq!(parsed["sudo"], true);
    }

    #[test]
    fn resolved_payload_carries_only_id_and_marker() {
        let payload = String::from_utf8(resolved_payload("req-1")).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        // Exactly the identifier and the resolved marker: no
        // purpose text, machine, user, or sudo flag.
        assert_eq!(
            parsed,
            serde_json::json!({"request_id": "req-1", "resolved": true})
        );
        // A stale resolve push must not linger in the push
        // service queue past its prompt-close usefulness:
        // one minute, well inside the pending lifetime.
        assert_eq!(RESOLVED_PUSH_TTL_SECS, 60);
    }

    #[test]
    fn deliver_prunes_only_gone_subscriptions() {
        let subscription = |endpoint: &str| PushSubscription {
            identity: "approver".to_owned(),
            endpoint: endpoint.to_owned(),
            p256dh: String::new(),
            auth: String::new(),
            created_at: 0,
            last_seen_at: 0,
        };
        let subscriptions = [
            subscription("https://push.example.test/gone"),
            subscription("https://push.example.test/ok"),
            subscription("https://push.example.test/flaky"),
        ];
        // The resolve path runs through this same delivery:
        // a 404/410 there prunes exactly like the pending path.
        let payload = String::from_utf8(resolved_payload("req-1")).unwrap();
        assert!(payload.contains("\"resolved\":true"), "{payload}");
        let mut pruned = Vec::new();
        deliver(
            &subscriptions,
            |subscription| match subscription.endpoint.rsplit('/').next() {
                Some("gone") => PushOutcome::Gone,
                Some("ok") => PushOutcome::Delivered,
                _ => PushOutcome::Failed,
            },
            |endpoint| pruned.push(endpoint.to_owned()),
        );
        assert_eq!(pruned, ["https://push.example.test/gone"]);
    }
}
