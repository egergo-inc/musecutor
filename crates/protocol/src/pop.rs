//! Per-command dual-signed proof of possession.
//!
//! The proof binds one command request to the ephemeral hybrid session
//! key named by the capability token's `cnf` claim, and carries the
//! mandatory one-sentence purpose inside the signed payload.

use std::collections::HashMap;

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{
    Signature as EdSignature, Signer, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    Keypair, MlDsa65, Signature as MlSignature, SigningKey as MlSigningKey,
    VerifyingKey as MlVerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

use crate::types::HybridPublicKey;

pub use crate::types::MAX_CLOCK_SKEW_SECS;

const POP_DOMAIN: &[u8] = b"musecutor/pop/v1\0";
/// Maximum accepted proof age in seconds, applied by every verifier
/// (coordinator, executor, root helper). Kept short because executor
/// and helper nonce stores are memory-only by decision (#203): the
/// replay window after a restart is this age plus the skew allowance.
pub const MAX_PROOF_AGE_SECS: i64 = 60;
/// Minimum nonce length in bytes.
pub const MIN_NONCE_LEN: usize = 16;
/// Maximum nonce length in bytes. The client sends 16; the cap
/// keeps a session holder from recording arbitrarily large
/// nonces in verifier memory (#551).
pub const MAX_NONCE_LEN: usize = 32;
/// Hard cap on entries in a [`MemoryNonceStore`]. Pruning past
/// the freshness window bounds growth by rate; this bounds it
/// absolutely even inside one window (#551).
pub const MAX_MEMORY_NONCES: usize = 8192;
/// Maximum purpose length in characters.
pub const MAX_PURPOSE_CHARS: usize = 280;

/// Hybrid ephemeral session signing key.
pub struct SessionSigningKey {
    /// Ed25519 signing key.
    pub ed25519: EdSigningKey,
    /// ML-DSA-65 signing key.
    pub ml_dsa_65: MlSigningKey<MlDsa65>,
}

impl SessionSigningKey {
    /// Derive the matching verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> SessionVerifyingKey {
        SessionVerifyingKey {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa_65: self.ml_dsa_65.verifying_key(),
        }
    }
}

/// Hybrid ephemeral session verifying key.
pub struct SessionVerifyingKey {
    /// Ed25519 verifying key.
    pub ed25519: EdVerifyingKey,
    /// ML-DSA-65 verifying key.
    pub ml_dsa_65: MlVerifyingKey<MlDsa65>,
}

impl SessionVerifyingKey {
    /// Raw hybrid public key, for comparison with the token `cnf` claim.
    #[must_use]
    pub fn public_key(&self) -> HybridPublicKey {
        let ml_bytes = self.ml_dsa_65.encode();
        HybridPublicKey {
            ed25519: self.ed25519.to_bytes(),
            ml_dsa_65: Box::new(
                ml_bytes
                    .as_slice()
                    .try_into()
                    .unwrap_or([0; crate::types::ML_DSA_65_PUBLIC_KEY_LEN]),
            ),
        }
    }
}

/// The signed proof-of-possession payload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PopPayload {
    /// Capability-token identifier this proof belongs to.
    pub jti: String,
    /// HTTP method of the command request.
    pub method: String,
    /// Request path of the command request.
    pub path: String,
    /// Unpadded base64url SHA-384 of the exact request body.
    pub body_sha384: String,
    /// Issued-at time, seconds since the Unix epoch.
    pub iat: i64,
    /// Unpadded base64url random nonce, 16 to 32 bytes.
    pub nonce: String,
    /// Mandatory one-sentence purpose summary.
    pub purpose: String,
    /// Per-command elevation request: run as root. Only valid when
    /// the token scope grants sudo; verifiers reject elevation
    /// without it. Absent means false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub elevate: bool,
}

/// A dual-signed proof of possession.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProofOfPossession {
    /// Signed payload.
    pub payload: PopPayload,
    /// Unpadded base64url Ed25519 signature.
    pub ed25519_signature: String,
    /// Unpadded base64url ML-DSA-65 signature.
    pub ml_dsa_65_signature: String,
}

/// The context a verifier expects a proof to be bound to: the
/// session `jti`, HTTP method, and request path of the operation
/// being authorized. [`verify_pop`] requires it so no caller can
/// forget to pin the signed fields, and a proof minted for one
/// operation (session create, poll, upload batch) cannot be
/// presented for another (command dispatch) even when the body
/// shapes happen to parse alike.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedProof<'a> {
    /// Expected capability-token identifier.
    pub jti: &'a str,
    /// Expected HTTP method.
    pub method: &'a str,
    /// Expected request path.
    pub path: &'a str,
}

/// Why proof creation or verification failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PopError {
    /// Purpose is missing, empty, multi-line, or too long.
    Purpose,
    /// Payload fields are malformed.
    Malformed,
    /// Proof is stale or dated too far in the future.
    Stale,
    /// Nonce was already used for this `jti`.
    Replay,
    /// A signature does not verify.
    Signature,
    /// The signed `jti`, method, or path differs from the context
    /// the verifier expected: the proof was minted for a different
    /// operation.
    ContextMismatch,
}

/// Replay cache interface. Implementations record a nonce only when
/// [`verify_pop`] calls this after both signatures verify.
pub trait NonceStore {
    /// Return `true` and record the nonce if it is new for this `jti`;
    /// return `false` if it was already recorded (or, for a bounded
    /// store, if it is full: failing closed beats evicting a live
    /// entry and reopening its replay). `now` and `max_age_secs` are
    /// the verifier's freshness parameters, so the store can prune
    /// entries no verifier would still accept a proof for.
    fn check_and_record(&mut self, jti: &str, nonce: &[u8], now: i64, max_age_secs: i64) -> bool;
}

/// In-memory [`NonceStore`]: tests, and the executor and root
/// helper in production by decision (#203) — a restart forgets seen
/// nonces, bounded by the 60-second proof freshness window and the
/// coordinator's persistent store on the normal route. Entries are
/// timestamped and pruned once no proof carrying them can still be
/// fresh (`recorded_at < now - max_age - skew`, mirroring the
/// coordinator's SQLite prune), and the store refuses new entries
/// at [`MAX_MEMORY_NONCES`] instead of growing without bound in a
/// long-lived process (#551).
#[derive(Default)]
pub struct MemoryNonceStore {
    seen: HashMap<(String, Vec<u8>), i64>,
}

impl MemoryNonceStore {
    /// Number of recorded nonces currently retained.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no nonces are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

impl NonceStore for MemoryNonceStore {
    fn check_and_record(&mut self, jti: &str, nonce: &[u8], now: i64, max_age_secs: i64) -> bool {
        // A proof recorded at `t` carries `iat <= t + skew` and is
        // accepted while `iat >= now - max_age`, so it can still
        // replay until `now = t + max_age + skew`. Prune only
        // entries strictly older than that horizon.
        let horizon = now
            .saturating_sub(max_age_secs)
            .saturating_sub(MAX_CLOCK_SKEW_SECS);
        self.seen.retain(|_, recorded_at| *recorded_at >= horizon);
        let key = (jti.to_owned(), nonce.to_vec());
        if self.seen.contains_key(&key) {
            return false;
        }
        if self.seen.len() >= MAX_MEMORY_NONCES {
            return false;
        }
        self.seen.insert(key, now);
        true
    }
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, PopError> {
    Base64UrlUnpadded::decode_vec(text).map_err(|_| PopError::Malformed)
}

/// Validate the mandatory one-sentence purpose: non-empty after trimming,
/// single line, at most [`MAX_PURPOSE_CHARS`] characters.
///
/// # Errors
///
/// Returns [`PopError::Purpose`] when the purpose is unacceptable.
pub fn validate_purpose(purpose: &str) -> Result<(), PopError> {
    if purpose.trim().is_empty()
        || purpose.contains(['\n', '\r'])
        || purpose.chars().count() > MAX_PURPOSE_CHARS
    {
        return Err(PopError::Purpose);
    }
    Ok(())
}

fn validate_payload(payload: &PopPayload) -> Result<Vec<u8>, PopError> {
    validate_purpose(&payload.purpose)?;
    if payload.jti.is_empty() || payload.method.is_empty() || !payload.path.starts_with('/') {
        return Err(PopError::Malformed);
    }
    if unb64(&payload.body_sha384)?.len() != 48 {
        return Err(PopError::Malformed);
    }
    let nonce = unb64(&payload.nonce)?;
    if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&nonce.len()) {
        return Err(PopError::Malformed);
    }
    Ok(nonce)
}

fn signing_input(payload: &PopPayload) -> Result<Vec<u8>, PopError> {
    let json = serde_json::to_vec(payload).map_err(|_| PopError::Malformed)?;
    let mut input = POP_DOMAIN.to_vec();
    input.extend_from_slice(&json);
    Ok(input)
}

/// Create a dual-signed proof for one command request.
///
/// # Errors
///
/// Returns [`PopError`] if the purpose or fields are invalid, or signing
/// fails.
#[allow(clippy::too_many_arguments)]
pub fn sign_pop(
    key: &SessionSigningKey,
    jti: &str,
    method: &str,
    path: &str,
    body: &[u8],
    iat: i64,
    nonce: &[u8],
    purpose: &str,
) -> Result<ProofOfPossession, PopError> {
    sign_pop_elevated(key, jti, method, path, body, iat, nonce, purpose, false)
}

/// Create a dual-signed proof, optionally requesting per-command
/// elevation to root. Elevation is inside the signed payload, so it
/// cannot be added or removed in transit.
///
/// # Errors
///
/// Returns [`PopError`] if the purpose or fields are invalid, or signing
/// fails.
#[allow(clippy::too_many_arguments)]
pub fn sign_pop_elevated(
    key: &SessionSigningKey,
    jti: &str,
    method: &str,
    path: &str,
    body: &[u8],
    iat: i64,
    nonce: &[u8],
    purpose: &str,
    elevate: bool,
) -> Result<ProofOfPossession, PopError> {
    let payload = PopPayload {
        jti: jti.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        body_sha384: b64(&Sha384::digest(body)),
        iat,
        nonce: b64(nonce),
        purpose: purpose.to_owned(),
        elevate,
    };
    validate_payload(&payload)?;
    let input = signing_input(&payload)?;
    let ed_signature = key.ed25519.sign(&input);
    let ml_signature = key
        .ml_dsa_65
        .expanded_key()
        .sign_deterministic(&input, b"")
        .map_err(|_| PopError::Signature)?;
    Ok(ProofOfPossession {
        payload,
        ed25519_signature: b64(&ed_signature.to_bytes()),
        ml_dsa_65_signature: b64(ml_signature.encode().as_slice()),
    })
}

/// Verify a proof: purpose and fields, expected `jti`/method/path
/// context, freshness, both signatures, body hash, and finally
/// nonce replay. The nonce is recorded only after every other
/// check passes, so a forged or cross-context proof cannot burn
/// a nonce.
///
/// # Errors
///
/// Returns [`PopError`] describing the first failed check.
pub fn verify_pop(
    key: &SessionVerifyingKey,
    proof: &ProofOfPossession,
    expected: &ExpectedProof<'_>,
    body: &[u8],
    now: i64,
    max_age_secs: i64,
    nonce_store: &mut dyn NonceStore,
) -> Result<(), PopError> {
    let nonce = validate_payload(&proof.payload)?;
    if proof.payload.jti != expected.jti
        || proof.payload.method != expected.method
        || proof.payload.path != expected.path
    {
        return Err(PopError::ContextMismatch);
    }
    if proof.payload.iat < now - max_age_secs || proof.payload.iat > now + MAX_CLOCK_SKEW_SECS {
        return Err(PopError::Stale);
    }
    if unb64(&proof.payload.body_sha384)? != Sha384::digest(body).as_slice() {
        return Err(PopError::Signature);
    }

    let input = signing_input(&proof.payload)?;
    // Both halves are always evaluated, even when the first fails, so
    // response timing does not reveal which signature was wrong.
    let ed_ok = unb64(&proof.ed25519_signature)
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .is_some_and(|bytes| {
            key.ed25519
                .verify_strict(&input, &EdSignature::from_bytes(&bytes))
                .is_ok()
        });
    let ml_ok = unb64(&proof.ml_dsa_65_signature)
        .ok()
        .and_then(|bytes| MlSignature::<MlDsa65>::try_from(bytes.as_slice()).ok())
        .is_some_and(|signature| key.ml_dsa_65.verify_with_context(&input, b"", &signature));
    if !(ed_ok & ml_ok) {
        return Err(PopError::Signature);
    }

    if !nonce_store.check_and_record(&proof.payload.jti, &nonce, now, max_age_secs) {
        return Err(PopError::Replay);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ml_dsa::Seed;

    use super::*;

    const NOW: i64 = 1_700_000_000;
    const BODY: &[u8] = b"{\"command\":\"uptime\"}";

    fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([4; 32])),
        }
    }

    fn proof() -> ProofOfPossession {
        proof_at(NOW, &[5; 16])
    }

    fn proof_at(iat: i64, nonce: &[u8]) -> ProofOfPossession {
        sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            BODY,
            iat,
            nonce,
            "Check host-b uptime before deciding on a reboot.",
        )
        .unwrap()
    }

    /// Verify expecting the context the proof itself names; the
    /// context-pinning test calls `verify_pop` directly with a
    /// deliberately different expectation.
    fn verify(
        key: &SessionVerifyingKey,
        proof: &ProofOfPossession,
        body: &[u8],
        now: i64,
        max_age_secs: i64,
        nonce_store: &mut dyn NonceStore,
    ) -> Result<(), PopError> {
        verify_pop(
            key,
            proof,
            &ExpectedProof {
                jti: &proof.payload.jti,
                method: &proof.payload.method,
                path: &proof.payload.path,
            },
            body,
            now,
            max_age_secs,
            nonce_store,
        )
    }

    fn other_session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[13; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([14; 32])),
        }
    }

    #[test]
    fn round_trip_and_replay_rejection() {
        let key = session().verifying_key();
        let mut store = MemoryNonceStore::default();
        assert_eq!(
            verify(&key, &proof(), BODY, NOW, MAX_PROOF_AGE_SECS, &mut store),
            Ok(())
        );
        assert_eq!(
            verify(&key, &proof(), BODY, NOW, MAX_PROOF_AGE_SECS, &mut store),
            Err(PopError::Replay)
        );
    }

    #[test]
    fn purpose_is_mandatory() {
        for purpose in ["", "   ", "two\nlines"] {
            assert_eq!(
                sign_pop(
                    &session(),
                    "jti-1",
                    "POST",
                    "/v1/commands",
                    BODY,
                    NOW,
                    &[5; 16],
                    purpose,
                ),
                Err(PopError::Purpose)
            );
        }
        let mut tampered = proof();
        tampered.payload.purpose = "A different purpose entirely.".to_owned();
        let mut store = MemoryNonceStore::default();
        assert_eq!(
            verify(
                &session().verifying_key(),
                &tampered,
                BODY,
                NOW,
                MAX_PROOF_AGE_SECS,
                &mut store,
            ),
            Err(PopError::Signature)
        );
    }

    #[test]
    fn tampered_body_and_stale_proof_fail() {
        let key = session().verifying_key();
        let mut store = MemoryNonceStore::default();
        assert_eq!(
            verify(
                &key,
                &proof(),
                b"other body",
                NOW,
                MAX_PROOF_AGE_SECS,
                &mut store
            ),
            Err(PopError::Signature)
        );
        assert_eq!(
            verify(
                &key,
                &proof(),
                BODY,
                NOW + MAX_PROOF_AGE_SECS + 1,
                MAX_PROOF_AGE_SECS,
                &mut store
            ),
            Err(PopError::Stale)
        );
        // Neither failure recorded the nonce.
        assert_eq!(
            verify(&key, &proof(), BODY, NOW, MAX_PROOF_AGE_SECS, &mut store),
            Ok(())
        );
    }

    #[test]
    fn purpose_rejected_at_verification() {
        let key = session().verifying_key();
        // Signing refuses an over-long purpose; exactly the cap is fine.
        let at_cap = "x".repeat(MAX_PURPOSE_CHARS);
        let signed = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            BODY,
            NOW,
            &[6; 16],
            &at_cap,
        )
        .unwrap();
        assert_eq!(
            verify(
                &key,
                &signed,
                BODY,
                NOW,
                300,
                &mut MemoryNonceStore::default()
            ),
            Ok(())
        );
        assert_eq!(
            sign_pop(
                &session(),
                "jti-1",
                "POST",
                "/v1/commands",
                BODY,
                NOW,
                &[6; 16],
                &"x".repeat(MAX_PURPOSE_CHARS + 1),
            ),
            Err(PopError::Purpose)
        );
        // A proof carrying an unacceptable purpose is refused at
        // verification even before its (now invalid) signatures.
        for purpose in [
            String::new(),
            "   ".to_owned(),
            "two\nlines".to_owned(),
            "two\rlines".to_owned(),
            "x".repeat(MAX_PURPOSE_CHARS + 1),
        ] {
            let mut tampered = proof();
            tampered.payload.purpose = purpose;
            assert_eq!(
                verify(
                    &key,
                    &tampered,
                    BODY,
                    NOW,
                    300,
                    &mut MemoryNonceStore::default(),
                ),
                Err(PopError::Purpose)
            );
        }
        // A payload with no purpose field at all does not deserialize.
        let mut value = serde_json::to_value(proof()).unwrap();
        value["payload"].as_object_mut().unwrap().remove("purpose");
        assert!(serde_json::from_value::<ProofOfPossession>(value).is_err());
    }

    #[test]
    fn freshness_window_edges_are_inclusive() {
        let key = session().verifying_key();
        // Exactly max-age old and exactly the skew allowance ahead pass.
        for (iat, nonce) in [(NOW - 300, [7; 16]), (NOW + MAX_CLOCK_SKEW_SECS, [8; 16])] {
            assert_eq!(
                verify(
                    &key,
                    &proof_at(iat, &nonce),
                    BODY,
                    NOW,
                    300,
                    &mut MemoryNonceStore::default(),
                ),
                Ok(())
            );
        }
        // One second beyond either edge is stale, and the refusal
        // does not burn the nonce: the same proof passes in-window.
        for iat in [NOW - 301, NOW + MAX_CLOCK_SKEW_SECS + 1] {
            let proof = proof_at(iat, &[9; 16]);
            let mut store = MemoryNonceStore::default();
            assert_eq!(
                verify(&key, &proof, BODY, NOW, 300, &mut store),
                Err(PopError::Stale)
            );
            assert_eq!(verify(&key, &proof, BODY, iat, 300, &mut store), Ok(()));
        }
    }

    #[test]
    fn signed_fields_cannot_be_tampered() {
        let key = session().verifying_key();
        let other_body = b"{\"command\":\"reboot\"}";
        // Rebinding the hash to another body breaks the signatures,
        // even when the presented body matches the tampered hash.
        let mut rebound = proof();
        rebound.payload.body_sha384 = b64(&Sha384::digest(other_body));
        assert_eq!(
            verify(
                &key,
                &rebound,
                other_body,
                NOW,
                300,
                &mut MemoryNonceStore::default(),
            ),
            Err(PopError::Signature)
        );
        // Method, path, jti, and the elevate flag are inside both
        // signatures: flipping any of them is a signature failure.
        let mut tampered = proof();
        tampered.payload.method = "GET".to_owned();
        let mut tampered_path = proof();
        tampered_path.payload.path = "/v1/other".to_owned();
        let mut tampered_jti = proof();
        tampered_jti.payload.jti = "jti-2".to_owned();
        let mut elevated_in_transit = proof();
        elevated_in_transit.payload.elevate = true;
        let mut de_elevated = sign_pop_elevated(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            BODY,
            NOW,
            &[5; 16],
            "Restart the service.",
            true,
        )
        .unwrap();
        de_elevated.payload.elevate = false;
        for proof in [
            tampered,
            tampered_path,
            tampered_jti,
            elevated_in_transit,
            de_elevated,
        ] {
            assert_eq!(
                verify(
                    &key,
                    &proof,
                    BODY,
                    NOW,
                    300,
                    &mut MemoryNonceStore::default(),
                ),
                Err(PopError::Signature)
            );
        }
    }

    #[test]
    fn wrong_session_key_halves_are_rejected() {
        let correct = session().verifying_key();
        let other = other_session().verifying_key();
        let wrong_keys = [
            SessionVerifyingKey {
                ed25519: other.ed25519,
                ml_dsa_65: session().verifying_key().ml_dsa_65,
            },
            SessionVerifyingKey {
                ed25519: correct.ed25519,
                ml_dsa_65: other.ml_dsa_65,
            },
            other_session().verifying_key(),
        ];
        // Either half wrong (or both) fails: the rule is AND.
        let mut store = MemoryNonceStore::default();
        for key in &wrong_keys {
            assert_eq!(
                verify(key, &proof(), BODY, NOW, 300, &mut store),
                Err(PopError::Signature)
            );
        }
        // Forged-key attempts did not burn the nonce.
        assert_eq!(
            verify(&correct, &proof(), BODY, NOW, 300, &mut store),
            Ok(())
        );
    }

    #[test]
    fn malformed_signature_encodings_on_either_half_are_rejected() {
        // Mirrors the JWS verifier negatives (#205): every malformed
        // encoding on either half collapses to the same signature
        // error, so the response does not reveal which half failed.
        let key = session().verifying_key();
        let mut store = MemoryNonceStore::default();
        for half in [0, 1] {
            let original = if half == 0 {
                proof().ed25519_signature
            } else {
                proof().ml_dsa_65_signature
            };
            let mut truncated = unb64(&original).unwrap();
            truncated.pop();
            let mut extended = unb64(&original).unwrap();
            extended.push(0);
            for signature in [
                String::new(),
                "!!!".to_owned(),
                format!("{original}="),
                b64(&truncated),
                b64(&extended),
            ] {
                let mut tampered = proof();
                if half == 0 {
                    tampered.ed25519_signature = signature;
                } else {
                    tampered.ml_dsa_65_signature = signature;
                }
                assert_eq!(
                    verify(&key, &tampered, BODY, NOW, 300, &mut store),
                    Err(PopError::Signature),
                    "half={half}"
                );
            }
        }
        // None of the refused attempts burned the nonce.
        assert_eq!(verify(&key, &proof(), BODY, NOW, 300, &mut store), Ok(()));
    }

    #[test]
    fn swapped_and_transplanted_signature_halves_are_rejected() {
        let key = session().verifying_key();
        // Halves swapped between the two fields.
        let mut swapped = proof();
        std::mem::swap(
            &mut swapped.ed25519_signature,
            &mut swapped.ml_dsa_65_signature,
        );
        assert_eq!(
            verify(
                &key,
                &swapped,
                BODY,
                NOW,
                300,
                &mut MemoryNonceStore::default()
            ),
            Err(PopError::Signature)
        );
        // One half transplanted from a proof over the identical
        // payload signed by a different session key: neither half
        // alone is sufficient, the combination rule is AND.
        let foreign = sign_pop(
            &other_session(),
            "jti-1",
            "POST",
            "/v1/commands",
            BODY,
            NOW,
            &[5; 16],
            "Check host-b uptime before deciding on a reboot.",
        )
        .unwrap();
        let mut ed_transplanted = proof();
        ed_transplanted.ed25519_signature = foreign.ed25519_signature;
        let mut ml_transplanted = proof();
        ml_transplanted.ml_dsa_65_signature = foreign.ml_dsa_65_signature;
        for tampered in [ed_transplanted, ml_transplanted] {
            assert_eq!(
                verify(
                    &key,
                    &tampered,
                    BODY,
                    NOW,
                    300,
                    &mut MemoryNonceStore::default()
                ),
                Err(PopError::Signature)
            );
        }
    }

    #[test]
    fn nonce_replay_is_scoped_to_jti() {
        let key = session().verifying_key();
        let mut store = MemoryNonceStore::default();
        assert_eq!(verify(&key, &proof(), BODY, NOW, 300, &mut store), Ok(()));
        // A different, validly signed proof reusing the nonce under
        // the same jti is still a replay.
        let reused = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            b"other body",
            NOW,
            &[5; 16],
            "A second command reusing the nonce.",
        )
        .unwrap();
        assert_eq!(
            verify(&key, &reused, b"other body", NOW, 300, &mut store),
            Err(PopError::Replay)
        );
        // The same nonce under a different jti is a different
        // session's proof, not a replay of this one.
        let other_jti = sign_pop(
            &session(),
            "jti-2",
            "POST",
            "/v1/commands",
            BODY,
            NOW,
            &[5; 16],
            "Check host-b uptime before deciding on a reboot.",
        )
        .unwrap();
        assert_eq!(verify(&key, &other_jti, BODY, NOW, 300, &mut store), Ok(()));
    }

    #[test]
    fn proof_for_another_context_is_rejected() {
        // A validly signed proof minted for session create or an
        // upload batch must not verify as a command proof, even
        // over the same body: the signed method/path binding is
        // enforced by the verifier, not by body shapes failing to
        // parse. Wrong jti and wrong method reject the same way,
        // and none of the refusals burns the nonce.
        let key = session().verifying_key();
        let command = ExpectedProof {
            jti: "jti-1",
            method: "POST",
            path: "/v1/commands",
        };
        let mut store = MemoryNonceStore::default();
        for path in ["/v1/session-requests", "/v1/transfers/t-1/chunks"] {
            let foreign = sign_pop(
                &session(),
                "jti-1",
                "POST",
                path,
                BODY,
                NOW,
                &[5; 16],
                "Check host-b uptime before deciding on a reboot.",
            )
            .unwrap();
            assert_eq!(
                verify_pop(&key, &foreign, &command, BODY, NOW, 300, &mut store),
                Err(PopError::ContextMismatch),
                "path={path}"
            );
        }
        for expected in [
            ExpectedProof {
                jti: "jti-2",
                ..command
            },
            ExpectedProof {
                method: "GET",
                ..command
            },
        ] {
            assert_eq!(
                verify_pop(&key, &proof(), &expected, BODY, NOW, 300, &mut store),
                Err(PopError::ContextMismatch)
            );
        }
        // The genuine command proof still verifies: no refusal
        // above recorded its nonce.
        assert_eq!(
            verify_pop(&key, &proof(), &command, BODY, NOW, 300, &mut store),
            Ok(())
        );
    }

    #[test]
    fn public_key_matches_thumbprint_inputs() {
        let public = session().verifying_key().public_key();
        assert_eq!(public.ed25519.len(), 32);
        assert_eq!(public.ml_dsa_65.len(), 1952);
    }

    #[test]
    fn oversized_nonce_refused_at_sign_and_verify() {
        // At the cap is fine; one byte over refuses to sign, and a
        // proof tampered to carry an oversized nonce refuses at
        // verification before any signature or store work (#551).
        let at_cap = proof_at(NOW, &[5; MAX_NONCE_LEN]);
        let mut store = MemoryNonceStore::default();
        assert_eq!(
            verify(
                &session().verifying_key(),
                &at_cap,
                BODY,
                NOW,
                MAX_PROOF_AGE_SECS,
                &mut store
            ),
            Ok(())
        );
        assert_eq!(
            sign_pop(
                &session(),
                "jti-1",
                "POST",
                "/v1/commands",
                BODY,
                NOW,
                &[5; MAX_NONCE_LEN + 1],
                "Check host-b uptime before deciding on a reboot.",
            ),
            Err(PopError::Malformed)
        );
        let mut oversized = proof();
        oversized.payload.nonce = b64(&[5; 4096]);
        assert_eq!(
            verify(
                &session().verifying_key(),
                &oversized,
                BODY,
                NOW,
                MAX_PROOF_AGE_SECS,
                &mut store
            ),
            Err(PopError::Malformed)
        );
        assert_eq!(store.len(), 1, "oversized nonce was not recorded");
    }

    #[test]
    fn memory_nonce_store_prunes_past_freshness_window() {
        let mut store = MemoryNonceStore::default();
        assert!(store.check_and_record("jti-1", &[5; 16], NOW, MAX_PROOF_AGE_SECS));
        // Replay refused for the whole window a proof recorded now
        // could still be fresh: max age plus the skew allowance.
        let horizon = NOW + MAX_PROOF_AGE_SECS + MAX_CLOCK_SKEW_SECS;
        assert!(!store.check_and_record("jti-1", &[5; 16], horizon, MAX_PROOF_AGE_SECS));
        assert_eq!(store.len(), 1);
        // One second past the horizon the entry prunes: the proof
        // is stale by then, so recording again guards nothing.
        assert!(store.check_and_record("jti-1", &[5; 16], horizon + 1, MAX_PROOF_AGE_SECS));
        assert_eq!(store.len(), 1);
        // Pruning also drops other stale entries on the same call,
        // so a long-lived store does not accumulate (#551).
        assert!(store.check_and_record("jti-2", &[6; 16], horizon + 1, MAX_PROOF_AGE_SECS));
        assert_eq!(store.len(), 2);
        let later = horizon + 2 + MAX_PROOF_AGE_SECS + MAX_CLOCK_SKEW_SECS;
        assert!(store.check_and_record("jti-3", &[7; 16], later, MAX_PROOF_AGE_SECS));
        assert_eq!(
            store.len(),
            1,
            "stale entries pruned, only the new one kept"
        );
    }

    #[test]
    fn memory_nonce_store_refuses_at_hard_cap() {
        let mut store = MemoryNonceStore::default();
        for i in 0..MAX_MEMORY_NONCES {
            let mut nonce = [0_u8; 16];
            nonce[..8].copy_from_slice(&u64::try_from(i).unwrap().to_le_bytes());
            assert!(store.check_and_record("jti-1", &nonce, NOW, MAX_PROOF_AGE_SECS));
        }
        assert_eq!(store.len(), MAX_MEMORY_NONCES);
        // A fresh nonce at the cap fails closed instead of evicting
        // a live entry and reopening its replay.
        assert!(!store.check_and_record("jti-1", &[9; 16], NOW, MAX_PROOF_AGE_SECS));
        assert_eq!(store.len(), MAX_MEMORY_NONCES);
        // After the window passes, pruning frees the store again.
        let later = NOW + MAX_PROOF_AGE_SECS + MAX_CLOCK_SKEW_SECS + 1;
        assert!(store.check_and_record("jti-1", &[9; 16], later, MAX_PROOF_AGE_SECS));
        assert_eq!(store.len(), 1);
    }
}
