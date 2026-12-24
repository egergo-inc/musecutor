//! Per-command dual-signed proof of possession.
//!
//! The proof binds one command request to the ephemeral hybrid session
//! key named by the capability token's `cnf` claim, and carries the
//! mandatory one-sentence purpose inside the signed payload.

use std::collections::HashSet;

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

const POP_DOMAIN: &[u8] = b"musecutor/pop/v1\0";
/// Maximum accepted proof age is chosen by the verifier; clock skew
/// allowance for proofs dated slightly in the future.
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;
/// Minimum nonce length in bytes.
pub const MIN_NONCE_LEN: usize = 16;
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
    /// Unpadded base64url random nonce, at least 16 bytes.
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
}

/// Replay cache interface. Implementations record a nonce only when
/// [`verify_pop`] calls this after both signatures verify.
pub trait NonceStore {
    /// Return `true` and record the nonce if it is new for this `jti`;
    /// return `false` if it was already recorded.
    fn check_and_record(&mut self, jti: &str, nonce: &[u8]) -> bool;
}

/// In-memory [`NonceStore`] for tests and verifiers with their own
/// durable store behind the trait. Executor and helper use the
/// file-backed store instead: in-memory alone forgets seen nonces
/// on restart inside the proof freshness window.
#[derive(Default)]
pub struct MemoryNonceStore {
    seen: HashSet<(String, Vec<u8>)>,
}

impl NonceStore for MemoryNonceStore {
    fn check_and_record(&mut self, jti: &str, nonce: &[u8]) -> bool {
        self.seen.insert((jti.to_owned(), nonce.to_vec()))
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
    if nonce.len() < MIN_NONCE_LEN {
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

/// Verify a proof: purpose and fields, freshness, both signatures, body
/// hash, and finally nonce replay. The nonce is recorded only after
/// every other check passes, so a forged proof cannot burn a nonce.
///
/// # Errors
///
/// Returns [`PopError`] describing the first failed check.
pub fn verify_pop(
    key: &SessionVerifyingKey,
    proof: &ProofOfPossession,
    body: &[u8],
    now: i64,
    max_age_secs: i64,
    nonce_store: &mut dyn NonceStore,
) -> Result<(), PopError> {
    let nonce = validate_payload(&proof.payload)?;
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

    if !nonce_store.check_and_record(&proof.payload.jti, &nonce) {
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
        sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            BODY,
            NOW,
            &[5; 16],
            "Check host-b uptime before deciding on a reboot.",
        )
        .unwrap()
    }

    #[test]
    fn round_trip_and_replay_rejection() {
        let key = session().verifying_key();
        let mut store = MemoryNonceStore::default();
        assert_eq!(
            verify_pop(&key, &proof(), BODY, NOW, 300, &mut store),
            Ok(())
        );
        assert_eq!(
            verify_pop(&key, &proof(), BODY, NOW, 300, &mut store),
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
            verify_pop(
                &session().verifying_key(),
                &tampered,
                BODY,
                NOW,
                300,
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
            verify_pop(&key, &proof(), b"other body", NOW, 300, &mut store),
            Err(PopError::Signature)
        );
        assert_eq!(
            verify_pop(&key, &proof(), BODY, NOW + 301, 300, &mut store),
            Err(PopError::Stale)
        );
        // Neither failure recorded the nonce.
        assert_eq!(
            verify_pop(&key, &proof(), BODY, NOW, 300, &mut store),
            Ok(())
        );
    }

    #[test]
    fn public_key_matches_thumbprint_inputs() {
        let public = session().verifying_key().public_key();
        assert_eq!(public.ed25519.len(), 32);
        assert_eq!(public.ml_dsa_65.len(), 1952);
    }
}
