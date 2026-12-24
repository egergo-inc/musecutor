//! Agent-VM client core: ephemeral session keys, session-request and
//! poll proof construction.
//!
//! Credential acquisition is the caller's problem; this crate sends
//! the bearer value it is given and never learns where it came from.

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::SigningKey as EdSigningKey;
use ml_dsa::{MlDsa65, Seed, SigningKey as MlSigningKey};
use musecutor_protocol::pop::{ProofOfPossession, SessionSigningKey, sign_pop};
use serde::Serialize;

/// Why client construction failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientError {
    /// Random generation failed.
    Random,
    /// Purpose or field validation failed.
    Invalid,
    /// Serialization failed.
    Serialize,
}

/// One ephemeral session: hybrid keypair plus request identifier.
/// Private keys live only in this process and die with it.
pub struct Session {
    /// Client-chosen unique request identifier; also the proof `jti`
    /// for create and poll.
    pub request_id: String,
    /// Ephemeral hybrid signing key.
    pub signing_key: SessionSigningKey,
    ed_seed: [u8; 32],
    ml_seed: [u8; 32],
}

impl Session {
    /// Generate a fresh ephemeral hybrid session keypair.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Random`] if the OS RNG fails.
    pub fn generate() -> Result<Self, ClientError> {
        let mut ed_seed = [0_u8; 32];
        let mut ml_seed = [0_u8; 32];
        let mut request_id = [0_u8; 16];
        getrandom::fill(&mut ed_seed).map_err(|_| ClientError::Random)?;
        getrandom::fill(&mut ml_seed).map_err(|_| ClientError::Random)?;
        getrandom::fill(&mut request_id).map_err(|_| ClientError::Random)?;
        Ok(Self {
            request_id: Base64UrlUnpadded::encode_string(&request_id),
            signing_key: SessionSigningKey {
                ed25519: EdSigningKey::from_bytes(&ed_seed),
                ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from(ml_seed)),
            },
            ed_seed,
            ml_seed,
        })
    }
}

impl Session {
    /// Rebuild a session from exported seeds, e.g. to run commands
    /// in a later process than `start-session`.
    #[must_use]
    pub fn from_seeds(request_id: String, ed_seed: [u8; 32], ml_seed: [u8; 32]) -> Self {
        Self {
            request_id,
            signing_key: SessionSigningKey {
                ed25519: EdSigningKey::from_bytes(&ed_seed),
                ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from(ml_seed)),
            },
            ed_seed,
            ml_seed,
        }
    }

    /// Export the session seeds, base64url. Whoever holds these can
    /// sign proofs for this session until it expires; store like a
    /// credential and delete with the session.
    #[must_use]
    pub fn export_seeds(&self) -> (String, String) {
        (
            Base64UrlUnpadded::encode_string(&self.ed_seed),
            Base64UrlUnpadded::encode_string(&self.ml_seed),
        )
    }
}

/// Session-request fields, matching the server's canonical shape.
#[derive(Clone, Debug, Serialize)]
pub struct SessionRequestBody {
    /// Client-chosen unique request identifier.
    pub request_id: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution is requested.
    pub sudo: bool,
    /// Requested TTL in seconds; `None` means the default.
    pub ttl_secs: Option<i64>,
    /// One-sentence purpose, shown to the approver.
    pub purpose: String,
    /// Unpadded base64url Ed25519 session public key.
    pub ed25519_public_key: String,
    /// Unpadded base64url ML-DSA-65 session public key.
    pub ml_dsa_65_public_key: String,
}

/// Signed session request ready to POST.
#[derive(Clone, Debug, Serialize)]
pub struct SessionRequest {
    /// Request fields covered by the proof.
    pub body: SessionRequestBody,
    /// Dual-signed proof of possession.
    pub proof: ProofOfPossession,
}

fn nonce() -> Result<[u8; 16], ClientError> {
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ClientError::Random)?;
    Ok(nonce)
}

/// Build a dual-signed session request for `POST /v1/session-requests`.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG, validation, or serialization failure.
pub fn build_session_request(
    session: &Session,
    machine: &str,
    user: &str,
    sudo: bool,
    ttl_secs: Option<i64>,
    purpose: &str,
    now: i64,
) -> Result<SessionRequest, ClientError> {
    let public = session.signing_key.verifying_key().public_key();
    let body = SessionRequestBody {
        request_id: session.request_id.clone(),
        machine: machine.to_owned(),
        user: user.to_owned(),
        sudo,
        ttl_secs,
        purpose: purpose.to_owned(),
        ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
        ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
    };
    let body_json = serde_json::to_vec(&body).map_err(|_| ClientError::Serialize)?;
    let proof = sign_pop(
        &session.signing_key,
        &session.request_id,
        "POST",
        "/v1/session-requests",
        &body_json,
        now,
        &nonce()?,
        purpose,
    )
    .map_err(|_| ClientError::Invalid)?;
    Ok(SessionRequest { body, proof })
}

/// Build a dual-signed poll proof for
/// `POST /v1/session-requests/{request_id}/poll`.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG or validation failure.
pub fn build_poll_proof(
    session: &Session,
    purpose: &str,
    now: i64,
) -> Result<ProofOfPossession, ClientError> {
    sign_pop(
        &session.signing_key,
        &session.request_id,
        "POST",
        &format!("/v1/session-requests/{}/poll", session.request_id),
        session.request_id.as_bytes(),
        now,
        &nonce()?,
        purpose,
    )
    .map_err(|_| ClientError::Invalid)
}

/// Build a dual-signed command proof bound to the approved `jti`.
///
/// # Errors
///
/// Returns [`ClientError`] on RNG or validation failure.
pub fn build_command_proof(
    session: &Session,
    jti: &str,
    body: &[u8],
    purpose: &str,
    now: i64,
) -> Result<ProofOfPossession, ClientError> {
    sign_pop(
        &session.signing_key,
        jti,
        "POST",
        "/v1/commands",
        body,
        now,
        &nonce()?,
        purpose,
    )
    .map_err(|_| ClientError::Invalid)
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::pop::{MAX_PROOF_AGE_SECS, MemoryNonceStore, verify_pop};

    use super::*;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn request_and_poll_proofs_verify() {
        let session = Session::generate().unwrap();
        let request = build_session_request(
            &session,
            "host-b",
            "egergo",
            false,
            None,
            "Check the host is alive.",
            NOW,
        )
        .unwrap();
        let body_json = serde_json::to_vec(&request.body).unwrap();
        verify_pop(
            &session.signing_key.verifying_key(),
            &request.proof,
            &body_json,
            NOW,
            MAX_PROOF_AGE_SECS,
            &mut MemoryNonceStore::default(),
        )
        .unwrap();

        let poll = build_poll_proof(&session, "Poll for approval.", NOW).unwrap();
        verify_pop(
            &session.signing_key.verifying_key(),
            &poll,
            session.request_id.as_bytes(),
            NOW,
            MAX_PROOF_AGE_SECS,
            &mut MemoryNonceStore::default(),
        )
        .unwrap();
    }
}

/// HTTP transport to the coordinator server. The bearer credential is
/// attached only to session-request create/poll calls, never to
/// command calls, and redirects are never followed on authenticated
/// requests.
pub struct Transport {
    /// Base URL of the public server, no trailing slash.
    pub base_url: String,
    /// Bearer credential for create and poll, sent as-is in the
    /// `Authorization` header.
    pub bearer_token: String,
}

/// Poll outcome as returned by the server.
#[derive(Clone, Debug, serde::Deserialize)]
pub struct PollOutcome {
    /// Stored request state.
    pub request: serde_json::Value,
    /// Minted capability token once approved.
    pub token: Option<String>,
}

impl Transport {
    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .max_redirects(0)
            .build()
            .new_agent()
    }

    /// Create a session request.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Invalid`] on transport or server error.
    pub fn create_request(
        &self,
        request: &SessionRequest,
    ) -> Result<serde_json::Value, ClientError> {
        let mut response = Self::agent()
            .post(&format!(
                "{}/v1/session-requests",
                self.base_url.trim_end_matches('/')
            ))
            .header("Authorization", &format!("Bearer {}", self.bearer_token))
            .send_json(request)
            .map_err(|_| ClientError::Invalid)?;
        response
            .body_mut()
            .read_json()
            .map_err(|_| ClientError::Invalid)
    }

    /// Poll a session request for approval and the minted token.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Invalid`] on transport or server error.
    pub fn poll(
        &self,
        session: &Session,
        purpose: &str,
        now: i64,
    ) -> Result<PollOutcome, ClientError> {
        let proof = build_poll_proof(session, purpose, now)?;
        let url = format!(
            "{}/v1/session-requests/{}/poll",
            self.base_url.trim_end_matches('/'),
            session.request_id
        );
        let mut response = Self::agent()
            .post(&url)
            .header("Authorization", &format!("Bearer {}", self.bearer_token))
            .send_json(serde_json::json!({ "proof": proof }))
            .map_err(|_| ClientError::Invalid)?;
        response
            .body_mut()
            .read_json()
            .map_err(|_| ClientError::Invalid)
    }

    /// Send a verified command. No bearer credential on this
    /// route; the capability token and proof are the authority.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Invalid`] on transport or server error.
    pub fn command(
        &self,
        session: &Session,
        token: &str,
        jti: &str,
        command: &serde_json::Value,
        purpose: &str,
        now: i64,
    ) -> Result<serde_json::Value, ClientError> {
        let body = serde_json::to_vec(command).map_err(|_| ClientError::Serialize)?;
        let proof = build_command_proof(session, jti, &body, purpose, now)?;
        let mut response = Self::agent()
            .post(&format!(
                "{}/v1/commands",
                self.base_url.trim_end_matches('/')
            ))
            .send_json(serde_json::json!({
                "token": token,
                "proof": proof,
                "command": command,
            }))
            .map_err(|_| ClientError::Invalid)?;
        response
            .body_mut()
            .read_json()
            .map_err(|_| ClientError::Invalid)
    }
}

/// Split file bytes into channel file chunks for upload. Chunk
/// size is 256 KiB; each chunk carries the whole-file SHA-384 so
/// the executor can verify before renaming into place.
#[must_use]
pub fn file_chunks(
    jti: &str,
    path: &str,
    bytes: &[u8],
) -> Vec<musecutor_protocol::channel::FileChunk> {
    use sha2::{Digest, Sha384};
    let digest = Sha384::digest(bytes);
    let mut hex = String::new();
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    let total = bytes.len() as u64;
    if bytes.is_empty() {
        return vec![musecutor_protocol::channel::FileChunk {
            jti: jti.to_owned(),
            path: path.to_owned(),
            offset: 0,
            data: String::new(),
            file_sha384_hex: hex,
            total_bytes: 0,
        }];
    }
    bytes
        .chunks(256 * 1024)
        .enumerate()
        .map(|(index, chunk)| musecutor_protocol::channel::FileChunk {
            jti: jti.to_owned(),
            path: path.to_owned(),
            offset: (index * 256 * 1024) as u64,
            data: Base64UrlUnpadded::encode_string(chunk),
            file_sha384_hex: hex.clone(),
            total_bytes: total,
        })
        .collect()
}
