//! Per-host executor verification, local policy, and audit.
//!
//! The executor independently verifies the capability token and proof
//! of possession; it never trusts scope asserted by the taipei server.

use std::collections::HashSet;

use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey as MlVerifyingKey};
use musecutor_protocol::jws::{IssuerVerifyingKey, verify_claims};
use musecutor_protocol::pop::{NonceStore, ProofOfPossession, SessionVerifyingKey, verify_pop};
use musecutor_protocol::types::Claims;
use serde::Serialize;

/// Maximum proof-of-possession age accepted by the executor.
pub const POP_MAX_AGE_SECS: i64 = 5 * 60;

/// Local policy for this host. The executor may refuse `sudo: true`
/// outright even when a token carries it.
#[derive(Clone, Debug)]
pub struct Policy {
    /// This host's machine name; token `aud`/`machine` must equal it.
    pub machine: String,
    /// Unix users commands may run as.
    pub allowed_users: HashSet<String>,
    /// Whether root execution is allowed on this host at all.
    pub allow_sudo: bool,
}

/// Why a command was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutorError {
    /// Token, proof, or binding verification failed.
    Unauthorized,
    /// Verified claims violate local policy.
    Policy,
}

/// One audit-log entry: who, what scope, which session, stated purpose.
#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    /// Token identifier.
    pub jti: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was approved.
    pub sudo: bool,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Command as presented, for the audit log.
    pub command: String,
    /// Time, Unix seconds.
    pub at: i64,
}

impl AuditEntry {
    /// Render as one JSON line for append-only audit logs.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorError::Unauthorized`] if serialization fails.
    pub fn to_json_line(&self) -> Result<String, ExecutorError> {
        serde_json::to_string(self).map_err(|_| ExecutorError::Unauthorized)
    }
}

/// Verify one command at the executor, independently of the proxy.
///
/// Checks both issuer signatures, expiry, `aud`/`machine` equals this
/// host, local policy (allowed user, sudo allowed), session-key
/// binding against token `cnf`, and dual-signed proof of possession
/// with mandatory purpose and replay-checked nonce.
///
/// # Errors
///
/// Returns [`ExecutorError`] on any failed check.
#[allow(clippy::too_many_arguments)]
pub fn verify_command(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    token: &str,
    session_ed25519_public_key: &[u8],
    session_ml_dsa_65_public_key: &[u8],
    proof: &ProofOfPossession,
    body: &[u8],
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<Claims, ExecutorError> {
    let claims = verify_claims(issuer, token).map_err(|_| ExecutorError::Unauthorized)?;
    if now >= claims.exp
        || claims.aud != policy.machine
        || claims.scope.machine != policy.machine
        || proof.payload.jti != claims.jti
    {
        return Err(ExecutorError::Unauthorized);
    }
    if !policy.allowed_users.contains(&claims.scope.user)
        || (claims.scope.sudo && !policy.allow_sudo)
    {
        return Err(ExecutorError::Policy);
    }
    let ed_bytes: [u8; 32] = session_ed25519_public_key
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let ml_bytes: [u8; 1952] = session_ml_dsa_65_public_key
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
    let session_key = SessionVerifyingKey {
        ed25519: EdVerifyingKey::from_bytes(&ed_bytes).map_err(|_| ExecutorError::Unauthorized)?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    };
    if session_key.public_key().thumbprint().to_base64url() != claims.cnf.hybrid_thumbprint {
        return Err(ExecutorError::Unauthorized);
    }
    verify_pop(&session_key, proof, body, now, POP_MAX_AGE_SECS, nonces)
        .map_err(|_| ExecutorError::Unauthorized)?;
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::{IssuerSigningKey, sign_claims};
    use musecutor_protocol::pop::{MemoryNonceStore, SessionSigningKey, sign_pop};
    use musecutor_protocol::types::{Cnf, Scope};

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([9; 32])),
        }
    }

    fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([5; 32])),
        }
    }

    fn token(sudo: bool, machine: &str) -> String {
        let claims = Claims {
            iss: "musecutor".to_owned(),
            aud: machine.to_owned(),
            scope: Scope {
                machine: machine.to_owned(),
                user: "egergo".to_owned(),
                sudo,
            },
            iat: NOW,
            exp: NOW + 900,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
        };
        sign_claims(&issuer(), &claims).unwrap()
    }

    fn policy(allow_sudo: bool) -> Policy {
        Policy {
            machine: "moshke".to_owned(),
            allowed_users: HashSet::from(["egergo".to_owned()]),
            allow_sudo,
        }
    }

    #[test]
    fn verifies_and_enforces_local_policy() {
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[1; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let public = session().verifying_key().public_key();
        let mut nonces = MemoryNonceStore::default();
        let claims = verify_command(
            &policy(false),
            &issuer().verifying_key(),
            &token(false, "moshke"),
            &public.ed25519,
            &*public.ml_dsa_65,
            &proof,
            body,
            NOW,
            &mut nonces,
        )
        .unwrap();
        assert_eq!(claims.scope.user, "egergo");

        // Wrong machine is refused even with a valid token.
        assert_eq!(
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token(false, "taipei"),
                &public.ed25519,
                &*public.ml_dsa_65,
                &proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            ),
            Err(ExecutorError::Unauthorized)
        );

        // Sudo token refused where local policy disallows sudo.
        assert_eq!(
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token(true, "moshke"),
                &public.ed25519,
                &*public.ml_dsa_65,
                &proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            ),
            Err(ExecutorError::Policy)
        );
    }
}
