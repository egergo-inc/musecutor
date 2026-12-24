use std::time::{Duration, Instant};

use musecutor_protocol::jws::{IssuerVerifyingKey, verify_claims};
use musecutor_protocol::pop::{NonceStore, ProofOfPossession, verify_pop};
use musecutor_protocol::types::Claims;

use crate::{POP_MAX_AGE_SECS, ServerError, Store};

/// One command request as presented to the proxy.
pub struct CommandRequest<'a> {
    /// Capability token.
    pub token: &'a str,
    /// Dual-signed proof of possession.
    pub proof: &'a ProofOfPossession,
    /// HTTP method.
    pub method: &'a str,
    /// HTTP path.
    pub path: &'a str,
    /// Exact request body.
    pub body: &'a [u8],
}

/// Stage durations for one command verification, for timing logs.
///
/// Durations only: never token, proof, purpose, or command
/// material. `proof_verify` includes `nonce`, which is also
/// reported separately as its subset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommandTiming {
    /// Both issuer signatures over the capability token.
    pub token_verify: Duration,
    /// Registry record lookup and exact claim matching.
    pub registry: Duration,
    /// Proof-of-possession verification, nonce included.
    pub proof_verify: Duration,
    /// Nonce check-and-record inside proof verification.
    pub nonce: Duration,
}

/// Nonce store wrapper that records how long the inner
/// check-and-record took, so it can be split out of proof
/// verification timing.
struct TimedNonceStore<'a> {
    inner: crate::StoreNonceStore<'a>,
    elapsed: Duration,
}

impl NonceStore for TimedNonceStore<'_> {
    fn check_and_record(&mut self, jti: &str, nonce: &[u8]) -> bool {
        let started = Instant::now();
        let recorded = self.inner.check_and_record(jti, nonce);
        self.elapsed += started.elapsed();
        recorded
    }
}

/// Verify one command request end to end at the proxy.
///
/// Checks, in order: both issuer signatures, expiry, active
/// registry record matching the claims exactly, session-key
/// binding, and dual-signed proof of possession with mandatory
/// purpose and replay-checked nonce. The executor repeats the
/// signature and binding checks independently.
///
/// # Errors
///
/// Returns [`ServerError`] on any failed check.
pub fn verify_command(
    store: &mut Store,
    issuer: &IssuerVerifyingKey,
    request: &CommandRequest<'_>,
    now: i64,
) -> Result<Claims, ServerError> {
    verify_command_timed(store, issuer, request, now).0
}

/// [`verify_command`] plus per-stage durations for timing logs.
///
/// The timing is returned on failure too, with stages that were
/// never reached left at zero.
pub fn verify_command_timed(
    store: &mut Store,
    issuer: &IssuerVerifyingKey,
    request: &CommandRequest<'_>,
    now: i64,
) -> (Result<Claims, ServerError>, CommandTiming) {
    let (token, proof, method, path, body) = (
        request.token,
        request.proof,
        request.method,
        request.path,
        request.body,
    );
    let mut timing = CommandTiming::default();
    let started = Instant::now();
    let Ok(claims) = verify_claims(issuer, token) else {
        timing.token_verify = started.elapsed();
        return (Err(ServerError::Unauthorized), timing);
    };
    timing.token_verify = started.elapsed();
    if now >= claims.exp
        || proof.payload.jti != claims.jti
        || proof.payload.method != method
        || proof.payload.path != path
    {
        return (Err(ServerError::Unauthorized), timing);
    }
    let started = Instant::now();
    let record = match store.registry_record(&claims.jti) {
        Ok(Some(record)) => record,
        Ok(None) => {
            timing.registry = started.elapsed();
            return (Err(ServerError::Unauthorized), timing);
        }
        Err(err) => {
            timing.registry = started.elapsed();
            return (Err(err), timing);
        }
    };
    if record.status != "active"
        || record.machine != claims.scope.machine
        || record.user != claims.scope.user
        || record.sudo != claims.scope.sudo
        || record.cnf_thumbprint != claims.cnf.hybrid_thumbprint
        || record.expires_at != claims.exp
    {
        timing.registry = started.elapsed();
        return (Err(ServerError::Unauthorized), timing);
    }
    let Some(session_key) =
        crate::session_verifying_key(&record.ed25519_public_key, &record.ml_dsa_65_public_key)
    else {
        timing.registry = started.elapsed();
        return (Err(ServerError::Unauthorized), timing);
    };
    if session_key.public_key().thumbprint().to_base64url() != claims.cnf.hybrid_thumbprint {
        timing.registry = started.elapsed();
        return (Err(ServerError::Unauthorized), timing);
    }
    timing.registry = started.elapsed();
    let mut nonce_store = TimedNonceStore {
        inner: crate::StoreNonceStore { store },
        elapsed: Duration::ZERO,
    };
    let started = Instant::now();
    let verified = verify_pop(
        &session_key,
        proof,
        body,
        now,
        POP_MAX_AGE_SECS,
        &mut nonce_store,
    );
    timing.proof_verify = started.elapsed();
    timing.nonce = nonce_store.elapsed;
    if verified.is_ok() {
        (Ok(claims), timing)
    } else {
        (Err(ServerError::Unauthorized), timing)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::IssuerSigningKey;
    use musecutor_protocol::pop::sign_pop;

    use super::*;
    use crate::Store;
    use crate::tests::{NOW, TOKEN, config, request, session};
    use crate::ui::ApprovalIntent;

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<musecutor_protocol::ml_dsa::MlDsa65>::from_seed(&Seed::from(
                [9; 32],
            )),
        }
    }

    #[test]
    fn verified_command_and_replay_rejection() {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        let intent = ApprovalIntent {
            request_id: "req-1".to_owned(),
            ttl_secs: 900,
            sudo: false,
        };
        let (jti, token) = store
            .approve_and_mint(&intent, &issuer(), "musecutor", NOW, None)
            .unwrap();
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[3; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let claims = verify_command(
            &mut store,
            &issuer().verifying_key(),
            &CommandRequest {
                token: &token,
                proof: &proof,
                method: "POST",
                path: "/v1/commands",
                body,
            },
            NOW,
        )
        .unwrap();
        assert_eq!(claims.scope.machine, "host-b");
        // Replay of the same proof fails.
        assert!(
            verify_command(
                &mut store,
                &issuer().verifying_key(),
                &CommandRequest {
                    token: &token,
                    proof: &proof,
                    method: "POST",
                    path: "/v1/commands",
                    body,
                },
                NOW,
            )
            .is_err()
        );
        // Revocation blocks further commands.
        store.revoke(&jti).unwrap();
        let proof2 = sign_pop(
            &session(),
            &jti,
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[4; 16],
            "Check the host is alive again.",
        )
        .unwrap();
        assert!(
            verify_command(
                &mut store,
                &issuer().verifying_key(),
                &CommandRequest {
                    token: &token,
                    proof: &proof2,
                    method: "POST",
                    path: "/v1/commands",
                    body,
                },
                NOW,
            )
            .is_err()
        );
    }

    fn approved() -> (Store, String, String) {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
            .unwrap();
        let intent = ApprovalIntent {
            request_id: "req-1".to_owned(),
            ttl_secs: 900,
            sudo: false,
        };
        let (jti, token) = store
            .approve_and_mint(&intent, &issuer(), "musecutor", NOW, None)
            .unwrap();
        (store, jti, token)
    }

    fn attempt(
        store: &mut Store,
        token: &str,
        proof_jti: &str,
        nonce: u8,
        now: i64,
    ) -> Result<Claims, crate::ServerError> {
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            proof_jti,
            "POST",
            "/v1/commands",
            body,
            now,
            &[nonce; 16],
            "Check the host is alive.",
        )
        .unwrap();
        verify_command(
            store,
            &issuer().verifying_key(),
            &CommandRequest {
                token,
                proof: &proof,
                method: "POST",
                path: "/v1/commands",
                body,
            },
            now,
        )
    }

    #[test]
    fn exact_claim_matching_rejects_each_mismatch() {
        use musecutor_protocol::jws::{sign_claims, verify_claims};
        use musecutor_protocol::types::Cnf;

        let (mut store, jti, token) = approved();
        let claims = verify_claims(&issuer().verifying_key(), &token).unwrap();
        // Each variant is validly issuer-signed but disagrees with the
        // registry record in exactly one field.
        let mut variants = Vec::new();
        let mut machine = claims.clone();
        machine.scope.machine = "host-c".to_owned();
        machine.aud = "host-c".to_owned();
        variants.push(machine);
        let mut user = claims.clone();
        user.scope.user = "root".to_owned();
        variants.push(user);
        let mut sudo = claims.clone();
        sudo.scope.sudo = true;
        variants.push(sudo);
        let mut expiry = claims.clone();
        expiry.exp += 60;
        variants.push(expiry);
        let mut binding = claims.clone();
        binding.cnf = Cnf::from(musecutor_protocol::types::HybridThumbprint([1; 48]));
        variants.push(binding);
        for (index, variant) in variants.iter().enumerate() {
            let forged = sign_claims(&issuer(), variant).unwrap();
            assert_eq!(
                attempt(
                    &mut store,
                    &forged,
                    &jti,
                    20 + u8::try_from(index).unwrap(),
                    NOW
                ),
                Err(crate::ServerError::Unauthorized),
                "variant {index} must not verify"
            );
        }
        // A validly signed token whose jti has no registry record is
        // refused: issuer signature alone never executes.
        let mut unknown = claims.clone();
        unknown.jti = "unapproved-jti".to_owned();
        let forged = sign_claims(&issuer(), &unknown).unwrap();
        assert_eq!(
            attempt(&mut store, &forged, "unapproved-jti", 30, NOW),
            Err(crate::ServerError::Unauthorized)
        );
        // The genuine token still verifies after every rejection.
        assert!(attempt(&mut store, &token, &jti, 31, NOW).is_ok());
    }

    #[test]
    fn registry_record_tampering_is_rejected() {
        let (mut store, jti, token) = approved();
        let record = store.registry_record(&jti).unwrap().unwrap();
        // Tamper with one stored field at a time, as a database-write
        // attacker could; the genuine token must stop verifying, and
        // restoring the field must make it verify again.
        let tamper: Vec<(&str, rusqlite::types::Value)> = vec![
            ("status", "pending".to_owned().into()),
            ("machine", "host-c".to_owned().into()),
            ("user", "root".to_owned().into()),
            ("sudo", 1_i64.into()),
            ("cnf_thumbprint", "A".repeat(64).into()),
            ("expires_at", (record.expires_at + 60).into()),
            ("ed25519_public_key", vec![9_u8; 32].into()),
            ("ml_dsa_65_public_key", vec![9_u8; 1952].into()),
            ("ed25519_public_key", vec![9_u8; 16].into()),
        ];
        let restore: Vec<(&str, rusqlite::types::Value)> = vec![
            ("status", record.status.clone().into()),
            ("machine", record.machine.clone().into()),
            ("user", record.user.clone().into()),
            ("sudo", i64::from(record.sudo).into()),
            ("cnf_thumbprint", record.cnf_thumbprint.clone().into()),
            ("expires_at", record.expires_at.into()),
            (
                "ed25519_public_key",
                record.ed25519_public_key.clone().into(),
            ),
            (
                "ml_dsa_65_public_key",
                record.ml_dsa_65_public_key.clone().into(),
            ),
            (
                "ed25519_public_key",
                record.ed25519_public_key.clone().into(),
            ),
        ];
        for (index, ((field, value), (_, original))) in tamper.into_iter().zip(restore).enumerate()
        {
            store
                .conn
                .execute(
                    &format!("UPDATE approved_sessions SET {field} = ?1 WHERE jti = ?2"),
                    rusqlite::params![value, jti],
                )
                .unwrap();
            let nonce = 40 + u8::try_from(index).unwrap();
            assert_eq!(
                attempt(&mut store, &token, &jti, nonce, NOW),
                Err(crate::ServerError::Unauthorized),
                "tampered {field} must not verify"
            );
            store
                .conn
                .execute(
                    &format!("UPDATE approved_sessions SET {field} = ?1 WHERE jti = ?2"),
                    rusqlite::params![original, jti],
                )
                .unwrap();
        }
        assert!(attempt(&mut store, &token, &jti, 60, NOW).is_ok());
    }

    #[test]
    fn timed_verification_reports_stage_durations() {
        let (mut store, jti, token) = approved();
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            &jti,
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[80; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let (result, timing) = verify_command_timed(
            &mut store,
            &issuer().verifying_key(),
            &CommandRequest {
                token: &token,
                proof: &proof,
                method: "POST",
                path: "/v1/commands",
                body,
            },
            NOW,
        );
        assert!(result.is_ok());
        // Nonce recording is a subset of proof verification, and a
        // replay failure still reports the stages it reached.
        assert!(timing.proof_verify >= timing.nonce);
        let (replay, replay_timing) = verify_command_timed(
            &mut store,
            &issuer().verifying_key(),
            &CommandRequest {
                token: &token,
                proof: &proof,
                method: "POST",
                path: "/v1/commands",
                body,
            },
            NOW,
        );
        assert!(replay.is_err());
        assert!(replay_timing.proof_verify >= replay_timing.nonce);
    }

    #[test]
    fn expiry_boundary_is_exact() {
        let (mut store, jti, token) = approved();
        // One second before expiry the command verifies; at expiry and
        // after, the same genuine token is refused.
        assert!(attempt(&mut store, &token, &jti, 70, NOW + 899).is_ok());
        assert_eq!(
            attempt(&mut store, &token, &jti, 71, NOW + 900),
            Err(crate::ServerError::Unauthorized)
        );
        assert_eq!(
            attempt(&mut store, &token, &jti, 72, NOW + 901),
            Err(crate::ServerError::Unauthorized)
        );
    }
}
