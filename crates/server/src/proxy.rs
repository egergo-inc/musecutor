use musecutor_protocol::jws::{IssuerVerifyingKey, verify_claims};
use musecutor_protocol::pop::{ProofOfPossession, verify_pop};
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
    let (token, proof, method, path, body) = (
        request.token,
        request.proof,
        request.method,
        request.path,
        request.body,
    );
    let claims = verify_claims(issuer, token).map_err(|_| ServerError::Unauthorized)?;
    if now >= claims.exp
        || proof.payload.jti != claims.jti
        || proof.payload.method != method
        || proof.payload.path != path
    {
        return Err(ServerError::Unauthorized);
    }
    let record = store
        .registry_record(&claims.jti)?
        .ok_or(ServerError::Unauthorized)?;
    if record.status != "active"
        || record.machine != claims.scope.machine
        || record.user != claims.scope.user
        || record.sudo != claims.scope.sudo
        || record.cnf_thumbprint != claims.cnf.hybrid_thumbprint
        || record.expires_at != claims.exp
    {
        return Err(ServerError::Unauthorized);
    }
    let session_key =
        crate::session_verifying_key(&record.ed25519_public_key, &record.ml_dsa_65_public_key)
            .ok_or(ServerError::Unauthorized)?;
    if session_key.public_key().thumbprint().to_base64url() != claims.cnf.hybrid_thumbprint {
        return Err(ServerError::Unauthorized);
    }
    verify_pop(
        &session_key,
        proof,
        body,
        now,
        POP_MAX_AGE_SECS,
        &mut crate::StoreNonceStore { store },
    )
    .map_err(|_| ServerError::Unauthorized)?;
    Ok(claims)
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
            .create_request(&config(), TOKEN, &request(false, None), None, NOW)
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
        assert_eq!(claims.scope.machine, "moshke");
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
}
