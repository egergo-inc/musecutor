use ed25519_dalek::SigningKey as EdSigningKey;
use ml_dsa::{Seed, SigningKey as MlSigningKey};
use musecutor_protocol::jws::{IssuerSigningKey, verify_claims};
use musecutor_protocol::pop::sign_pop;

use super::tests::{NOW, TOKEN, config, request, session};
use super::*;
use crate::ui::ApprovalIntent;

fn issuer() -> IssuerSigningKey {
    IssuerSigningKey {
        kid: "issuer-1".to_owned(),
        ed25519: EdSigningKey::from_bytes(&[7; 32]),
        ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([9; 32])),
    }
}

#[test]
fn approve_mints_polls_and_revokes() {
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
    let claims = verify_claims(&issuer().verifying_key(), &token).unwrap();
    assert_eq!(claims.jti, jti);
    assert_eq!(claims.exp, NOW + 900);
    assert_eq!(claims.scope.machine, "host-b");

    let record = store.registry_record(&jti).unwrap().unwrap();
    assert_eq!(record.status, "active");
    assert_eq!(record.cnf_thumbprint, claims.cnf.hybrid_thumbprint);

    // Second approval of the same request fails.
    assert!(
        store
            .approve_and_mint(&intent, &issuer(), "musecutor", NOW, None)
            .is_err()
    );

    let proof = sign_pop(
        &session(),
        "req-1",
        "POST",
        "/v1/session-requests/req-1/poll",
        b"req-1",
        NOW,
        &[8; 16],
        "Poll for the approved session token.",
    )
    .unwrap();
    let outcome = store
        .poll_request(&config(), TOKEN, "req-1", &proof, NOW)
        .unwrap();
    assert_eq!(outcome.token.as_deref(), Some(token.as_str()));

    assert!(store.revoke(&jti).unwrap());
    assert_eq!(
        store.registry_record(&jti).unwrap().unwrap().status,
        "revoked"
    );
}
