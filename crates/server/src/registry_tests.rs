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
        .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
        .unwrap();
    let intent = ApprovalIntent {
        request_id: "req-1".to_owned(),
        ttl_secs: 900,
        sudo: false,
        approver_subject: "approver-1".to_owned(),
        approver_auth_time: NOW,
        approver_amr: vec!["pwd".to_owned(), "totp".to_owned()],
        approver_acr: Some("urn:example:2fa".to_owned()),
    };
    let (jti, token) = store
        .approve_and_mint(&config(), &intent, &issuer(), "musecutor", NOW, None)
        .unwrap();
    let claims = verify_claims(&issuer().verifying_key(), &token).unwrap();
    assert_eq!(claims.jti, jti);
    assert_eq!(claims.exp, NOW + 900);
    assert_eq!(claims.scope.machine, "host-b");

    let record = store.registry_record(&jti).unwrap().unwrap();
    assert_eq!(record.status, "active");
    assert_eq!(record.cnf_thumbprint, claims.cnf.hybrid_thumbprint);
    assert_eq!(record.approver_subject.as_deref(), Some("approver-1"));
    assert_eq!(record.approver_auth_time, Some(NOW));
    assert_eq!(record.approver_amr.as_deref(), Some("pwd,totp"));
    assert_eq!(record.approver_acr.as_deref(), Some("urn:example:2fa"));

    // Second approval of the same request fails.
    assert!(
        store
            .approve_and_mint(&config(), &intent, &issuer(), "musecutor", NOW, None)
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

fn intent(ttl_secs: i64, sudo: bool) -> ApprovalIntent {
    ApprovalIntent {
        request_id: "req-1".to_owned(),
        ttl_secs,
        sudo,
        approver_subject: "approver-1".to_owned(),
        approver_auth_time: NOW,
        approver_amr: vec!["pwd".to_owned(), "totp".to_owned()],
        approver_acr: Some("urn:example:2fa".to_owned()),
    }
}

fn poll_proof(nonce: u8) -> musecutor_protocol::pop::ProofOfPossession {
    sign_pop(
        &session(),
        "req-1",
        "POST",
        "/v1/session-requests/req-1/poll",
        b"req-1",
        NOW,
        &[nonce; 16],
        "Poll for the approved session token.",
    )
    .unwrap()
}

#[test]
fn approval_narrows_sudo_and_ttl_in_record_and_claims() {
    let mut store = Store::in_memory().unwrap();
    store
        .create_request(
            &config(),
            TOKEN,
            &request(true, Some(1800)),
            None,
            None,
            NOW,
        )
        .unwrap();
    // Approver turns sudo off and shortens the TTL: both the registry
    // record and the minted claims must carry the narrowed scope.
    let (jti, token) = store
        .approve_and_mint(
            &config(),
            &intent(600, false),
            &issuer(),
            "musecutor",
            NOW,
            None,
        )
        .unwrap();
    let claims = verify_claims(&issuer().verifying_key(), &token).unwrap();
    assert!(!claims.scope.sudo);
    assert_eq!(claims.scope.user, "carol");
    assert_eq!(claims.aud, claims.scope.machine);
    assert_eq!(claims.iat, NOW);
    assert_eq!(claims.exp, NOW + 600);

    let record = store.registry_record(&jti).unwrap().unwrap();
    assert_eq!(record.request_id, "req-1");
    assert_eq!(record.machine, claims.scope.machine);
    assert_eq!(record.user, claims.scope.user);
    assert_eq!(record.sudo, claims.scope.sudo);
    assert_eq!(record.cnf_thumbprint, claims.cnf.hybrid_thumbprint);
    assert_eq!(record.approver_subject.as_deref(), Some("approver-1"));
    assert_eq!(record.approver_auth_time, Some(NOW));
    assert_eq!(record.approver_amr.as_deref(), Some("pwd,totp"));
    assert_eq!(record.approver_acr.as_deref(), Some("urn:example:2fa"));
    assert_eq!(record.issued_at, NOW);
    assert_eq!(record.expires_at, claims.exp);
    let verifying = session().verifying_key();
    assert_eq!(record.ed25519_public_key, verifying.ed25519.to_bytes());
    assert_eq!(
        record.ml_dsa_65_public_key,
        verifying.ml_dsa_65.encode().as_slice()
    );
}

#[test]
fn failed_approval_leaves_no_record_and_request_pending() {
    let mut store = Store::in_memory().unwrap();
    store
        .create_request(
            &config(),
            TOKEN,
            &request(false, Some(900)),
            None,
            None,
            NOW,
        )
        .unwrap();
    // Widening sudo, widening TTL, and a non-positive TTL all fail
    // without writing a registry record or flipping the request.
    for bad in [intent(900, true), intent(901, false), intent(0, false)] {
        assert_eq!(
            store.approve_and_mint(&config(), &bad, &issuer(), "musecutor", NOW, None),
            Err(ServerError::Policy)
        );
    }
    let unknown = ApprovalIntent {
        request_id: "req-unknown".to_owned(),
        ttl_secs: 900,
        sudo: false,
        approver_subject: "approver-1".to_owned(),
        approver_auth_time: NOW,
        approver_amr: vec!["pwd".to_owned(), "totp".to_owned()],
        approver_acr: Some("urn:example:2fa".to_owned()),
    };
    assert_eq!(
        store.approve_and_mint(&config(), &unknown, &issuer(), "musecutor", NOW, None),
        Err(ServerError::Malformed)
    );
    assert_eq!(store.list_sessions(10).unwrap().len(), 0);
    assert_eq!(
        store.get_request("req-1", NOW).unwrap().unwrap().status,
        RequestStatus::Pending
    );
    // The request is still approvable exactly once afterwards.
    store
        .approve_and_mint(
            &config(),
            &intent(900, false),
            &issuer(),
            "musecutor",
            NOW,
            None,
        )
        .unwrap();
    let sessions = store.list_sessions(10).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        sessions[0].purpose,
        "Check host-b uptime before deciding on a reboot."
    );
}

#[test]
fn denied_and_expired_requests_cannot_be_approved() {
    let mut denied = Store::in_memory().unwrap();
    denied
        .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
        .unwrap();
    assert!(denied.deny_request("req-1", NOW).unwrap());
    assert_eq!(
        denied.approve_and_mint(
            &config(),
            &intent(900, false),
            &issuer(),
            "musecutor",
            NOW,
            None
        ),
        Err(ServerError::Policy)
    );
    assert_eq!(denied.list_sessions(10).unwrap().len(), 0);

    let mut expired = Store::in_memory().unwrap();
    expired
        .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
        .unwrap();
    assert_eq!(
        expired.approve_and_mint(
            &config(),
            &intent(900, false),
            &issuer(),
            "musecutor",
            NOW + PENDING_EXPIRY_SECS + 1,
            None
        ),
        Err(ServerError::Policy)
    );
    assert_eq!(expired.list_sessions(10).unwrap().len(), 0);
}

#[test]
fn approval_rolls_back_when_registry_insert_conflicts() {
    let mut store = Store::in_memory().unwrap();
    store
        .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
        .unwrap();
    // A pre-existing record for the same request makes the registry
    // insert fail inside the approval transaction.
    store
        .conn
        .execute(
            "INSERT INTO approved_sessions
             (jti, request_id, request_hash, machine, user, sudo,
              cnf_thumbprint, ed25519_public_key, ml_dsa_65_public_key,
              token, status, issued_at, expires_at)
             VALUES ('conflicting-jti', 'req-1', X'00', 'host-b', 'carol', 0,
                     'x', X'00', X'00', 'x', 'active', ?1, ?2)",
            params![NOW, NOW + 900],
        )
        .unwrap();
    assert_eq!(
        store.approve_and_mint(
            &config(),
            &intent(900, false),
            &issuer(),
            "musecutor",
            NOW,
            None
        ),
        Err(ServerError::Store)
    );
    // Atomicity: the request was not flipped to approved and no second
    // record exists, so approval can be retried once the conflict goes.
    assert_eq!(
        store.get_request("req-1", NOW).unwrap().unwrap().status,
        RequestStatus::Pending
    );
    assert_eq!(store.list_sessions(10).unwrap().len(), 1);
    store
        .conn
        .execute(
            "DELETE FROM approved_sessions WHERE jti = 'conflicting-jti'",
            [],
        )
        .unwrap();
    let (jti, _token) = store
        .approve_and_mint(
            &config(),
            &intent(900, false),
            &issuer(),
            "musecutor",
            NOW,
            None,
        )
        .unwrap();
    assert_eq!(store.list_sessions(10).unwrap().len(), 1);
    assert_eq!(
        store.get_request("req-1", NOW).unwrap().unwrap().status,
        RequestStatus::Approved
    );
    assert!(store.registry_record(&jti).unwrap().is_some());
}

#[test]
fn revoked_session_returns_no_token_on_poll() {
    let mut store = Store::in_memory().unwrap();
    store
        .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
        .unwrap();
    let (jti, token) = store
        .approve_and_mint(
            &config(),
            &intent(900, false),
            &issuer(),
            "musecutor",
            NOW,
            None,
        )
        .unwrap();
    let outcome = store
        .poll_request(&config(), TOKEN, "req-1", &poll_proof(11), NOW)
        .unwrap();
    assert_eq!(outcome.token.as_deref(), Some(token.as_str()));

    assert!(store.revoke(&jti).unwrap());
    let outcome = store
        .poll_request(&config(), TOKEN, "req-1", &poll_proof(12), NOW)
        .unwrap();
    assert_eq!(outcome.token, None);
    // Revoking again, or an unknown jti, changes nothing.
    assert!(!store.revoke(&jti).unwrap());
    assert!(!store.revoke("unknown-jti").unwrap());
}

#[test]
fn stored_token_is_cleared_on_revoke_and_expiry() {
    // Database-read evidence (#419): the minted token is the only
    // credential-shaped value in the store, kept only so poll can
    // return it during the session's life. Revocation clears it
    // in the same update, and secure_delete zeroes the freed
    // pages, so the raw database file no longer contains it.
    let dir = std::env::temp_dir().join(format!(
        "musecutor-server-db-read-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.sqlite3");
    // The token spans overflow pages, so it is never contiguous
    // in the file; probe several slices of it instead.
    let slices_present = |token: &str| {
        let bytes = std::fs::read(&path).unwrap();
        [0, 1000, 2000, 3000, 4000]
            .iter()
            .filter(|offset| {
                let slice = &token.as_bytes()[**offset..**offset + 48];
                bytes.windows(slice.len()).any(|window| window == slice)
            })
            .count()
    };

    let mut store = Store::open(&path).unwrap();
    let secure_delete: i64 = store
        .conn
        .query_row("PRAGMA secure_delete", [], |row| row.get(0))
        .unwrap();
    assert_eq!(secure_delete, 1);
    store
        .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
        .unwrap();
    let (jti, token) = store
        .approve_and_mint(
            &config(),
            &intent(900, false),
            &issuer(),
            "musecutor",
            NOW,
            None,
        )
        .unwrap();
    // While the session is live the file really does carry the
    // token poll returns; the absence assertion below is not
    // vacuous.
    assert!(slices_present(&token) >= 3);

    assert!(store.revoke(&jti).unwrap());
    let stored: String = store
        .conn
        .query_row(
            "SELECT token FROM approved_sessions WHERE jti = ?1",
            params![jti],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, "");
    assert_eq!(slices_present(&token), 0);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);

    // Expiry clears it too, on the lazy-expiry touch every poll
    // passes through, and poll at the expiry boundary returns no
    // token.
    let mut store = Store::in_memory().unwrap();
    store
        .create_request(&config(), TOKEN, &request(false, None), None, None, NOW)
        .unwrap();
    let (jti, _token) = store
        .approve_and_mint(
            &config(),
            &intent(900, false),
            &issuer(),
            "musecutor",
            NOW,
            None,
        )
        .unwrap();
    let proof = sign_pop(
        &session(),
        "req-1",
        "POST",
        "/v1/session-requests/req-1/poll",
        b"req-1",
        NOW + 900,
        &[13; 16],
        "Poll for the approved session token.",
    )
    .unwrap();
    let outcome = store
        .poll_request(&config(), TOKEN, "req-1", &proof, NOW + 900)
        .unwrap();
    assert_eq!(outcome.token, None);
    let stored: String = store
        .conn
        .query_row(
            "SELECT token FROM approved_sessions WHERE jti = ?1",
            params![jti],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, "");
}

#[test]
fn terminal_registry_rows_are_pruned_past_retention() {
    let mut store = Store::in_memory().unwrap();
    // Plant registry rows directly at chosen expiry/status
    // combinations: live, revoked-but-unexpired, expired inside
    // retention, exactly at the retention boundary, and past it
    // in both expired and revoked form.
    let plant = |store: &Store, jti: &str, status: &str, expires_at: i64| {
        store
            .conn
            .execute(
                "INSERT INTO approved_sessions
                 (jti, request_id, request_hash, machine, user, sudo,
                  cnf_thumbprint, ed25519_public_key, ml_dsa_65_public_key,
                  token, status, issued_at, expires_at)
                 VALUES (?1, ?2, X'00', 'host-b', 'carol', 0,
                         'x', X'00', X'00', '', ?3, ?4, ?5)",
                params![jti, format!("req-{jti}"), status, NOW - 7200, expires_at],
            )
            .unwrap();
    };
    plant(&store, "live", "active", NOW + 900);
    plant(&store, "revoked-live", "revoked", NOW + 900);
    plant(&store, "expired-recent", "active", NOW - 900);
    plant(
        &store,
        "expired-boundary",
        "active",
        NOW - APPROVED_SESSION_RETENTION_SECS,
    );
    plant(
        &store,
        "expired-old",
        "active",
        NOW - APPROVED_SESSION_RETENTION_SECS - 1,
    );
    plant(
        &store,
        "revoked-old",
        "revoked",
        NOW - APPROVED_SESSION_RETENTION_SECS - 1,
    );

    // The lazy-expiry touch every create/list/get/poll passes
    // through performs the prune.
    store.expire_pending(NOW).unwrap();

    let kept: Vec<String> = store
        .list_sessions(10)
        .unwrap()
        .into_iter()
        .map(|record| record.jti)
        .collect();
    assert!(kept.contains(&"live".to_owned()), "kept: {kept:?}");
    assert!(kept.contains(&"revoked-live".to_owned()), "kept: {kept:?}");
    assert!(
        kept.contains(&"expired-recent".to_owned()),
        "kept: {kept:?}"
    );
    assert!(
        kept.contains(&"expired-boundary".to_owned()),
        "kept: {kept:?}"
    );
    assert!(!kept.contains(&"expired-old".to_owned()), "kept: {kept:?}");
    assert!(!kept.contains(&"revoked-old".to_owned()), "kept: {kept:?}");
    assert_eq!(kept.len(), 4);
}

/// Insert a pending row directly, as database write alone could:
/// no master token, no proof of possession, no intake policy.
#[allow(clippy::too_many_arguments)]
fn plant_pending(
    store: &Store,
    machine: &str,
    user: &str,
    sudo: bool,
    ttl_secs: i64,
    purpose: &str,
    created_at: i64,
    expires_at: i64,
) {
    let verifying = session().verifying_key();
    store
        .conn
        .execute(
            "INSERT INTO session_requests
             (request_id, machine, user, sudo, ttl_secs, purpose,
              ed25519_public_key, ml_dsa_65_public_key, status,
              created_at, expires_at)
             VALUES ('req-1', ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9)",
            params![
                machine,
                user,
                sudo,
                ttl_secs,
                purpose,
                verifying.ed25519.to_bytes().as_slice(),
                verifying.ml_dsa_65.encode().as_slice(),
                created_at,
                expires_at,
            ],
        )
        .unwrap();
}

#[test]
fn approval_refuses_planted_request_outside_policy() {
    // Database write alone (#420) can plant or widen a pending
    // row, bypassing intake. Approval must re-validate the
    // stored row, so none of these mint even when the approver
    // approves exactly what the row asks for.
    let cases: [(&str, &str, bool, i64, &str, i64, i64); 7] = [
        (
            "host-x",
            "carol",
            false,
            900,
            "Planted request.",
            NOW,
            NOW + 300,
        ),
        (
            "host-b",
            "root",
            false,
            900,
            "Planted request.",
            NOW,
            NOW + 300,
        ),
        (
            "host-b",
            "carol",
            false,
            MAX_TTL_SECS + 1,
            "Planted request.",
            NOW,
            NOW + 300,
        ),
        (
            "host-b",
            "carol",
            true,
            SUDO_MAX_TTL_SECS + 1,
            "Planted request.",
            NOW,
            NOW + 300,
        ),
        ("host-b", "carol", false, 900, "", NOW, NOW + 300),
        (
            "host-b",
            "carol",
            false,
            900,
            "Planted request.",
            NOW,
            NOW + PENDING_EXPIRY_SECS + 1,
        ),
        (
            "host-b",
            "carol",
            false,
            900,
            "Planted request.",
            NOW + 60,
            NOW + 60 + PENDING_EXPIRY_SECS,
        ),
    ];
    for (machine, user, sudo, ttl_secs, purpose, created_at, expires_at) in cases {
        let mut store = Store::in_memory().unwrap();
        plant_pending(
            &store, machine, user, sudo, ttl_secs, purpose, created_at, expires_at,
        );
        assert_eq!(
            store.approve_and_mint(
                &config(),
                &intent(ttl_secs, sudo),
                &issuer(),
                "musecutor",
                NOW,
                None
            ),
            Err(ServerError::Policy),
            "planted {machine}/{user} sudo={sudo} ttl={ttl_secs} must not mint"
        );
        assert_eq!(store.list_sessions(10).unwrap().len(), 0);
    }
}
