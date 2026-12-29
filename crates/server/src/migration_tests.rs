use super::*;

#[test]
fn migrations_apply_and_are_idempotent() {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 14);
    // v7 indexes seen_nonces by seen_at for the prune scan (#397).
    let nonce_index: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master
             WHERE type = 'index' AND name = 'seen_nonces_seen_at'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(nonce_index, 1);
    // v6 adds the nullable audit completion columns (#367).
    let completion_columns: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_info('audit_entries')
             WHERE name IN ('exit_code', 'timed_out', 'cancelled',
                            'stdout_bytes', 'stderr_bytes',
                            'stdout_sha384_hex', 'stderr_sha384_hex')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(completion_columns, 7);
    // v10 adds the nullable recorded-output columns (#405).
    let output_columns: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_info('audit_entries')
             WHERE name IN ('stdout_base64url', 'stderr_base64url',
                            'stdout_truncated', 'stderr_truncated')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(output_columns, 4);
    // v14 adds the nullable exact-argv column (#849).
    let argv_column: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_info('audit_entries')
             WHERE name = 'argv_json'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(argv_column, 1);
    // v13 adds the web-push subscription table (#673).
    let push_columns: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_info('push_subscriptions')
             WHERE name IN ('endpoint', 'identity', 'p256dh', 'auth',
                            'created_at', 'last_seen_at')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(push_columns, 6);
    // Reopening an up-to-date database is a no-op.
    migrate(&mut conn).unwrap();
    let tables: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 6);
}

/// Apply only the first `count` migrations, the way a binary of
/// that era left the database.
fn migrate_to(conn: &mut Connection, count: usize) {
    for (index, migration) in MIGRATIONS.iter().enumerate().take(count) {
        let tx = conn.transaction().unwrap();
        tx.execute_batch(migration).unwrap();
        tx.pragma_update(None, "user_version", i64::try_from(index + 1).unwrap())
            .unwrap();
        tx.commit().unwrap();
    }
}

#[test]
fn populated_old_database_upgrades_without_losing_rows() {
    // Seed at schema v3 (requests, registry, nonces, audit
    // entries; none of the later columns exist yet), then open
    // with the current binary's migration set (#562).
    let mut conn = Connection::open_in_memory().unwrap();
    migrate_to(&mut conn, 3);
    conn.execute_batch(
        "INSERT INTO session_requests (request_id, machine, user, sudo,
             ttl_secs, purpose, ed25519_public_key, ml_dsa_65_public_key,
             status, created_at, expires_at, denied_at, requestor_ip)
         VALUES ('req-1', 'host-a', 'alice', 0, 3600, 'inspect the host',
             X'01', X'02', 'approved', 100, 3700, NULL, '192.0.2.1');
         INSERT INTO approved_sessions (jti, request_id, request_hash,
             machine, user, sudo, cnf_thumbprint, ed25519_public_key,
             ml_dsa_65_public_key, token, status, issued_at, expires_at)
         VALUES ('jti-1', 'req-1', X'03', 'host-a', 'alice', 0, 'thumb',
             X'01', X'02', 'token-1', 'active', 100, 3700);
         INSERT INTO seen_nonces (jti, nonce, seen_at)
         VALUES ('jti-1', X'04', 100);
         INSERT INTO audit_entries (jti, machine, user, sudo, purpose,
             command, at)
         VALUES ('jti-1', 'host-a', 'alice', 0, 'inspect the host',
             '/bin/true', 110);",
    )
    .unwrap();

    migrate(&mut conn).unwrap();

    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, i64::try_from(MIGRATIONS.len()).unwrap());
    // Every seeded row survives with its values intact.
    let request: (String, String, Option<String>) = conn
        .query_row(
            "SELECT machine, status, discord_message_id
             FROM session_requests WHERE request_id = 'req-1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        request,
        ("host-a".to_owned(), "approved".to_owned(), None),
        "later columns start null on pre-existing rows"
    );
    let session: (String, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT token, approver_subject, approver_username
             FROM approved_sessions WHERE jti = 'jti-1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    // Pre-v11 rows keep a null username; display falls back to
    // the subject (#627).
    assert_eq!(session, ("token-1".to_owned(), None, None));
    let nonces: i64 = conn
        .query_row("SELECT count(*) FROM seen_nonces", [], |row| row.get(0))
        .unwrap();
    assert_eq!(nonces, 1);
    let audit: (String, Option<i64>, Option<String>) = conn
        .query_row(
            "SELECT command, exit_code, argv_json FROM audit_entries WHERE jti = 'jti-1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    // Pre-argv rows keep null argv (#849).
    assert_eq!(audit, ("/bin/true".to_owned(), None, None));
}

#[test]
fn newer_database_is_refused_with_versions_and_remedy() {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn).unwrap();
    let newer = MIGRATIONS.len() + 1;
    conn.pragma_update(None, "user_version", i64::try_from(newer).unwrap())
        .unwrap();

    let error = migrate(&mut conn).unwrap_err();
    assert_eq!(
        error,
        ServerError::DatabaseTooNew {
            found: newer,
            supported: MIGRATIONS.len(),
        }
    );
    let message = error.to_string();
    assert!(message.contains(&newer.to_string()), "{message}");
    assert!(message.contains(&MIGRATIONS.len().to_string()), "{message}");
    assert!(message.contains("restore"), "{message}");
    // The refusal leaves the recorded version untouched, so a
    // newer binary can still open the database afterwards.
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, i64::try_from(newer).unwrap());
}
