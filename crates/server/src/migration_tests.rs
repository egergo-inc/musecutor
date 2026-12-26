use super::*;

#[test]
fn migrations_apply_and_are_idempotent() {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 10);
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
    // Reopening an up-to-date database is a no-op.
    migrate(&mut conn).unwrap();
    let tables: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 5);
}
