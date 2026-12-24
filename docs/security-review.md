# Security review checklist (#22)

First pass performed 2026-12-24 against the implementation.
Channel authentication (#15/#100) and sudo mechanism (#14) have
landed; re-review before first production use and after #68/#58.

- Token verification: exactly two signatures, expected kid, no
  unprotected headers, claims read only after both verify, both
  halves always evaluated.
  - Verified: negative tests in `crates/protocol/src/jws.rs`
    cover zero/single/three signatures, unprotected headers and
    forbidden header parameters on either entry, alg confusion,
    wrong/missing kid and typ on either entry, malformed, swapped
    and foreign signatures, duplicate JSON keys, and claims being
    decoded only after both signatures verify (#205).
  - Finding fixed in #205: unknown claims fields (including inside
    `cnf`) were accepted in a correctly dual-signed payload,
    contrary to the unknown-fields rule; the verifier now decodes
    claims through a strict shape rejecting unknown and duplicate
    fields.
- Proof of possession: purpose mandatory, freshness window, nonce
  replay across restarts, body hash binding.
  - Verified: purpose/freshness/body-hash in `verify_pop`;
    coordinator nonces persist in SQLite `seen_nonces`.
  - Finding: executor and helper nonce stores are in-memory
    only; restart inside the freshness window forgets them.
    Filed as #203.
- Registry: approval transaction atomicity, revocation immediacy,
  exact claim matching.
  - Verified by registry tests; revocation is a status flip
    checked on every command at the proxy.
- Master token: hash-only storage, constant-time compare, rate
  limit, rotation procedure.
  - Verified in spec and server core; rotation is a single-hash
    swap (brief create/poll failure window), decided.
- Approval UI: OIDC state/nonce/PKCE, admins group, CSRF, cookie
  flags, sudo fresh second factor, session fixation.
  - Verified: `axum_csrf` double-submit, tower-sessions cookie
    Secure/HttpOnly/SameSite=Lax scoped to `/ui`, login cycles
    the session id, absolute 15-minute expiry checked on load.
  - Open: provider second-factor enrollment unverified (#9
    remainder, external).
- Executor: local policy independence, audit-before-execute,
  environment clearing, timeout kill, path handling in file
  receiver (traversal, symlink, overwrite).
  - Verified: identity/policy checked before audit append,
    audit append failure blocks execution, environment cleared
    plus minimal PATH, timeout kills the child.
  - Fixed in this pass: buffered `execute()` read pipes only
    after exit, deadlocking on output beyond the pipe buffer
    until the timeout kill. Reader threads now drain both
    streams concurrently; regression test at 1 MiB per stream.
  - Finding: captured output is unbounded and an oversized
    Result frame exceeds the 32 KiB Noise cap, tearing down
    the channel and resend-looping. Filed as #202, decided
    with #68 streaming semantics.
  - File receiver is not wired to the channel; path/symlink
    policy is a #58 semantics decision, and file transfer as
    root is refused in v1.
- Channel: authentication both directions, executor-initiated
  reconnect, coordinator compromise blast radius.
  - Verified: Noise XK with pinned static keys both ways,
    allowlist by `(machine, user)`, reverse-connect only,
    channel is identity only and every command re-verifies.
- Runtime environment: process hardening, seed file permissions,
  backup encryption, Discord webhook secrecy, log contents (no tokens).
  - Repo states requirements only; deployment is external.
  - Verified: log lines carry no tokens or secrets; webhook
    URL is runtime configuration, never committed.
- Dependencies: ml-dsa unaudited status, cargo audit, pinned
  versions.
  - Verified: exact pins, cargo-audit in CI, ML-DSA risk and
    hybrid bound recorded in `.llms/`.
