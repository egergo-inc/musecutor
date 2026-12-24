# Security review checklist (#22)

Not yet performed. Review before first production use, and after
channel authentication (#15/#100) and sudo mechanism (#14) land.

- Token verification: exactly two signatures, expected kid, no
  unprotected headers, claims read only after both verify, both
  halves always evaluated.
- Proof of possession: purpose mandatory, freshness window, nonce
  replay across restarts, body hash binding.
- Registry: approval transaction atomicity, revocation immediacy,
  exact claim matching.
- Master token: hash-only storage, constant-time compare, rate
  limit, rotation procedure.
- Approval UI: OIDC state/nonce/PKCE, admins group, CSRF, cookie
  flags, sudo fresh second factor, session fixation.
- Executor: local policy independence, audit-before-execute,
  environment clearing, timeout kill, path handling in file
  receiver (traversal, symlink, overwrite).
- Channel: authentication both directions, executor-initiated
  reconnect, coordinator compromise blast radius.
- Runtime environment: process hardening, seed file permissions,
  backup encryption, Discord webhook secrecy, log contents (no tokens).
- Dependencies: ml-dsa unaudited status, cargo audit, pinned
  versions.
