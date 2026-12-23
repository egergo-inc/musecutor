# musecutor

Approval-gated remote command execution for Muse.

A static master token can only *request* a session. Every session
needs human approval in an OIDC-authenticated UI (fresh second
factor for sudo), is scoped to exactly `{machine, user, sudo}`,
and expires within 30 minutes (2 hours max, sudo capped at 30).
Approved sessions are dual-signed hybrid Ed25519 + ML-DSA-65 JWTs
(JWS General JSON, both signatures required), checked against a
server-side registry, and every command carries a dual-signed
proof of possession with a one-sentence purpose. Per-host
executors verify independently, enforce local policy, and audit
locally before executing.

## Components

- `crates/server` — coordinator on host-a: public session API,
  approval UI, issuer, registry, command proxy, audit store.
- `crates/executor` — per-host executor: verification, policy,
  execution, append-only audit log.
- `crates/client` — agent-VM client: `start-session`,
  `run-command`.
- `crates/protocol` — shared types, hybrid JWS, proof of
  possession, channel messages.

Design and implementation truth lives in `.llms/` (unordered
dashed lists, updated with every change). Deployment draft in
`deploy/`. Not yet deployed; see open issues for the channel
authentication, sudo mechanism, and vault-substitution spike.
