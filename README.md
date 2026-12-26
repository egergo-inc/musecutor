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

- `crates/server` — coordinator server: public session API,
  approval UI, issuer, registry, command proxy, audit store.
- `crates/executor` — per-host executor: verification, policy,
  execution, append-only audit log.
- `crates/client` — agent-VM client: `start-session`,
  `run-command`.
- `crates/protocol` — shared types, hybrid JWS, proof of
  possession, channel messages.

Design and implementation truth lives in `.llms/` (unordered
dashed lists, updated with every change). This repo is
deployment-agnostic: it contains no deployment files or
processes and assumes no reverse proxy, container runtime, or
process supervisor. Deployment is handled outside the repo;
`.llms/runtime.md` states the runtime requirements a
deployment must satisfy.

## Latency through an egress proxy

Each `run-command` invocation opens a fresh HTTPS connection to
the coordinator, so per-command latency includes connection
setup (proxy CONNECT, TCP, and the TLS handshake) on top of
coordinator and executor time. Where the client reaches the
coordinator through a TLS-intercepting egress proxy, that setup
costs several client-to-coordinator round trips, and the proxy
may add per-request processing of its own. As one measured
example, not a guarantee: at roughly 170 ms round-trip time, a
no-op command took about 0.97 s wall-clock against about 39 ms
of coordinator-side time, and a trivial health check took
0.80-0.97 s on a fresh connection against about 0.29 s on a
reused one. On a long round-trip path, expect connection setup,
not verification cryptography, to dominate small commands.

Such a proxy may also buffer: it can hold a request until the
request is complete before sending it on, and hold streamed
response records or delay completing the response. Through a
buffering proxy, connection reuse or batching requests over one
connection does not recover the setup cost per command, and
command output that the coordinator streams incrementally may
still reach the client late or in batches. The client does not
wait for the response to close: it finishes as soon as the
final NDJSON record of a command arrives, so a proxy delaying
response close after that record adds no further latency. A
response that ends without a final record is a transport
error, not a completed command.
