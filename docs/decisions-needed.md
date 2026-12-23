# Decisions needed before deployment

Each blocks a milestone; recommendations recorded, decision is
Gergo's.

## Channel authentication (#15, #100) — decided 2026-12-23

- Reverse-connect only: executors dial out to the coordinator and
  hold an open channel; no executor listening port, coordinator
  dial-out deleted once the channel lands.
- Noise XK inside `wss://` WebSocket through SWAG; raw X25519
  static keys pinned directly, no certificates. Executor pins
  coordinator key plus backup pin; coordinator allowlist maps
  machine to executor static key. Revocation deletes a pin.
- Noise end to end through SWAG; outer TLS is deployment and
  PQ-confidentiality only. Verify SWAG negotiates X25519MLKEM768
  and the pinned `snow` audit status in the implementation PR.
- Channel identity only, never authorization; JWT and proof of
  possession re-verified per command.
- One live connection per machine, reconnect supersedes; no early
  data, no stale queued commands; priority writer scheduling and
  ~32 KiB frames against head-of-line blocking.
- Results buffered in executor memory only until ack, resumable
  by sequence offset, lost on restart; channel loss mid-command
  lets everything run to timeout and buffers the result.

## Sudo mechanism (#14) — decided 2026-12-23

- Root helper: unprivileged network-facing executor plus a tiny
  no-network root helper over a Unix socket that re-verifies both
  signatures and the proof of possession itself, and owns the
  nonce replay store and authoritative audit log.
- No sudo binary, no stored password; approval with fresh second
  factor is the authentication.
- `sudo: true` is a capability; elevation is per command, flagged
  in the proof of possession, default run as `claims.user`, only
  flagged commands as root.

## Surrogate acquisition (#17) — decided 2026-12-23

- External wrapper fetches the surrogate via
  `dynamic_credentials.py`, sets `MUSECUTOR_BEARER_TOKEN`, execs
  the Rust client. Client stays agnostic to Muse internals;
  native authd client rejected.
- Env delivery accepted. Whether one surrogate survives a long
  approval wait gets tested in the spike; if not, split create
  and poll into separate wrapped invocations.

## Hostname and deployment (#2, #19, #20, #21)

- Hostname decided 2026-12-23: `musecutor.egergo.com`, live via
  SWAG on taipei. Vault substitution proven the same day (#2):
  surrogate through the proxy arrived as the real token, and one
  surrogate survived a 300-second hold.
- OIDC client registration with the provider.
- Key ceremony: run keygen for production, back up seeds,
  replace the throwaway spike token.
- First host decided 2026-12-23: taipei only, host systemd
  executor + root helper, revocation tested live before host two.
