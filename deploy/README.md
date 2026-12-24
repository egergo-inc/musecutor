# Deployment draft

Not production-deployed. A minimal spike server proved vault
substitution at `musecutor.egergo.com` through SWAG (#2, closed);
production deployment is #19, key ceremony #20, rollout #21.

Checklist before production deploy:

- SWAG vhost for `musecutor.egergo.com`; run
  `scripts/check-channel-deployment.sh` and the manual proxy
  checks it prints (#150: websocket timeouts, rate limits,
  `X25519MLKEM768` negotiated group).
- `snow` (Noise) audit status, checked 2026-12-24: upstream
  README states one Trail of Bits security audit (2024-03,
  few minor findings) — https://github.com/mcginty/snow
- Register OIDC client with the provider (confidential, PKCE,
  redirect `/ui/callback`, groups scope); confirm second-factor
  enrollment/policy for sudo approval.
- Key ceremony (#20): generate issuer seeds on taipei, no
  deliberate seed backup, master token into the vault, hash in
  server config, public keys + fingerprints committed.
- Executors reverse-connect only; no listening port, no SSH
  keys on taipei. Identity is `(machine, user)`: each instance
  runs as its user with its own Noise key/state/audit; taipei v1
  is `(taipei, egergo)` plus the optional root helper, whose
  root-owned sudo allowlist gates elevation. Coordinator
  routing by identity is #195 and must land before rollout.
  Revocation tested live before a second host (#21).
