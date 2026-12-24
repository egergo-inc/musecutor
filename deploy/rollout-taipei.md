# Taipei executor rollout checklist (#21)

Preparatory only; run on explicit go-ahead after #19/#20 and
coordinator `(machine, user)` routing (#195).
Taipei only for v1: executor instance `(taipei, egergo)` running
as `egergo`, plus the optional root helper. Revocation tested
live before a second host. A second user on taipei means a
second instance (`musecutor-executor@<user>`), never a shared
service user and never helper-drops-for-all.

1. Create `musecutor` system group (helper socket access only;
   no executor service user); install binaries to
   `/usr/local/bin/` (executor, root helper).
2. Issuer public keys to `/etc/musecutor/`; verify SHA-384
   fingerprints against the committed ceremony values.
3. Executor channel keypair via `musecutor-channel-keygen` for
   `(taipei, egergo)`; private key 0600 owned by `egergo` under
   `/etc/musecutor/executor-egergo/`; public hex into the server
   per-instance allowlist (#195 format).
4. Env files from `executor.env.example` (to
   `/etc/musecutor/executor-egergo.env`) / `helper.env.example`
   (root-owned 0600, `MUSECUTOR_SUDO_ALLOWED_USERS=egergo`);
   helper socket dir `/run/musecutor` via RuntimeDirectory,
   group `musecutor`, mode 0770.
5. Install systemd units; enable helper first, then
   `musecutor-executor@egergo.service`.
6. Smoke: request a session, approve, run `id` non-elevated
   (must be `egergo`) and elevate-flagged (must be root);
   check audit JSONL on executor and helper and the server
   audit page. Negative checks: session for another user is
   refused by this instance; sudo session with helper socket
   unconfigured is refused; elevate for a user removed from
   the helper allowlist is refused by the helper.
7. Revocation test, live, before any second host:
   - Revoke the approved session in the UI; next command must
     fail at the proxy immediately.
   - Remove the `(taipei, egergo)` pin from the allowlist and
     restart the server; executor reconnect must be refused.
   - Restore pin; executor reconnects and resends unacked
     results.
8. Channel checks: `scripts/check-channel-deployment.sh`.
