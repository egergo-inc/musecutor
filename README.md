# musecutor

Let an AI agent run commands on your machines — but only after
you approve each session, only on the machine and user you
approved, and with every command's purpose written to an audit
log before it runs.

The agent holds a static master token. That token is nearly
worthless on its own: it can only *request* a session. A human
approves or denies the request in a web UI; approval mints a
short-lived session scoped to exactly `{machine, user, sudo}`.
Commands inside the session are relayed to an executor on the
target host, which re-verifies everything itself before
executing. Revoking the session kills its in-flight work.

Built for the author's own use. No support, no guarantees, no
compatibility promise beyond the lockstep rule below. Provided
as-is under Apache-2.0; see [License](#license).

## How it fits together

```text
 agent host                 public origin                target host
┌────────────┐   HTTPS   ┌──────────────────┐  WSS    ┌──────────────┐
│   client   ├──────────►│   coordinator    │◄────────┤   executor   │
└────────────┘           │  approval UI     │ dial-out│ (per machine │
      ▲                  │  session issuer  │         │  + user)     │
      │ request          │  registry, audit │         └──────┬───────┘
      │                  └────────▲─────────┘                │ Unix socket
┌─────┴──────┐                    │ OIDC              ┌──────▼───────┐
│   human    ├────────────────────┘                   │ root helper  │
│  approver  │   approve / deny / revoke              │ (optional)   │
└────────────┘                                        └──────────────┘
```

- **Coordinator** (`musecutor-server`) — the only public
  component. Serves the session API and approval UI, issues
  session tokens, keeps the registry of approved sessions,
  relays commands, stores audit metadata. Plain HTTP listener;
  TLS termination is external.
- **Executor** (`musecutor-executor`) — one instance per
  `(machine, user)`, running as that Unix user. Dials out to
  the coordinator and holds the connection; opens no listening
  port, so target hosts need no inbound access. Verifies,
  enforces local policy, executes, audits locally.
- **Root helper** (`musecutor-root-helper`) — optional, per
  host, only where sudo sessions must elevate. Runs as root,
  serves a local Unix socket, re-verifies every elevated
  command itself. Without it, sudo sessions are refused.
- **Client** (`musecutor-client`) — runs wherever the agent
  runs. Requests sessions, runs commands, transfers files.
- **Keygens** (`musecutor-keygen`,
  `musecutor-channel-keygen`) — one-time key ceremonies, below.

## Security model

- **Approval is the gate.** The master token can only create a
  pending request. A human in the `admins` OIDC group approves
  it in the UI; sudo sessions additionally require a fresh
  second factor at approval time. Sessions default to
  30 minutes, max 2 hours, sudo capped at 30 minutes.
- **Scope is exact.** A session names one machine, one Unix
  user, and whether sudo elevation is allowed. Nothing else
  can be widened from inside the session.
- **Tokens are dual-signed.** Approved sessions are JWTs signed
  with both Ed25519 and ML-DSA-65 (hybrid post-quantum); both
  signatures must verify. The coordinator also checks the
  session against its server-side registry on every request,
  so revocation takes effect immediately, mid-command.
- **Every request proves possession.** Each command and
  transfer carries a fresh dual-signed proof bound to the
  session keys, the route, the purpose, and the exact request
  body, with a single-use nonce. A leaked token without the
  session keys is unusable; a captured request cannot be
  replayed or retargeted.
- **Executors don't trust the coordinator.** The executor (and
  root helper) independently verify token, scope, expiry, and
  proof, enforce local policy (concurrency, transfer limits,
  sudo allowlist), and append to their local audit log —
  fsync'd — before executing. Compromise is level-dependent:
  a relay-only compromise without the issuer signing seeds
  cannot mint sessions, forge commands, or alter a signed
  dispatch; it can only relay, withhold, or observe. But the
  coordinator process holds online issuer signing seeds to
  mint approvals, so compromise of that process or its seeds
  can mint valid sessions and bypass registry policy —
  bounded by executor/helper local policy, scope, lifetime
  caps, and audit. Executor re-verification stops unsigned
  or altered dispatches, not validly signed ones. One
  exception, stated plainly: download integrity relies on
  the coordinator relaying faithfully (see `protocol.md`).
- **Channels are pinned.** Executor↔coordinator traffic runs
  over a Noise XK channel with pinned static keys and an
  explicit allowlist of executor identities. Unknown or
  mismatched instances are refused, not negotiated.
- **Lockstep only.** Coordinator, executors, helper, and
  client upgrade together to the same release. A
  protocol-version mismatch is an explicit refusal, never a
  silent fallback.

The full threat model is in
[`.llms/security.md`](.llms/security.md); the wire format,
every data structure, command, and transaction, is specified
in [`protocol.md`](protocol.md).

## Limits worth knowing

| Limit | Value |
| --- | --- |
| Command runtime | 120 s max, enforced by client, coordinator, and executor |
| Concurrent commands | 4 per executor; excess refused immediately |
| Concurrent transfers | Configured per executor, no default (transfers refuse until set) |
| JSON-mode output retained | First 256 KiB per stream, then counted and discarded |
| Audit output prefix | 64 KiB per stream, per command |
| Session lifetime | 30 min default, 2 h max, sudo 30 min max |
| Command stdin | Null. There is no interactive stdin |
| File transfer as root | Refused |

Longer work runs as a detached job: `run-command --detach`
starts it past the 120-second cap and past session expiry,
and `job-status`, `job-output --offset`, and `job-kill`
reach it from any later approved session for the same
machine and user. Jobs and their output live in the
executor's memory only, so an executor restart loses them.
Detached jobs are the explicit, visible,
killable exception to revocation stopping work; sudo jobs
are not detached, elevated work runs attached within the
command cap. The
complete limits table is in `protocol.md` §13.

## Build

Rust is pinned in `rust-toolchain.toml` (1.100.1, edition
2024); rustup picks it up automatically.

```sh
cargo build --release --locked --workspace
# six binaries land in target/release/
```

Published binaries target x86_64 Linux, glibc 2.35+. Every
binary answers `--version` with its version label, build
commit, and commit date. Untagged builds say
`v1.0.0 pre-release (<hash> <date>)`; only the real tagged
release prints the bare `v1.0.0`.

There is no container image and no deployment automation in
this repo. Deployment — supervision, TLS, backups, log
rotation — is external; [`.llms/runtime.md`](.llms/runtime.md)
states what a deployment must provide.

## Setup outline

Configuration is `MUSECUTOR_*` environment variables (flags
override where they exist); secrets are environment-only and
rejected on argv. Partial configuration refuses startup and
names what's missing.

1. **Issuer keys + master token** (once, offline):
   `musecutor-keygen <output-dir> <kid>` writes the Ed25519
   and ML-DSA-65 signing seeds and the master token as `0600`
   files, refuses to overwrite, prints public-key fingerprints
   and the token's SHA-384 hash. Seeds go to the coordinator
   only; public keys go to every executor and helper; the
   token goes to the client's secret store, its hash to the
   coordinator. Delete the plaintext token file after vaulting.
2. **Channel keys** (once per component):
   `musecutor-channel-keygen <output-dir>` for the coordinator
   and for each executor instance. Executor public keys form
   the coordinator's allowlist; the coordinator's public key
   hex is pinned in every executor.
3. **Coordinator**: `musecutor-server` with the master-token
   hash, allowed machines/users, issuer seeds + kid, OIDC
   settings for the approval UI, channel key + executor
   allowlist. Needs a writable directory for its SQLite
   database. Put external TLS in front; the UI only works
   over the public HTTPS origin.
4. **Executor** (per machine+user): `musecutor-executor` as
   that user, with machine/user identity, issuer public keys,
   channel URL/key, pinned coordinator key, audit-log path,
   and transfer limits if transfers are wanted.
5. **Root helper** (optional): `musecutor-root-helper` as
   root with the sudo user allowlist and issuer public keys;
   point the executor at its socket to enable elevation.
6. **Client**: coordinator URL plus master token in the
   environment, below.

Exact variable names and requirements:
[`.llms/runtime.md`](.llms/runtime.md).

## Client usage

```sh
export MUSECUTOR_BASE_URL=https://coordinator.example.com
export MUSECUTOR_BEARER_TOKEN=...   # from your secret store; env only, never argv

# Request a session. Polls until a human approves or denies
# it in the UI. On approval, prints session metadata as JSON
# (machine, user, expiry, remaining lifetime, sudo, jti);
# the token and session seeds go only into the session file.
musecutor-client start-session myhost alice \
  --session-file session.json "inspect the failing service"

# Run one command. Every command carries its own one-sentence
# purpose, recorded in the audit log.
musecutor-client run-command session.json \
  "check service status" -- systemctl status myservice
```

`--base-url` is a global option (or `MUSECUTOR_BASE_URL`).
Subcommands:

- `start-session [--sudo] [--ttl SECS] --session-file <path>
  <machine> <user> <purpose...>` — request and poll. Session
  file is created `0600`, never overwritten, no default path.
- `run-command [--elevate] [--plain] [--detach]
  [--timeout-secs SECS]
  [--cwd PATH] [--env KEY=VALUE]... <session.json>
  <purpose...> -- <argv...>` — run one command. Default output
  is one JSON line (exit code/signal, capped stdout/stderr,
  truncation and binary flags, byte counts, SHA-384s);
  `--plain` streams exact bytes like a local command.
  `--elevate` runs as root via the helper and needs a
  sudo-approved session. `--cwd`/`--env` are recorded exactly
  in the audit log — never pass secrets via `--env`.
  Exit codes: the command's own on normal exit; 120 transport
  failure, 121 refused before execution, 122 incomplete
  output, 124 timeout, 125 cancelled/revoked, 126 executor
  refusal, 128+signal, 1 local failure.
- `job-status <session.json> <purpose...> -- <job-id>`,
  `job-output [--offset BYTES] ...`,
  `job-kill [--force] ...` — poll, read stored
  output from a byte offset, and signal a detached job
  started by `run-command --detach`, which prints the job
  record as JSON.
- `curl-command [--elevate] [--timeout-secs SECS] [--cwd PATH]
  [--env KEY=VALUE]... <session.json> <purpose...> --
  <argv...>` — print the equivalent single-use curl command
  instead of sending it. Contains the capability token and a
  fresh proof, never the session seeds; treat as a credential
  until used, run promptly.
- `upload [--overwrite] [--mode OCTAL] [--transfer-id ID]
  <session.json> <purpose...> -- <local-source>
  <absolute-destination>` — destination parent must exist;
  existing destination refused without `--overwrite`. A
  failure names the transfer ID; re-running with that
  `--transfer-id` and identical parameters resumes from the
  executor's retained offset.
- `download [--overwrite] [--mode OCTAL] [--max-bytes BYTES]
  [--transfer-id ID] <session.json> <purpose...> --
  <absolute-source> <local-destination>` — bytes land only
  after size and SHA-384 verify. Without `--max-bytes` any
  size is accepted. Resume works like upload, from the
  retained temp file.

## Approval UI

Pending requests, live sessions with revocation, connected
executors, and the audit log. The approval UI is a
hand-rolled single-page app under `/ui/next/` behind the
login, with live updates over a WebSocket invalidation feed
(`/ui/next/events`) and JSON snapshots/actions under
`/ui/next/api/`; approval links in notifications land on its
request screen, and the coordinator root and the old
server-rendered entry points (`/ui/pending`, `/ui/sessions`,
`/ui/audit`, `/ui/executors`, `/ui/requests/{id}`) redirect
to the equivalent next-UI screens, preserving request deep
links. The server-rendered pages remain reachable for
fallback and testing by appending `?legacy=1` to those
paths, with their form actions unchanged; deleting them is
a separate later step, taken only after the cutover has
proven itself in use. Both surfaces share the same approval
core, session, and CSRF discipline, and neither may drift
in approval behavior while both exist.

The next UI, from sanitised fixture data:

![Pending session requests](docs/screenshots/next-ui/01-pending-dark.png)

![Sessions](docs/screenshots/next-ui/03-sessions-dark.png)

![Connected executors](docs/screenshots/next-ui/05-executors-dark.png)

![Audit log](docs/screenshots/next-ui/04-audit-dark.png)

## Documentation

- [`protocol.md`](protocol.md) — wire protocol: all data
  structures, commands, transactions, limits, error taxonomy.
- [`.llms/`](.llms/) — design and implementation notes kept
  current with every change: architecture, security model,
  flows, runtime requirements, plan.

This repo is deployment-agnostic: no deployment files, no
assumed reverse proxy, container runtime, or supervisor.

## License

Apache-2.0 only. Copyright 2026 Gergo Ertli. See
[`LICENSE`](LICENSE).
