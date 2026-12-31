# musecutor protocol

This document specifies the wire protocol between all musecutor
components: the client, the coordinator (server), per-host
executors, and the optional root helper, plus the OIDC approver
flow. It describes the protocol as implemented at
`PROTOCOL_VERSION = 4`; field names, reason strings, and numeric
limits are taken from the source (`crates/protocol`,
`crates/server`, `crates/executor`, `crates/client`). Internal
design truth, including rationale and rejected alternatives,
lives in [`.llms/`](.llms/); deployment requirements live in
[`.llms/runtime.md`](.llms/runtime.md). Where this document and
the code disagree, the code is right and this document is a bug.

Conventions used below:

- All JSON objects on the wire reject unknown fields
  (`deny_unknown_fields`) unless stated otherwise. A field typed
  `T | null` may be absent or `null` on input; on output,
  `Option` fields serialize as `null` when absent unless the
  field is documented as skipped when absent.
- Binary values in JSON are unpadded base64url
  (`Base64UrlUnpadded`) unless stated otherwise (hex, or JSON
  arrays of byte numbers in coordinator request records).
- Times are Unix seconds (`i64`) unless stated otherwise.
- "Refused" means the request is rejected before the protected
  action runs; refusals never execute anything. Where a
  nonce is involved, a proof that fails verification never
  burns its nonce; a valid proof refused after verification
  burns it only in the enumerated post-recording cases
  (section 5).

## 1. Actors and topology

| Actor | Binary | Role |
| --- | --- | --- |
| Client | `musecutor-client` | Agent-side. Holds the master token (env only) and per-session signing seeds. Requests sessions, runs commands, transfers files. |
| Coordinator | `musecutor-server` | Public endpoint. Session-request API, OIDC approval UI, token issuer, session registry, command/transfer relay, coordinator audit store. Exactly one process per deployment. |
| Executor | `musecutor-executor` | One instance per `(machine, user)`, running as that Unix user, no listening port. Dials out to the coordinator, independently verifies every dispatch, enforces local policy, executes, audits locally before executing. |
| Root helper | `musecutor-root-helper` | Optional, per host, runs as root. Re-verifies elevated commands itself and runs them as root. Unix socket only, no network listener. |
| OIDC issuer | external | Authenticates approvers for the UI; issues ID tokens carrying group membership and authentication context. |
| Approver | human | Member of the `admins` group at the OIDC issuer. Approves or denies session requests in the UI; sudo approval needs a fresh second factor. |

```text
                 HTTPS (JSON / NDJSON)            WSS + Noise XK
  client ───────────────────────────────▶ coordinator ◀─────────────── executor
     │  master token (request only)         │  ▲                        │  │
     │  session token + proof (execute)     │  │ OIDC code flow         │  │ Unix socket
     │                                      ▼  │                        ▼  │ NDJSON
     │                                   approver (browser)          root helper (root)
     └── session file (0600): token + session seeds, never sent
```

Topology facts:

- The executor always dials out; nothing connects to it. The
  coordinator never initiates a TCP connection to a host.
- The coordinator serves plain HTTP and terminates no TLS
  itself; a deployment puts TLS (and per-IP rate limiting,
  section 13) in front of it. The client requires `https://`
  base URLs (`http://` only to loopback) and the executor
  requires `wss://` channel URLs (`ws://` only to loopback).
- Six binaries ship from four crates; `musecutor-keygen`
  (issuer ceremony) and `musecutor-channel-keygen` (Noise
  static keypair) are offline tools, section 11.4.
  `crates/protocol` is the shared library: types, hybrid JWS,
  proof of possession, channel messages.

### 1.1 Trust boundaries

- **Master token.** A static bearer token whose SHA-384 hash
  the coordinator stores. It can only *request* and *poll* a
  session. It cannot approve, and it cannot execute anything.
  It is presented only on session create/poll, never on
  command or transfer routes.
- **Session token.** A dual-signed capability (section 4)
  scoped to exactly `{machine, user, sudo}` with a short
  lifetime. Possession of the token alone is not enough: every
  command, transfer start, and transfer chunk needs a proof of
  possession of the session signing keys bound into the token
  (section 5; a chunk presents the proof without the token,
  section 6.4), and the coordinator checks its server-side
  registry on each of those uses, so revocation is immediate
  at the coordinator. Continuation frames after admission
  carry no per-frame proof.
- **Coordinator.** Trusted to relay faithfully and to enforce
  approval/registry policy, but *not* trusted with execution
  authority: the executor re-verifies the issuer signatures,
  claims, session-key binding, and proof itself for
  non-elevated dispatches and transfer starts, and the helper
  does so for elevate-flagged commands, which the executor
  forwards unverified; continuation frames carry no
  per-frame proof. Compromise is level-dependent. A relay-only
  compromise without the issuer signing seeds cannot forge a
  session and cannot alter a command, purpose, or transfer
  body without invalidating the proof hash the executor
  checks; it can only relay, withhold, delay, drop, or
  observe traffic. The coordinator process, however, holds
  online issuer signing seeds to mint approvals, so
  compromise of that process or its seeds can mint valid
  sessions and bypass registry policy. Executor and helper
  re-verification stops unsigned or altered dispatches, not
  validly signed ones; minted sessions remain bounded by
  executor/helper local policy, scope, lifetime caps, and
  audit (see `.llms/security.md` for compromise levels).
  Download integrity relies on relay faithfulness for the
  bytes in flight (section 10.5).
- **Executor.** Trusted for its `(machine, user)` identity:
  its Noise static key is pinned in the coordinator allowlist
  (section 7.2). Channel identity is never authorization;
  every command and transfer-start dispatch is authorized by
  token + proof, not by which channel it arrived on;
  continuation frames are bound to the admitted relay and
  authenticated instance, with no per-frame proof. The executor refuses to run as uid 0
  and refuses if its configured user does not match its
  process uid/gid.
- **Root helper.** The only component that runs commands as
  root. It trusts nothing from the executor: it re-verifies
  token, claims, proof, allowlist, and peer credentials
  itself (section 9). The executor verifies the helper's peer
  uid is 0 before sending it a replayable sudo proof.
- **Approver / OIDC issuer.** Approval authority is group
  membership (`admins`) plus, for sudo, fresh second-factor
  authentication (section 6.3). There is no per-approver
  allowlist beyond the group.
- **Client host.** The session file contains the token and
  both session seeds; whoever reads it can act as the session
  until expiry or revocation. It is mode `0600`, never
  overwritten, and validated on every read (section 12.2).

## 2. Versioning and lockstep

- Coordinator, executors, helper, and client upgrade in
  **lockstep**. There is no mixed-version compatibility
  promise and no negotiation.
- The wire version is `PROTOCOL_VERSION: u32 = 4`
  (`crates/protocol/src/channel.rs`), separate from the
  package version. It is bumped on any wire-incompatible
  frame change; version 4 raises the WebSocket
  message/frame caps to one maximum Noise message
  (65535 wire bytes, 65519 plaintext bytes) for binary
  transfer pieces, where version 3 capped the wire at
  32784 bytes. The greeting framing is unchanged, so a
  version-3 peer is refused by name from its announced
  version. Version 4 is unchanged by the removal of the
  JSON transfer piece frame (#834): transfer pieces are
  binary only, and an old JSON `transfer_chunk` frame is
  an unknown frame type, refused as malformed like any
  unknown frame. `0` is reserved for pre-field peers: a
  missing
  `protocol_version` field parses as `0` and is refused by
  name.
- Every binary reports `--version` as
  `<name> <version label> (<git hash> <commit date>)`, the
  date in UTC with a `Z` suffix; missing build
  metadata reports `unknown`. The label is
  `v<package version> pre-release` for untagged builds
  (for example `v1.0.0 pre-release`); only a tagged release
  build, which sets `MUSECUTOR_VERSION_LABEL` to the tag at
  build time, prints the bare tag (for example `v1.0.0`).
  The label is build identity, not wire data: `hello` and
  `welcome` carry the bare package `version` string.
- Executor `hello` and coordinator `welcome` frames carry both
  the package `version` string and the wire
  `protocol_version`. On mismatch the coordinator sends a
  `refused` frame (section 7.4) with
  `reason: "protocol_version_mismatch"` and the expected and
  actual versions, then drops the connection. An executor that
  receives a `welcome` with a different `protocol_version`, or
  a `refused` frame, fails the connection attempt with an
  error naming both versions; lockstep upgrade is required.
- The helper protocol has no version field; the request tag
  `execute_streaming` is the compatibility gate (a
  pre-streaming helper refuses it as an unknown tag).

## 3. Cryptographic building blocks

| Purpose | Algorithm | Notes |
| --- | --- | --- |
| Session token signatures | Ed25519 (`EdDSA`) **and** ML-DSA-65, AND-combined | JWS General JSON, section 4. No OR, no fallback, no negotiation. |
| Proof-of-possession signatures | Ed25519 **and** ML-DSA-65, AND-combined | Section 5. |
| Session-key binding | SHA-384 hybrid thumbprint | Section 4.3. |
| Body / file / output hashing | SHA-384 | Proof body hash, transfer hashes, output hashes. |
| Executor channel | Noise XK, `Noise_XK_25519_ChaChaPoly_BLAKE2s` | X25519 + ChaChaPoly + BLAKE2s, section 7. |
| Master token storage | SHA-384 hash, constant-time compare | Coordinator stores only the 48-byte hash (96 hex chars in config). |

Key sizes: Ed25519 public key 32 bytes, signature 64 bytes;
ML-DSA-65 public key 1952 bytes; session and issuer seeds 32
bytes each; X25519 static keys 32 bytes; SHA-384 outputs 48
bytes. ML-DSA-65 signing is deterministic with an empty
context string everywhere it is used. Ed25519 verification is
`verify_strict` (weak-key and malleability rejection). Both
signature halves are always evaluated, so timing does not
reveal which half failed.

## 4. Session token

### 4.1 Format

The token is a JWT claims object in JWS General JSON
Serialization with exactly two signature entries, one
`alg: "EdDSA"` and one `alg: "ML-DSA-65"`. There is no compact
JWS form and no composite `alg`. The token is roughly 5 KB of
JSON and travels in POST bodies, never in a header or URL.

```json
{
  "payload": "<base64url claims JSON>",
  "signatures": [
    {"protected": "<base64url header JSON>", "signature": "<base64url>"},
    {"protected": "<base64url header JSON>", "signature": "<base64url>"}
  ]
}
```

- The token object has exactly `payload` and `signatures`;
  each entry has exactly `protected` and `signature`; each
  protected header has exactly `alg`, `kid`, `typ`, with
  `typ: "JWT"`. Unknown fields anywhere are rejected, which
  also rejects `jku`, `x5u`, `jwk`, `crit`, `x5c`, `x5t`, and
  unprotected `header` members.
- Both entries must resolve to the same `kid`; mixed-kid
  tokens are refused. One entry must be `EdDSA` and the other
  `ML-DSA-65`; duplicates or any other `alg` are refused.
  Entry order is not significant on verification (the issuer
  emits EdDSA first).
- The signing input per entry is the ASCII string
  `{protected}.{payload}`.
- Claims are decoded and validated **only after both
  signatures verify**. A token that fails either signature
  yields one undifferentiated signature error.

### 4.2 Claims

The claim set is exactly these fields; there are no others.
In particular the purpose is *not* a claim — it lives in the
per-request proof.

| Claim | Type | Meaning |
| --- | --- | --- |
| `iss` | string | Issuer name from coordinator config (default `"musecutor"`). Not an authority check; trust comes from the configured `kid` + keys + registry. |
| `aud` | string | Audience; must equal `machine`. |
| `machine` | string | Target machine (scope). |
| `user` | string | Target Unix user (scope). |
| `sudo` | bool | Session may elevate (scope). |
| `iat` | i64 | Issued-at, Unix seconds. |
| `exp` | i64 | Expiry, Unix seconds. |
| `jti` | string | Session id: 16 random bytes, unpadded base64url (22 chars), minted by the coordinator at approval. The client never chooses it. |
| `cnf.hybrid_thumbprint` | string | Binding to the session signing keys, section 4.3. |

Validation, applied by every verifier (coordinator, executor,
helper): `iss`, `aud`, `machine`, `user`, `jti` non-empty;
`aud == machine`; `exp > iat`; lifetime `exp - iat` at most
7200 s, or 1800 s when `sudo` is true;
`cnf.hybrid_thumbprint` decodes to exactly 48 bytes;
`iat <= now + 60` (future skew); `now < exp`. Unknown or
duplicate claim fields, including inside `cnf`, are rejected.

### 4.3 Session-key binding (`cnf`)

At session-request time the client generates fresh session
signing keys (one Ed25519 seed, one ML-DSA-65 seed, 32 random
bytes each) and sends the public keys with the request. The
approved token binds them via

```text
hybrid_thumbprint = SHA-384(
    "musecutor/hybrid-session-key/v1" || 0x00 ||
    "Ed25519"   || 0x00 || u32be(32)   || ed25519_public_key ||
    "ML-DSA-65" || 0x00 || u32be(1952) || ml_dsa_65_public_key)
```

encoded unpadded base64url (64 chars) in
`cnf.hybrid_thumbprint`. Who presents the session public
keys depends on the route. A transfer start presents them
alongside the token, and the coordinator requires the
presented keys to equal the registry keys and forwards the
registry keys, never the caller's, in the dispatch. A
command presents no session keys: the coordinator takes
them from the registry record and forwards those in the
dispatch. An transfer chunk presents neither token nor keys
(section 6.4). Each verifier that receives keys recomputes
the thumbprint and requires equality with `cnf` before
checking the proof.

### 4.4 Issuer keys and rotation

- The issuer keypair is hybrid: one Ed25519 seed and one
  ML-DSA-65 seed under one `kid`. Verifiers configure the
  current verifying key (`kid` + both public keys) and
  optionally one **previous** verifying key. Overlap is
  exactly two kids, never a chain: a previous key may not
  itself have a previous, and the two kids must differ.
- Minting always uses the current kid. Planned rotation:
  configure the old key as previous everywhere while minting
  with the new kid, remove the previous key after live
  sessions expire; removing it is a hard cutover for tokens
  under that kid. Emergency rotation: new kid and both
  halves, no previous; this invalidates all live sessions.
- Issuer public-key files are raw bytes (32 / 1952), must be
  regular files owned by root or the process euid and not
  group/other-writable. Signing seeds and channel private
  keys are owner-only files (section 11.3); all-zero seeds
  are refused at load.

## 5. Proof of possession

Every session create, poll, command, transfer start, and
transfer chunk carries a proof of possession (PoP): a
dual-signed statement binding the request to the session keys
and to exactly one route, body, purpose, and moment.

```json
{
  "payload": {
    "jti": "string",
    "method": "POST",
    "path": "/v1/commands",
    "body_sha384": "<base64url SHA-384 of the exact signed body bytes>",
    "iat": 0,
    "nonce": "<base64url, 16..=32 bytes>",
    "purpose": "one sentence",
    "elevate": true
  },
  "ed25519_signature": "<base64url>",
  "ml_dsa_65_signature": "<base64url>"
}
```

- `payload` has exactly the seven fields shown; `elevate` is
  present only when `true` (absent means false). The proof
  object has exactly `payload`, `ed25519_signature`,
  `ml_dsa_65_signature`.
- Signing input is `"musecutor/pop/v1\0" || payload JSON`.
  Both signatures are required (AND), same algorithms and
  strictness as the token.
- `purpose` is one sentence: non-empty after trimming, no
  newline or carriage return, at most 280 characters. It is
  recorded in every audit log the request touches.
- `nonce` decodes to 16..=32 bytes; the client sends 16
  random bytes. Replay scope is the `(jti, nonce)` pair; the
  same nonce under a different `jti` is not a replay.
- Freshness: `iat` must satisfy `now - 60 <= iat <= now + 60`
  at every verifier (60 s maximum age, 60 s future skew;
  edges are accepted).

Verification order at each verifier: payload shape and
purpose validation; exact match of `jti`, `method`, and
`path` against the expected context for the route (table
below); freshness; body-hash equality; both signatures; and
only then nonce check-and-record. A forged or otherwise
invalid proof therefore never burns a nonce, and neither
does a refusal decided before recording (intake limits,
shape and presented-key checks, a duplicate session-create
request ID, and the still-active re-check that shares the
recording lock). Recording is the replay gate, so it
precedes dispatch: a valid proof refused after recording
has burned its nonce and a retry needs a fresh proof. The
post-recording refusals are exactly: on the command route,
the second still-active re-check across relay registration,
a full or duplicate relay registration, and dispatch
refusals (`dispatch_queue_full`, `executor_offline`,
`elevation_unavailable`); on a transfer start, the second
still-active re-check, a duplicate live transfer (`duplicate`), a full relay
registry, and dispatch refusals (`dispatch_queue_full`,
`executor_offline`); on a transfer chunk, range
validation after chunk proof verification and dispatch
refusals. Executor and helper nonce recording is
a second gate behind the coordinator's, so a refusal there
likewise consumes the already-recorded proof. Nonce stores: the coordinator
persists nonces in SQLite; executor and helper keep
memory-only stores capped at 8192 entries, failing closed at
the cap with no eviction (a restart forgets, bounded by the
60 s + 60 s freshness window). Nonces are pruned once older
than maximum age plus skew.

Expected proof contexts:

| Request | `jti` | `method` | `path` | Signed body bytes | `elevate` |
| --- | --- | --- | --- | --- | --- |
| Session create | `request_id` | `POST` | `/v1/session-requests` | Canonical JSON of the request `body` object | must be false |
| Session poll | `request_id` | `POST` | `/v1/session-requests/{request_id}/poll` | The `request_id` raw bytes | must be false |
| Command | token `jti` | `POST` | `/v1/commands` | Canonical JSON of the `command` object | true only in a sudo session |
| Transfer start | token `jti` | `POST` | `/v1/transfers` | Canonical JSON of the start body (section 10.1) | must be false |
| Transfer chunk | token `jti` | `POST` | `/v1/transfers/{transfer_id}/chunks` | Canonical chunk metadata (section 10.2) | must be false |
| Download complete | token `jti` | `POST` | `/v1/transfers/{transfer_id}/complete` | Canonical `{"transfer_id"}` (section 10.2) | must be false |

"Canonical JSON" means the verifier re-serializes the parsed
structure and hashes that; the client signs the same
re-serialization. Purpose binding: create and poll proofs
must carry the stored request purpose; chunk proofs must
carry the transfer-start purpose; command and transfer-start
purposes are free per request (within the purpose rules).


## 6. Session lifecycle

### 6.1 Request

The client generates session keys and a `request_id` (16
random bytes, unpadded base64url), reserves the session file
(section 12.2), and posts the create request (section 8.2).
The coordinator checks, in order: bearer master token
(SHA-384, constant-time); the global create rate limit (one
accepted attempt per 10 s across the whole server, recorded
once the master token passes, before further validation);
field formats; machine/user allowlists; TTL bounds; purpose;
key lengths; proof; nonce; then inserts a `pending` row.
A duplicate `request_id` is `409 duplicate`. Multiple pending
requests may exist. A pending request expires 300 s after
creation; expiry is applied lazily when requests are touched
(there is no background sweeper). An optional Discord webhook
notification with an approval link is fired asynchronously;
notification failure never blocks or approves anything.

TTL: `ttl_secs` absent means 1800 s. The requested TTL must
satisfy `0 < ttl <= 7200`, or `0 < ttl <= 1800` for sudo;
otherwise `400 {"error":"ttl"}`. The approver may narrow the
TTL (and drop sudo) at approval, never widen either.

### 6.2 Poll

The client polls every 5 s, up to 60 attempts (5 minutes,
matching the pending lifetime), each attempt with a fresh
proof. Transient failures (transport errors, HTTP 429 or
5xx) are retried within the budget; other errors are
terminal. The poll response carries the stored request record
and, only when the request is approved, the registry row is
`active`, unexpired, and holds a token, the token itself.
Denied and expired requests never yield a token. Polling
after revocation returns `token: null`.

### 6.3 Approval and denial

Approval happens in the browser UI (section 8.6) behind OIDC
login. The approver's ID token must carry the `admins`
group. Approving a sudo session additionally requires a
**fresh second factor**: `auth_time` within `[-60, 300]` s
of now, an `amr` intersecting `{totp, webauthn, mfa}`, and,
when a two-factor `acr` is configured, an asserted `acr`
exactly equal to it. A stale-sudo approval redirects through
a fresh login (`prompt=login`, `max_age=300`, configured
`acr_values`). Sudo approval also requires a matching
executor to be connected with elevation available at approval
time.

Approval is narrowing-only: the approved TTL must be
`0 < ttl <= requested ttl`, and sudo may be approved only if
requested. On approval the coordinator mints the `jti` and
claims (section 4.2), dual-signs the token, and in one
database transaction inserts the registry row
(`status: "active"`, with approver subject, `auth_time`,
`amr`, and `acr` recorded) and flips the request
`pending -> approved`; if the flip does not affect exactly
one row the transaction rolls back. Denial flips a pending
request to `denied`; denied or expired requests cannot later
be approved.

### 6.4 Registry verification on every use

Verification differs by route; there is no single uniform
check. For a command and a transfer start, which both
present the token, the coordinator verifies: both issuer
signatures; claims validity at `now`; a registry row exists
and matches exactly (`status: "active"`, machine, user,
sudo, `cnf_thumbprint`, `expires_at` equal to the claims);
the session-key binding, from the registry keys for a
command (which presents no session keys) and additionally
requiring the presented keys to equal the registry keys for
a transfer start; and the proof (section 5) against the
registry keys. For a transfer chunk, which presents no
token and no session keys, the coordinator instead takes
the `jti`, purpose, and session keys from the transfer
admitted at start and verifies: a registry row for that
`jti` is still `active` and unexpired, the registry keys
thumbprint to the row's `cnf_thumbprint`, and a fresh proof
bound to that `jti`, the chunks route, and the start
purpose, with elevation refused. In each case the registry
is re-checked under lock together with nonce recording,
and for command and transfer starts again across relay
registration and dispatch, so a revocation racing
verification or dispatch refuses the request; the first
re-check refuses before recording and does not burn the
nonce, the second is a post-recording refusal and does
(section 5). Any failure is
`401 {"error":"unauthorized"}` unless a more specific code
applies (section 8.7).

### 6.5 Revocation and expiry

Revocation (UI, section 8.6) marks the registry row
`revoked` and clears the stored token, then cancels
in-flight work for the session: command relays are dropped
and a `cancel` frame is sent per running command (the client
stream ends with a `session_revoked` error record, section
8.4); transfer state is dropped with a `cancelled` abort
dispatched per transfer. Later commands, transfers, and chunks
for the `jti` are refused `401`. Poll returns no token.

Session expiry is derived, never stored as a status flip:
effective status is revoked, else expired when
`now >= expires_at`, else active. The stored token is
cleared lazily after expiry. In-flight transfers stop at
session expiry (the next chunk proof refuses, and idle
expiry deletes executor temp/state); a
running command's timeout is clamped to the session's
remaining lifetime at dispatch (section 9.2), so no command
outlives its session by design.

Retention (lazy pruning): expired/denied request rows are
deleted 7 days after creation; approved registry rows 30
days after expiry, then their request rows; coordinator
audit rows are never pruned by code; nonces are pruned past
the freshness window. Executor and helper audit logs are
never pruned by code (section 11).

## 7. Executor channel

### 7.1 Transport

The executor connects to `GET /v1/channel` on the coordinator
and upgrades to WebSocket. Each WebSocket binary message
carries exactly one Noise message: during the handshake,
one handshake message; afterwards, one encrypted channel
message. A JSON channel
frame (section 7.4) — `hello`, `welcome`, and `refused`
included — is one Noise message whose plaintext is at
most 32768 bytes; that JSON cap is enforced at encode,
before a nonce is consumed, and an oversize JSON
plaintext arriving in a Noise message refuses on receipt.
The maximum Noise wire message is 65535 bytes including
the 16-byte ChaChaPoly tag, so the maximum channel
plaintext is 65519 bytes (a full binary transfer piece,
defined in section 7.4, fills it exactly, and transfer
pieces travel that way in both directions, #830, #831;
there is no JSON transfer piece frame, #834).
WebSocket message and frame
size caps at both ends equal 65535 bytes. A decrypt or
parse failure drops the connection. Encode/encrypt
failure on a dispatch or transfer frame cancels that
relay so the client fails fast.

The 65535-byte cap applies before registration as well,
so a pre-registration peer can make either side buffer
one 65535-byte WebSocket message where the old cap
allowed 32784 bytes. On the coordinator that increase is
bounded by the admission gate below (only permit holders
hold upgraded sockets) and the handshake deadline; on the
executor, by its single pin attempt under the same
deadline, before any `welcome` is trusted.

Admission is gated before upgrade: at most 32 concurrent
handshakes, excess connections queue FIFO (at most 64
waiters, at most 20 s), beyond that `503 {"error":"busy"}`.
The whole pre-registration phase — WebSocket connect, Noise
handshake, `hello`, allowlist check, `welcome` — is bounded
by a 15 s handshake deadline at both ends.

### 7.2 Noise XK handshake and identity

The pattern is `Noise_XK_25519_ChaChaPoly_BLAKE2s` (three
messages, empty handshake payloads). The executor is the
initiator and pins the coordinator's static public key,
optionally with one backup pin: pins are tried in order,
each attempt a fresh WebSocket and handshake under its own
15 s deadline; a backup equal to the primary refuses
startup. The coordinator is the responder and learns the
executor's static key from the handshake (XK sends it
encrypted in message 3, after responder authentication).

Identity is the allowlist: the coordinator maps
`(machine, user)` to one or more pinned executor static keys
configured at startup (config format
`machine/user=hexkey,hexkey;...`, keys 64 hex chars); the
handshake only proves possession of a configured pin and no
key is learned or trusted on first use. The same key may not
appear twice for one instance or for two instances; distinct
keys per instance are the rotation overlap (add new,
overlap, remove old). Revoking or rotating a pin is a
configuration change that takes effect on coordinator
restart, not live in a running coordinator. After the
handshake the executor sends `hello` (section 7.4); the
coordinator checks `(machine, user, remote_static_key)`
against the allowlist. Allowlist failure drops the socket
silently, with no frame. Protocol-version mismatch sends
`refused` (section 2). Success sends `welcome` and registers
the connection.

Low-order and all-zero X25519 keys are refused wherever they
are pinned or loaded: allowlist entries, primary and backup
coordinator pins, and private keys whose derived public key
is low-order (RFC 7748 contributory check). Key generation
validates both halves.

### 7.3 Registration, supersede, keepalive

The registry holds one live connection per `(machine,
user)`, each registration stamped with a monotonically
increasing generation, elevation availability, protocol and
package versions, connect time, and last-seen time.
Reconnecting the same instance **supersedes** the previous
connection: its pump is signalled to exit, and a coordinator
audit row records the supersede. Unregistration only applies
if the generation is still current.

Inbound stream/transfer frames must come from the instance
the relay was admitted for; frames from a wrong instance are
dropped unacknowledged and logged, and a `stream_final`
additionally requires its audit `machine`/`user` to equal the
source and its audit `jti` to equal the relay's session.
Frames from a reconnected generation of the same instance are
accepted (generation is a currency check, not an identity).
Unknown command/transfer frames are never acknowledged,
except an unknown-command `stream_final`, which is
acknowledged (`ack`) but records no audit row. A decrypt or
JSON parse failure drops the connection.

Keepalive is executor-driven: an empty WebSocket ping every
30 s; the first unanswered ping sets a 20 s pong deadline
that later pings do not extend; any inbound pong, ping, or
decrypted frame clears it; expiry enters reconnect backoff.
Channel `ping`/`pong` frames (section 7.4) are answered in
kind. Both sides detect inactivity: the coordinator
enforces a 60 s inactivity deadline on a registered
channel — any inbound frame, binary channel frame or
WebSocket ping, resets it and advances last-seen — and
expiry closes the channel, unregisters the executor, and
starts the disconnect grace below, exactly like a socket
error. 60 s is two missed pings, tolerating a ping delayed
behind bulk frames; without it a vanished executor (no
FIN/RST) would only be noticed by TCP errors or a reverse
proxy's read timeout. The deadline is operator config
(`MUSECUTOR_CHANNEL_INACTIVITY_DEADLINE_SECS`), local only,
defaulting to 60 s. The coordinator never initiates pings.
Each pump socket send is bounded at 30 s and
observes the supersede close signal during the send, so a
dead peer cannot park the pump; a frame that fails to
encode is dropped loudly with its real cause (serialization
failure versus frame cap), and a dropped control frame
(cancel, abort, ack) is logged as such, never silent.

Reconnect uses exponential backoff: 1 s doubling to a 60 s
cap, no jitter; a default-route change (polled every 5 s)
interrupts backoff and retries immediately. State that
survives reconnects on the executor: running commands and
transfers (a channel drop alone cancels neither), the cancel
registry, the nonce store, retained unacknowledged chunks
and finals. On reconnect, before normal traffic, the
executor resends, in order: outcomes finished while
disconnected (at most 16 drained), retained unacknowledged
stream chunks in original emission order, stream frames
queued while disconnected (at most 64 drained, the
retained-chunk cap), and retained unacknowledged stream
finals; anything past those bounds goes through the normal
channel loop, so a refilling producer cannot starve the
finals resend or delay loop entry. Executor writer sends
are likewise bounded at 30 s per frame.
Coordinator-side, a command relay waits at most the command
cap plus 10 s (130 s) for its final, then ends the client
stream with `accepted_no_result` and sends `cancel`.

Executor disconnect is handled separately from that deadline
(`EXECUTOR_DISCONNECT_GRACE`, 15 s). When the channel pump
for the current connection unregisters an instance, the
coordinator schedules a check after the grace, tagged with
that connection's generation; a superseded pump unregisters
nothing and schedules nothing, an instance that reconnects
inside the grace is untouched, and the check fires only
while the current absence is still that generation's
disconnect, so each disconnect owns its full grace and a
recovered drop's timer never truncates a later absence's
resume window. A transient drop therefore still resumes
as above. If the instance
is still absent after the grace it is treated as dead: its
in-flight command relays end with an `executor_disconnected`
error record (section 8.4, client transport exit 120) and
its transfer relays end through their closed relays,
instead of waiting out the 130 s relay deadline. Held
uploads are not relays and stay resumable under a fresh
session (section 10.3). Failing the relay does not kill
anything on the executor — the coordinator cannot reach it;
a command on a live but partitioned executor keeps running,
bounded by its own 120 s cap, and its audit completion is
written there. If the executor itself died, its process
group is orphaned and likewise bounded only by that cap;
bounding the whole tree needs a cgroup kill, which is
deployment shape, not protocol.

Outbound frames pass through a priority queue at both ends
(lower class first, FIFO within a class, no preemption of a
frame being written):

| Class | Frames |
| --- | --- |
| 0 | `hello`, `welcome`, `refused`, `ack`, `stream_ack`, `transfer_abort`, `transfer_complete`, `cancel`, `ping`, `pong` (and WebSocket ping/pong on the executor) |
| 1 | `stream` |
| 2 | `stream_final` |
| 3 | `dispatch`, `upload_start`, `download_start`, `transfer_started`, `transfer_range`, `transfer_offer` |
| 4 | binary transfer pieces |
| 5 | `transfer_ack` |

### 7.4 Frame catalogue

Frames are JSON objects tagged by `type`, snake_case,
unknown fields rejected, carried as Noise transport
plaintext, at most 32768 bytes of JSON in one Noise
message. Direction: E = executor to coordinator,
C = coordinator to executor.

Transfer pieces are binary in both directions (#824,
#827, #830, #831, #834), byte-exactly: one piece is one
Noise transport message in one WebSocket binary message,
and its plaintext is
`[0x00][envelope_len][envelope JSON][raw tail]`, where
`0x00` is a single prefix byte, `envelope_len` is a u16
big-endian count of the envelope JSON bytes that follow
it, the envelope is exactly
`{"type":"binary-transfer","transfer_id":string,"offset":u64,"length":u64}`
(no other fields) and at most 1024 bytes, and the raw
tail is at least 1 byte whose byte count equals
`length` exactly. The whole plaintext (prefix byte,
length prefix, envelope, and tail together) is at most
65519 bytes: the maximum Noise wire message is 65535
bytes including the 16-byte ChaChaPoly tag, so the
maximum plaintext is 65535 - 16 = 65519 bytes, and a
full piece fills it exactly, with a raw tail of
`65519 - 3 - envelope_len` bytes (the tail alone is
never 65519 bytes), encrypting to exactly 65535 wire
bytes. The leading plaintext byte classifies the
message: `0x00` selects the binary piece decoder and
`{` selects the JSON frame decoder; classification
never depends on the envelope cap or the length-prefix
value. Every other leading byte, an empty plaintext, a
truncated header, envelope, or tail, an envelope over
1024 bytes, an envelope with a wrong `type`, a missing
or unknown field, or an empty `transfer_id`, and a
`length` that does not equal the tail byte count refuse
as malformed: nothing is dispatched from the message
and the connection drops, as for a decrypt or JSON
parse failure. An old JSON `transfer_chunk` frame is an
unknown frame type and refuses the same way; protocol
version stays 4. Pieces carry no per-piece proof:
channel membership is the authentication inside, the
transfer start is verified by the executor itself, and
the whole-file SHA-384 is verified before an upload
lands. The coordinator streams an accepted upload chunk
body into exact-fill pieces as it arrives (#833; 65
pieces per 4 MiB chunk, the final piece of a ragged
chunk carrying the remainder) and the executor feeds
them to its exact-offset upload receiver. The executor
serves a download range as exact-fill pieces (65 per
4 MiB range, ragged final piece) followed by the range
`transfer_ack`, through its outbound priority queue
where pieces rank class 4, below control and above the
class-5 acknowledgement, so the acknowledgement never
overtakes its pieces; the coordinator streams the raw
tails into the chunk body, preserving
exact-continuation and stray-piece handling.

| `type` | Dir | Fields |
| --- | --- | --- |
| `hello` | E | `machine: string`, `user: string`, `elevation_available: bool`, `version: string`, `protocol_version: u32` (default 0) |
| `welcome` | C | `now: i64`, `version: string` (default `""`), `protocol_version: u32` (default 0) |
| `refused` | C | `reason: string`, `expected_protocol_version: u32`, `actual_protocol_version: u32` |
| `dispatch` | C | `command_id: string`, `request: CommandRequest` |
| `stream` | E | `command_id: string`, `chunk: StreamChunk` |
| `stream_final` | E | `command_id: string`, `stream_final: StreamFinal`, `audit: AuditReport` |
| `cancel` | C | `command_id: string` |
| `stream_ack` | C | `command_id: string`, `ack: StreamAck` |
| `upload_start` | C | `request: UploadRequest` |
| `download_start` | C | `request: DownloadRequest` |
| `transfer_started` | E | `started: TransferStarted` |
| `transfer_range` | C | `transfer_id: string`, `offset: u64`, `length: u64` |
| `transfer_offer` | C | `transfer_id: string`, `offset: u64`, `length: u64` |
| `transfer_ack` | E | `ack: TransferAck` |
| `transfer_abort` | both | `transfer_id: string`, `reason: TransferAbortReason` |
| `transfer_complete` | C | `transfer_id: string` |
| `ack` | C | `command_id: string` (acknowledges a `stream_final`) |
| `ping` | both | `sequence: u64` |
| `pong` | both | `sequence: u64` |

Nested structures:

```json
CommandRequest  = {"token": string, "proof": ProofOfPossession,
                   "command": <command object, section 9.1>,
                   "session_ed25519_public_key": string,
                   "session_ml_dsa_65_public_key": string}
UploadRequest   = {"token": string, "proof": ProofOfPossession,
                   "body": UploadStart,
                   "session_ed25519_public_key": string,
                   "session_ml_dsa_65_public_key": string}
DownloadRequest = same shape, "body": DownloadStart
StreamChunk     = {"stream": "stdout"|"stderr", "offset": u64,
                   "data": "<base64url, at most 18432 raw bytes>"}
StreamFinal     = {"exit_code": i32|null, "timed_out": bool,
                   "cancelled": bool, "signal": i32|null,
                   "stdout_bytes": u64, "stderr_bytes": u64,
                   "stdout_sha384_hex": string,
                   "stderr_sha384_hex": string}
StreamAck       = {"stream": "stdout"|"stderr", "next_offset": u64}
AuditReport     = {"jti": string, "machine": string, "user": string,
                   "sudo": bool, "purpose": string, "command": string,
                   "argv": [string]|null, "at": i64,
                   "rejection_reason": string|null}
TransferAck     = {"transfer_id": string, "next_offset": u64,
                   "landed": bool (default false, omitted when false)}
```

In `AuditReport`, `sudo` says whether the command ran as
root: it mirrors the proof elevate flag, not the session
scope flag. An unflagged command in a sudo session reports
`sudo: false` (the session could have elevated; this
command did not), and an elevate-flagged command reports
`sudo: true`. Refusal reports carry the elevate flag of
the refused dispatch, so an attempted root execution is
visible as such even when verification, policy, audit, or
helper forwarding refused it before it ran; the
`rejection_reason` distinguishes that from a command that
ran. Transfers never elevate and report `sudo: false`.
The same meaning holds for the `sudo` field in
executor/helper audit log entries (section 11.1) and
coordinator audit rows (section 11.2).

In `AuditReport`, `command` is the lossy space-joined argv
rendering kept for display and search, and `argv` is the
exact argv array as presented (#849): `null` for transfers,
for rejections whose presented command had no well-formed
string-array argv, and in reports predating the field
(absent parses as `null`). Argv is carried whole or not at
all: a final frame that cannot fit the JSON frame cap with
argv drops `argv` whole (logged executor-side) rather than
carrying a partial argv or wedging delivery. cwd and env
stay in the executor-local audit log only. The executor
sanity-checks the helper's report argv against the
presented argv exactly, like the rendered command.

`command_id` is `{jti}-{16 random bytes, base64url}`, minted
by the coordinator per dispatch. Chunk `offset` is the byte
offset within that stream from 0 and is the dedup/resume
key: receivers accept only the next-expected offset,
acknowledge duplicates and gaps at their current state, and
never advance past a gap. `signal` is `null` on normal exit,
timeout, cancel, and refusal, which distinguishes signal
death from refusal. Streaming is the only output mode; there
is no whole-output result frame.

Concurrency caps on the channel: at most **4 commands**
executing per executor instance (elevated and unflagged
share the cap; excess dispatches are refused immediately,
section 9.3), at most the configured number of concurrent
transfers (section 10.4), at
most 64 live stream relays and 64 live transfer relays at
the coordinator, relay queues of 8 events with a 5 s offer
deadline (a full queue past the deadline cancels the relay
as stalled).


## 8. HTTP API

### 8.1 Common rules

Every response carries `x-content-type-options: nosniff`,
`referrer-policy: no-referrer`, `x-frame-options: DENY`,
`content-security-policy: frame-ancestors 'none'`, and
`cache-control: no-store`. Error bodies are
`{"error": "<code>"}` unless a richer shape is documented.
Request body caps: session create/poll 32 KiB, command and
transfer start 128 KiB, one client chunk 6 MiB, UI forms 4 KiB;
over-cap bodies are rejected by the framework (413).

The client never follows redirects, validates the base URL
(https, or http to loopback only; no userinfo, query, or
fragment), and sends no headers beyond `Authorization:
Bearer …` (create/poll only) and `Content-Type:
application/json` (command/transfer routes). The master token
is read only from the environment, never argv.

Route catalogue:

| Method | Path | Auth | Success |
| --- | --- | --- | --- |
| GET | `/healthz` | none | 200 `ok`, else 503 `unavailable` |
| POST | `/v1/session-requests` | master token + proof | 201 request record |
| POST | `/v1/session-requests/{request_id}/poll` | master token + proof | 200 poll outcome |
| POST | `/v1/commands` | token + proof in body | 200 NDJSON stream |
| POST | `/v1/transfers` | token + proof in body | 200 JSON record |
| POST | `/v1/transfers/{transfer_id}/chunks` | per-chunk proof | 200 JSON record |
| GET | `/v1/channel` | WebSocket + Noise XK + allowlist | upgraded socket |
| GET/POST | `/ui/…` | OIDC session + CSRF | section 8.6 |

`/healthz` is ready only when the store answers with all
four tables present and the configuration is complete
(allowlisted machines/users non-empty; issuer signing,
OIDC, channel, and notifier groups each all-or-none;
section 12.1).

### 8.2 `POST /v1/session-requests`

Request:

```json
{"body": {
   "request_id": "string, 1..=64 chars, [A-Za-z0-9_-]",
   "machine": "string, 1..=128 chars, [A-Za-z0-9_.-]",
   "user": "string, 1..=64 chars, [A-Za-z0-9_.-]",
   "sudo": false,
   "ttl_secs": 1800,
   "purpose": "one sentence",
   "ed25519_public_key": "<base64url, 32 bytes>",
   "ml_dsa_65_public_key": "<base64url, 1952 bytes>"},
 "proof": { "...": "ProofOfPossession, section 5" }}
```

`ttl_secs` may be `null`/absent (default 1800). Response
201 is the stored request record:

```json
{"request_id": string, "machine": string, "user": string,
 "sudo": bool, "ttl_secs": i64,
 "purpose": string,
 "ed25519_public_key": [32 byte numbers],
 "ml_dsa_65_public_key": [1952 byte numbers],
 "status": "pending"|"denied"|"expired"|"approved",
 "created_at": i64, "expires_at": i64,
 "requestor_ip": string|null, "peer_ip": string|null,
 "discord_message_id": string|null}
```

`ttl_secs` in the record is the effective TTL after the
default; `expires_at` is the pending expiry
(`created_at + 300`); `discord_message_id` is `null` in the
create response (set asynchronously). Client IP resolution
honours `X-Forwarded-For` only from configured trusted
proxies; both client and peer IPs are stored and shown to
the approver.

### 8.3 `POST /v1/session-requests/{request_id}/poll`

Request: `{"proof": ProofOfPossession}`. Response 200:
`{"request": <request record>, "token": string|null}` with
the token rules of section 6.2. An unknown `request_id` is
`400 malformed` (after master-token authentication).

### 8.4 `POST /v1/commands`

Request: `{"token": string, "proof": ProofOfPossession,
"command": <command object, section 9.1>}`. No header auth.
Intake refusals, before dispatch, are JSON (not NDJSON):
command JSON over 16384 bytes or `timeout_secs` outside
`1..=120` is 400
`{"error": "command_too_large"|"timeout_out_of_range",
"max_command_json_bytes": 16384,
"max_command_timeout_secs": 120, "hint": "…"}`; a full relay
queue, an offline executor, or missing elevation is 503
`{"verified": true, "executed": false,
"error": "dispatch_queue_full"|"executor_offline"|
"elevation_unavailable", "message": "<code>: <remedy>",
"machine": string, "jti": string}`. The 400 intake
refusals happen before nonce recording; the 503 dispatch
refusals are post-recording and burn the nonce (section 5).

Success is 200 `application/x-ndjson` with
`x-accel-buffering: no`, one JSON record per line:

```json
{"type": "chunk", "chunk": StreamChunk}
{"type": "final", "stream_final": StreamFinal,
 "audit": AuditReport, "complete": bool}
{"type": "error", "error": "relay_stalled"|"session_revoked"|
 "executor_disconnected"|"accepted_no_result",
 "command_id": string}
```

Zero or more `chunk` records, then exactly one terminal
record (`final` or `error`). `complete` is true when the
bytes received per stream equal the final totals. Client
disconnect dispatches a `cancel` frame to the executor.
`executor_disconnected` ends the body after the 15 s
reconnect grace with the instance still absent (section
7.3); it is a relay failure, not a command cancellation.

### 8.5 Transfer routes

`POST /v1/transfers` body is tagged by `kind`:
`{"kind": "upload", "request": UploadRequest}` or
`{"kind": "download", "request": DownloadRequest}`
(section 10). A refused start is an HTTP error
(section 8.7); an offline executor is 503
`{"verified": true, "dispatched": false, "error":
"executor_offline", "machine": …, "jti": …,
"transfer_id": …}`. Success is one JSON record:
`{"type": "started", "started": TransferStarted}` with
the whole-file size and SHA-384, or a terminal abort
record, or a retryable error record on answer timeout.

`POST /v1/transfers/{transfer_id}/chunks` carries one
client chunk (section 10.2) and answers one JSON record:
`chunk` (download bytes), `ack` (upload wanted offset,
`landed` on completion), `abort`, or a retryable
`error`. Unknown/expired transfer is
`404 {"error": "unknown_transfer"}`; an over-cap chunk
is `400 {"error": "chunk_too_large", "max_chunk_bytes":
4194304}` before proof verification.

### 8.6 Approver UI and OIDC

OIDC authorization-code flow with PKCE S256, confidential
client, scopes `openid profile groups`. Discovery metadata
and JWKS are cached 3600 s (single-flight, 10 s provider
timeout, no redirects); on ID-token verification failure the
cache is invalidated and verification retried once (key
rotation). Pending authorizations expire after 600 s, are
capped at 256 (oldest evicted), and login starts are capped
at 16 concurrent (`503` beyond). The principal is
`{subject, groups, auth_time, amr, acr}`; login requires
`admins` in `groups`, else 401. `return_to` must be a
`/ui/…` path from a restricted charset with no `..`, else it
is dropped (default landing `/ui/next/audit`); no query
string is allowed.

UI session cookie `musecutor_session` (path `/ui`, Secure,
HttpOnly, SameSite=Lax, 15-minute inactivity and absolute
expiry; in-memory store, lost on coordinator restart — API
sessions persist). CSRF cookie `__Host-musecutor_csrf`
(path `/`, Secure, HttpOnly, SameSite=Lax); every UI action
POST carries the token as JSON `csrf`; a bad token is 403
`{"error":"csrf"}` (authenticated but forbidden), checked
after the session (unauthenticated action POSTs answer 401
`unauthorized`).

| Method | Path | Result |
| --- | --- | --- |
| GET | `/ui/login[?fresh&return_to]` | 303 to provider; `fresh` adds `prompt=login`, `max_age=300`, configured `acr_values` |
| GET | `/ui/callback?code&state` | 303 to return path; 401 `unknown state` / `login failed` |
| GET | `/ui/pending`, `/ui/sessions`, `/ui/audit`, `/ui/executors` | 303 to the `/ui/next/…` equivalent (any query string ignored) |
| GET | `/ui/requests/{request_id}` | 303 to `/ui/next/requests/{request_id}` |
| GET | `/ui/next/{pending,sessions,audit,executors}`, `/ui/next/requests/{request_id}` | next-UI app shell (HTML, CSRF token in a meta tag); unauthenticated 303 to login with return path |
| GET | `/ui/next/api/{pending,sessions,audit,running,executors}`, `/ui/next/api/requests/{request_id}` | JSON snapshots; unauthenticated 401 `unauthorized` |
| POST | `/ui/next/api/requests/{request_id}/approve` | JSON `csrf`, `ttl_secs` (required), `sudo` (default false); 200 `{"status":"approved"}`; stale sudo 428 `fresh_auth_required` with fresh-login `redirect` |
| POST | `/ui/next/api/requests/{request_id}/deny` | JSON `csrf`; 200 `{"status":"denied"}`, or `{"status":"not_pending"}` when no pending request transitioned |
| POST | `/ui/next/api/sessions/{jti}/revoke` | JSON `csrf`; 200 `{"status":"revoked"}` |
| POST | `/ui/next/api/logout` | JSON `csrf`; 200 `{"status":"logged_out"}`, session flushed |

Unauthenticated next-UI page requests redirect 303 to
`/ui/login`; the deleted form action endpoints
(`/ui/logout`, `/ui/requests/{id}/approve|deny`,
`/ui/sessions/{jti}/revoke`) answer 404.
Deny reports the real outcome: a non-pending request changes nothing, answers JSON `not_pending`, and edits no Discord message; only a real pending-to-denied transition reports `denied`. Revoke reports success whether or not a row changed.
The coordinator audit store also records file-transfer outcomes: completion at the last byte, a transfer abort frame, or idle expiry records one audit row per transfer under a per-attempt identity, with command text `upload {path} ({size} bytes)` or `download {path}`, the purpose, session, machine/user, confirmed byte count, and the abort reason when aborted; an unknown or wrong-instance terminal frame records no row, and no file content is ever recorded.

### 8.7 HTTP error taxonomy

| HTTP | `error` | Meaning |
| --- | --- | --- |
| 400 | `malformed` | Bad shape, formats, purpose, proof, replay, unknown poll id |
| 400 | `ttl` | Requested TTL outside bounds |
| 400 | `path_invalid`, `mode_invalid` | Transfer start body validation |
| 400 | `command_too_large`, `timeout_out_of_range` | Command intake caps (richer body, section 8.4) |
| 400 | `chunk_too_large` | Client chunk over 4194304 bytes (4 MiB) |
| 401 | `unauthorized` | Master token, token, registry, key binding, or proof failure |
| 403 | `policy` | Machine/user not allowlisted; sudo approval policy |
| 403 | `root_refused` | File transfer for user `root` |
| 404 | `unknown_transfer` | Chunk for an unknown or expired transfer |
| 409 | `duplicate` | Duplicate `request_id`; live transfer id |
| 413 | (framework) | Body over the route cap |
| 429 | `rate_limited` | Session-create rate limit (1 per 10 s, global) |
| 500 | `store` | Store failure; database newer than the binary |
| 503 | `busy` | Channel handshake gate full |
| 503 | `executor_offline`, `elevation_unavailable`, `dispatch_queue_full` | Verified but not dispatched (richer body) |

NDJSON terminal error codes: `relay_stalled`,
`session_revoked`, `executor_disconnected`,
`accepted_no_result` (commands);
`ack_timeout`, `malformed`, `session_expired`,
`transfer_closed`, `executor_offline` (transfers). Transfer
abort reasons are enumerated in section 10.4. Executor
refusal reasons ride in the audit report and stderr marker
(section 9.3). Client exit codes are in section 12.3.


## 9. Command transaction

### 9.1 Command object

```json
{"argv": ["program", "arg", …],
 "cwd": "/absolute/or/relative/path" | null,
 "env": [["KEY", "VALUE"], …],
 "timeout_secs": 120}
```

Exactly these four fields. A command object carrying the
removed `job` field (detached jobs, removed in #793) is
refused at coordinator intake as 400 `job_unsupported`
before the proof nonce is recorded, and the executor's
command-spec parse refuses the unknown field as well.
`argv` is exec-form, never a shell
string (a shell is available only by explicitly passing
`["sh", "-c", …]`); empty `argv` is refused. `cwd: null`
inherits the executor/helper working directory. `env` pairs
apply in order over a cleared environment whose only preset
is `PATH=/usr/local/bin:/usr/bin:/bin` (a later `PATH` pair
replaces it). `timeout_secs` is an integer in `1..=120`; the
serialized command object is at most 16384 bytes. Command
stdin is null; there is no interactive stdin. The proof
(section 5) covers the canonical JSON of this object, so
`argv`, `cwd`, `env`, and `timeout_secs` are all inside the
signed bytes and recorded exactly in audit logs — never pass
secrets in `env`.

### 9.2 Execution semantics

Dispatch routing is exactly `proof.payload.elevate`: true
goes to the root helper (section 9.4), false runs on the
executor as its user. The executor never runs an
elevate-flagged command itself and never falls back to
unprivileged execution when no helper is configured.

Verification at the executing side (executor or helper,
shared code), in order: session public keys decode;
issuer signatures; claims validity; `aud` and scope machine
equal the configured machine; scope user matches the
instance user (executor) or is in the sudo allowlist with
`require_elevate` (helper); sudo scope requires the instance
to allow sudo (executor: helper socket configured); elevate
requires sudo scope; session keys are exactly 32/1952 bytes
and thumbprint to `cnf`; proof verifies for
`POST /v1/commands` over the command object with nonce
recording; the command object deserializes; timeout within
cap (over-cap is refused, not clamped into acceptance), then
the effective timeout is `min(requested, exp - now)`;
execution identity matches exactly (non-elevate: claims user
resolves via NSS to a non-zero uid/gid equal to the process
uid/gid; elevate: process uid/gid exactly 0/0).

**Audit before execute.** The audit start entry (section
11.1) is appended and fsynced before spawn; if the append
fails, nothing runs. A completion entry follows execution;
its append failure is logged but does not discard the
result. A failure after the start entry without running
(spawn failure, pipe setup failure) appends a completion
entry with no exit code, zero bytes, and a `failure_reason`
naming the spawn failure, so every start entry has a
matching completion entry; the client marker and audit
report name the spawn failure, never verification failure.

Spawn: `argv[0]` is the program, remaining elements are
arguments, environment per section 9.1, stdin null,
stdout/stderr piped, child is a process-group leader. No
uid/gid switching occurs in the spawn core; identity must
already match. Output streams as `stream` frames of at most
18432 raw bytes per chunk (encoded length checked before
decoding at every receiver, so an oversized chunk refuses
explicitly instead of at the frame layer), offset-tagged
per stream, through
bounded queues (8/16/16/16/16) that backpressure the pipes:
output is never intentionally dropped, and a command whose
consumer stalls blocks on pipe write. Byte totals and
SHA-384 hashes in the final cover every byte read, including
a chunk read but abandoned before queueing (which then
appears as a gap against the totals). After child exit, open
pipes drain for a 250 ms grace, then remaining output is
abandoned so a daemonizing grandchild cannot hang the
command; unread bytes are not counted.

Timeout and cancellation kill the whole process group with
`SIGKILL` (no SIGTERM grace) and reap the child. The
effective deadline is `now + max(timeout_secs, 1)`.
Cancellation sources: coordinator `cancel` frame (client
disconnect, revocation, relay deadline, stalled relay),
executor shutdown (SIGTERM/SIGINT cancels all live commands,
5 s grace), helper connection loss (section 9.4). A command
cancelled before spawn reports `cancelled: true`, no exit
code or signal, zero bytes, and still writes audit start and
completion. Channel disconnect alone does not cancel running
commands (section 7.3): past the 15 s reconnect grace the
coordinator fails the client relay with
`executor_disconnected`, but the command itself continues
on the executor, bounded by the 120 s cap. Executor
shutdown does not explicitly cancel transfers.

One attached command runs at most 120 s, enforced by
client, coordinator, and executor alike. Longer work is
started detached by the command itself (e.g. nohup/setsid
with output to a file) and polled with ordinary commands.
The trade-off is audit visibility: the audit log records
the starting command and each poll, not the detached
process's own lifecycle, output, or exit, and revocation
does not stop a process a command detached itself.

### 9.3 Refusals

A refused dispatch streams one stderr marker chunk (appended
at the already-forwarded stderr offset) and a final with
`exit_code: null`, `signal: null`, `timed_out: false`, the
applicable `cancelled` flag, and totals/hashes covering
forwarded bytes plus the marker. The audit report carries
the matching `rejection_reason`. No local audit entry is
written for a command that never ran (except the
post-audit-start failures above).

| Marker (stderr chunk) | `rejection_reason` |
| --- | --- |
| `[musecutor: executor concurrency limit reached; command not executed]` | `executor concurrency limit reached` |
| `[musecutor: executor unacknowledged-final buffer full; command not executed]` | `executor unacknowledged-final buffer full` |
| `[musecutor: executor verification failed; command not executed]` | `executor verification failed` |
| `[musecutor: executor policy refused the command; not executed]` | `executor policy refused the command` |
| `[musecutor: audit log write failed; command not executed: {reason}]` | `audit log write failed: {reason}` |
| `[musecutor: no root helper configured; elevated command not executed]` | `no root helper configured` |
| `[musecutor: root helper unavailable; elevated command not executed]` | same as marker |
| `[musecutor: root helper failed mid-stream; elevated command partially executed and output may be incomplete]` | same as marker |
| `[musecutor: root helper rejected after partial output; elevated command partially executed and output may be incomplete]` | same as marker |
| `[musecutor: root helper could not spawn the elevated command; not executed]` | same as marker |
| `[musecutor: executor could not spawn the command; not executed: {reason}]` | `executor spawn failed: {reason}` |
| `[musecutor: root helper rejected the elevated command; not executed]` | same as marker |
| `[musecutor: elevated command cancelled; output consumer went away]` | same as marker, `cancelled: true` |

Retention: unacknowledged finals and chunks are capped at
64 each on the executor; at the chunk cap the channel loop
stops draining stream queues so pipes backpressure until
`stream_ack` pruning. `ack` drops a command's final and
retained chunks; `stream_ack` prunes chunks fully at or
below `next_offset` for that stream. Retention is
memory-only; an executor restart loses unacknowledged
chunks/finals and the nonce store.

### 9.4 Elevated commands and the root helper

The helper listens on a Unix socket (default
`/run/musecutor/helper.sock`, mode `0660` with a configured
socket group, else `0600`; parent directory must pre-exist,
be a real directory owned by root or the helper euid, and
not group/other-writable unless sticky; a live socket at the
path refuses startup, a stale one is unlinked and rebound, a
non-socket is left untouched and refuses startup).

Framing is newline-delimited JSON, one request per
connection, request line at most 1 MiB excluding the newline,
complete within 30 s of accept; at most 16 incomplete
requests are held, excess connections are accepted and
dropped. The request deadline is enforced while an elevated
command runs: execution is serialized on a worker thread
while the poll loop keeps accepting and expiring pending
requests, and at most 16 completed requests may queue or run.
**At most one elevated command executes at a time**, however
many incomplete connections are pending.

```json
{"type": "ping"}
{"type": "execute_streaming", "request": CommandRequest}
```
```json
{"type": "pong"}
{"type": "stream_chunk", "chunk": StreamChunk}
{"type": "stream_final", "stream_final": StreamFinal,
 "audit": AuditReport}
{"type": "rejected", "reason": "rejected"|"spawn_failed"|"oversized"|"malformed"}
```

Execution answers zero or more `stream_chunk` replies then
exactly one terminal reply: `stream_final`, or `rejected`
before any chunk when verification or policy refuses (a
`rejected` after chunks is a protocol violation the
executor reports as partial execution, never "not
executed"; a helper failure after chunks were forwarded
likewise reports partial execution in the marker and audit
reason). `spawn_failed` means the helper verified and
audited the command, appended the failure completion
record, and could not spawn it. Reasons are the closed
typed set above, coarse, with no oracle detail. Reply writes abandon the connection after 30 s
without progress. Closing the connection before the final
reply is cancellation: the process group is killed, the
completion audit entry is still appended, and no final is
sent; an executor that sees the connection close before a
terminal reply treats the command as not completed. Helper
SIGTERM/SIGINT likewise kill a running root command rather
than orphaning it.

Trust checks, in order: the executor requires the helper
peer uid to be exactly 0 (`SO_PEERCRED`) before sending
anything. The helper requires the peer uid to resolve to a
user in its sudo allowlist *before* signature verification
or nonce recording (an outside-allowlist socket member
cannot burn a nonce or force sequential ML-DSA
verification), then runs the full shared verification
(section 9.2) with `require_elevate`, then requires the peer
uid to resolve to exactly `claims.scope.user`. The helper
owns its nonce store and the authoritative audit log for
elevated commands; the executor writes no local audit entry
for them. After the final, the executor sanity-checks the
returned audit report against the forwarded request (`jti`,
machine, user, `sudo: true`, purpose, space-joined argv, no
rejection reason) and requires final totals to equal the
bytes received; mismatch is treated as helper unavailable.
Executor-side, a helper that has not answered with a
terminal reply within `clamp(timeout_secs, 1, 120) + 30` s
of the request fails as unavailable: the bound is absolute,
so a trickle of reply bytes cannot extend it, and a
partitioned helper releases the elevated slot within 150 s
at the command cap. Reply lines are capped at 1 MiB.

## 10. File transfer transactions

Transfers are client-driven sequential chunks with a dumb
executor. The signed start is retained for audit; the
client then drives chunks of at most 4 MiB, each under a
fresh dual-signed proof over its metadata. There is no
close message and no resume identity: 60 idle seconds
expire coordinator state and executor temp/state, and a
failed transfer starts fresh. `transfer_id` (16..=32
random bytes, canonical unpadded base64url; the client
generates 16) is correlation and audit only — never
authority. Maximum size is 4 GiB in both directions;
beyond it the start (upload) or the measured file
(download) is refused `size_cap_exceeded`. File transfer
as root is refused in both directions (`root_refused`);
the helper never receives chunks. A sudo session may
transfer as the executor user when elevation is
configured, but proofs must not be elevate-flagged.

### 10.1 Start bodies and the started answer

```json
UploadStart   = {"transfer_id": string, "path": string,
                 "size": u64, "sha384": "<base64url, 48 bytes>",
                 "mode": u32,        // skipped when absent
                 "overwrite": true}  // skipped when false
DownloadStart = {"transfer_id": string, "path": string}
TransferStarted = {"transfer_id": string, "size": u64,
                   "sha384": "<base64url, 48 bytes>",
                   "next_offset": 0}
```

Unknown fields are rejected, so an old download start
naming an `offset` refuses cleanly. Validation:
`transfer_id` is canonical unpadded base64url decoding
to 16..=32 bytes; `path` is at most 4096 bytes, absolute,
not `/`, no trailing `/`, no NUL; upload `size` at most
4 GiB, `sha384` decodes to exactly 48 bytes, `mode` at
most `0o777` (absent means the executor umask decides;
absent `overwrite` means false). The proof covers the
body's canonical JSON with path `/v1/transfers`
(section 5); coordinator and executor verify token,
registry (coordinator), claims, key binding, proof, and
execution identity before admission.

The start answer is one JSON record
`{"type": "started", "started": TransferStarted}`. For
an upload it echoes the signed size and SHA-384. For a
download the executor opens the file, measures it, and
hashes the whole file at start, so size and SHA-384 are
known before the first chunk (progress has a denominator
in both directions); the client verifies the whole-file
hash at the end. An abort record
`{"type": "abort", "transfer_id": …, "reason": …}` names
an executor refusal instead.

### 10.2 Chunks

`POST /v1/transfers/{transfer_id}/chunks` carries one
client chunk. The proof is dual-signed fresh per chunk,
bound to the admitting session `jti`, this route path,
and the start purpose, over the canonical chunk metadata:
download `{"transfer_id", "offset", "length"}`, upload
`{"transfer_id", "offset", "length", "sha384"}` where the
hash covers the raw chunk bytes. Download chunks present
proof and metadata as a JSON body
`{"proof": ProofOfPossession, "chunk": …}`; upload chunks
present one length-prefixed envelope JSON segment then
the raw bytes as the body (below).
A chunk over 4 MiB refuses `400 chunk_too_large` before
proof verification, so the nonce is not burned; an
out-of-file range refuses `400 range_invalid`; an
unknown or expired transfer is `404 unknown_transfer`;
a concurrent chunk for the same transfer is
`409 transfer_busy` (chunks are sequential).

Download: the client requests `offset`+`length`; the
executor serves exactly that range statelessly (bounds
validated against the started size; re-serving a range
is how a retry reconciles) and the coordinator records
the highest byte seen for UI/audit as pieces arrive. A
successful answer is the raw range bytes (#808): an
`application/octet-stream` body of exactly `length`
bytes — a 4 MiB chunk is a 4 MiB body, with no base64
expansion — carrying `x-musecutor-transfer-id`,
`x-musecutor-chunk-offset`, an explicit
`Content-Length` of exactly `length`, and
`x-accel-buffering: no` headers. The coordinator
streams each internal piece into that body as it
arrives (#832) instead of collecting the chunk first:
the headers go out with the first valid piece, and a
failure before that piece (executor offline, abort,
malformed piece, timeout) still answers the JSON
abort/error record, so the content type alone tells
chunk bytes from structured answers. After the
headers, a mid-stream abort, malformed piece or
acknowledgement, or timeout ends the body short of
the explicit content length; the client refuses a
short body as a failed, retryable chunk and
re-requests the range, never treating partial bytes
as data, with the whole-file hash check as the final
gate. The final byte is withheld until the range
acknowledgement validates, so every failure before
that acknowledgement ends the body short; completion
audits at that acknowledgement for the final range,
before the body closes, exactly once. Internal
Noise-channel pieces are exact-fill binary pieces in
both directions (#830, #831, #834), invisible to the
client: one piece per Noise message per WebSocket
binary message, plaintext at most 65519 bytes, wire at
most 65535 bytes, full-piece raw tail exactly
`65519 - 3 - envelope_len` bytes (section 7.4).

Upload: the client offers a chunk at an offset as an
`application/octet-stream` body (#821) framed byte-exactly
as `[u32 big-endian envelope length][envelope JSON][raw
chunk bytes]` (a 4-byte length prefix) — a 4 MiB chunk is 4 MiB of chunk bytes
with no base64 expansion. The envelope is exactly
`{"proof": ProofOfPossession, "chunk": {"transfer_id",
"offset", "length", "sha384"}}`, the same envelope shape
as every other signed request minus the token the chunk
route never carried, at most 17 KiB; a prefix naming
more, a truncated segment, or an envelope that does not
parse with exactly those fields refuses `400 malformed`
before proof verification, so the nonce is not burned.
The proof signs the canonical chunk metadata bytes —
`body_sha384` is the SHA-384 of that canonical metadata
JSON only, identical construction to other requests —
and the signed metadata `sha384` (unpadded base64url)
covers the raw chunk bytes, so hash, offset, and length
are covered by the signature while the data bytes are
bound through the signed hash, not signed directly. A
transfer ID not matching the route, or a `length` not
equal to the raw byte count the explicit content length
names, refuses `400 malformed` before proof
verification; tampered metadata fails the proof itself
with `401`. The coordinator reads and verifies the
envelope first and runs the offer/pushback exchange
before consuming piece bytes (#833): on pushback it
answers the wanted offset while the client may still be
sending, feeding no pieces and draining and discarding
the remaining body so the client's send completes and
the early answer arrives; the client sends the chunk
body as a stream (envelope segment, then chunk bytes)
and handles that early answer. On accept, body bytes
are forwarded as exact-fill binary pieces as they
arrive while the chunk SHA-384 is computed
incrementally, overlapping the client-to-coordinator
and coordinator-to-executor hops; the
chunk-completing piece is withheld until the final
length and hash verify. Because pieces flow before the
hash is complete, a final length/hash mismatch aborts
the transfer — `hash_mismatch` abort record, executor
temp deleted, slot released, nothing lands — rather
than refusing a retryable chunk; the client error names
the fresh-start remedy. A body ending short of the
signed length is instead a retryable `chunk_truncated`
error, and pieces already fed reconcile by pushback on
the retry. The only headers are content type and
an explicit `Content-Length` of exactly the framed body
length (4 prefix bytes + envelope JSON + chunk bytes);
the proof, carrying a 3,309-byte ML-DSA-65 signature,
rides in the body framing, never a multi-KB header that
proxy header buffers could refuse.
The executor accepts the
expected offset or pushes back the wanted offset; the
answer is one `{"type": "ack", "ack": TransferAck}`
record naming the wanted offset, with `"landed": true`
when the final byte hash-verified and landed. Pushback
sends no pieces; the client adjusts to the wanted
offset. The coordinator records the wanted offset as
uploaded progress and streams an accepted chunk to the
executor as internal pieces as its body arrives. Upload size must be
greater than 0: a zero-size upload start refuses
`malformed` before proof verification. The landed
acknowledgement closes the upload immediately
(#825): the executor drops its state and releases
its concurrency slot as the final byte lands — no
client signal is needed, landing is authoritative
executor-side — and the coordinator drops its entry
when it relays the acknowledgement, so successive
uploads beyond the concurrency cap are admitted back
to back without waiting out the idle timeout. A
landed acknowledgement that arrived after its chunk
request timed out leaves a completed coordinator
entry that answers the retried final chunk as landed
and drops then; a chunk for an upload whose landed
acknowledgement was already relayed is
`404 unknown_transfer`.

Download completion: after the final byte and local
hash verification the client posts
`POST /v1/transfers/{transfer_id}/complete` with
`{"proof": ProofOfPossession, "complete":
{"transfer_id": …}}`, proof-bound like a chunk to the
admitting session, this route, and the start purpose.
Honoured only once the last byte already arrived, it
forwards `transfer_complete` to the executor and drops
coordinator state, releasing the concurrency slot on
both sides at once, and answers
`{"type": "completed", "transfer_id": …}`. A premature
or upload signal is `409 not_complete`, a refused proof
is 401 and releases nothing, and a repeated signal
after release is `404 unknown_transfer`. Executor
offline answers a retryable error and keeps the entry
for the client's signal retry; with no signal the
60-second idle timeout closes both sides.

Executor offline, dispatch-queue-full, answer
timeout, and a chunk body ending short of its signed
length are retryable `{"type": "error", "error":
"executor_offline"|"dispatch_queue_full"|
"executor_timeout"|"chunk_truncated", …}` records. The client retries the
same chunk with backoff until the 60-second idle
timeout; pushback (upload) and range re-service
(download) reconcile a chunk the executor did process.

### 10.3 Executor file handling

Upload bytes append only at the exact expected offset
into a same-directory temp file
`.{parent}/.musecutor-upload-{transfer_id}.part`,
created mode `0600`; a stale temp under the ID is
removed at start, never resumed. On the final byte the
executor verifies the whole-file SHA-384 before atomic
landing (exact signed mode or the umask mode captured
at temp creation, rename with `overwrite`, otherwise
hard-link plus unlink so a destination that appeared
meanwhile fails instead of being replaced). Landing
does not fsync in either direction: transfer completion
means the verified bytes were handed to the operating
system and atomically landed, not that they survive
power loss. Destination rules: the parent
must pre-exist as a directory (nothing creates
directories); an existing non-regular destination
(including symlink) is refused; an existing regular
file requires `overwrite`; checked at open and landing.

Download opens the source with `O_NOFOLLOW`, refusing
symlinks and non-regular files, verifies device/inode
identity, refuses over the lower of 4 GiB and the
configured local cap from metadata before hashing,
hashes at start in a spawned task (never inline in the
executor channel loop, so ping, cancel, commands, and
other transfers proceed during the hash), and re-checks
size and mtime per range; a changed file aborts
`changed_while_reading`. The client writes chunks only
at the exact expected offset into a fresh `0600` temp,
verifies size and SHA-384 from the started answer
before landing (mirroring upload landing), and deletes
the temp on hash mismatch or cap refusal. `--max-bytes`
is enforced against the started size before chunks flow
and is never sent or signed.

### 10.4 Admission, expiry, abort reasons

Transfers require the executor file-size limit
(`max_file_bytes`) configured; it has no default, and
without it starts abort `transfers_not_configured`.
The concurrency limit (`max_concurrent`) defaults to
8 and is configurable. The configured byte cap may
be lower than 4 GiB, never higher in effect. A start
naming a live transfer ID refuses `policy` (coordinator:
409 `duplicate`) without disturbing the live transfer.

A download closes on the client's completion signal
(section 10.2) once the last byte arrived; the timeout
below is the fallback. A start whose answer has
not landed is governed by the 180-second start deadline
on both sides (a slow download hash is never idle-swept
mid-wait, and hashing past the deadline aborts
`start_timeout`), and after the start answer the
60-second idle timeout governs both sides: coordinator
state expires (swept on transfer routes and
running/audit reads) and executor state and upload temp
expire on its keepalive tick. The executor idle clock
starts when the start answer inserts the transfer, so
a slow hash never inserts stale state. Audit and UI
complete at the last byte — download highest byte equals
size, upload final byte hash-verified and landed; an
empty download completes at start. A completed
download's state leaves on the completion signal; a
completed upload's state leaves on landing itself
(#825), the executor slot and coordinator entry
released with the landed acknowledgement instead of
at expiry. An incomplete
timeout audits aborted/expired with bytes moved.
Session expiry or revocation aborts in-flight transfers
(`cancelled` dispatched; the next chunk proof refuses
against the dead session). Active transfers survive
channel reconnects inside the idle timeout; executor
disconnect alone cancels nothing.

Abort reasons (`TransferAbortReason`, snake_case):
`cancelled`, `purpose_invalid`, `root_refused`,
`path_invalid`, `mode_invalid`, `parent_missing`,
`path_not_found`, `destination_exists`,
`size_cap_exceeded`, `transfers_not_configured`,
`concurrency_limit`, `not_regular_file`, `policy`,
`hash_mismatch`, `changed_while_reading`, `io`,
`range_invalid`, `chunk_too_large`, `expired`,
`start_timeout`.

Start-refusal HTTP mapping: 400 `path_invalid` /
`mode_invalid` / `size_cap_exceeded` / `malformed`, 401
token/registry/key/proof, 403 `root_refused`, 409
`duplicate`, 503 `executor_offline`.

### 10.5 Integrity and the coordinator trust boundary

Upload integrity is end-to-end: the signed start commits
to size and SHA-384 and the executor verifies before
landing, so a relay that alters chunks is detected;
per-chunk proofs additionally bind each chunk's offset,
length, and hash to the session. Download integrity is
verified against the started size and SHA-384 before
landing, but the started answer is not executor-signed:
a compromised coordinator could substitute both bytes
and hash. Download integrity therefore relies on
coordinator relay faithfulness; an executor-signed
started answer is deferred future work.


## 11. Audit records and key management

### 11.1 Executor and helper audit log (JSONL)

Executor and helper append to separate owner-only JSONL logs
(helper path must differ from every executor path). Every
append opens create+append mode `0600` with
`O_NOFOLLOW|O_NONBLOCK`, refuses symlinks, non-regular
files, foreign ownership, and `nlink != 1`, chmods `0600`,
writes one JSON line, and fsyncs before returning. Code
never deletes or prunes these logs; rotation and disk
capacity are deployment-owned. Start-entry append failure
blocks the command or transfer; completion append failure
is logged and does not undo execution or file landing.

Start entry (no `event` field):

```json
{"jti": string, "machine": string, "user": string,
 "sudo": bool, "purpose": string, "command": string,
 "argv": [string], "cwd": string|null,
 "env": [[string, string]], "at": i64}
```

For commands, `command` is the lossy space-joined argv and
`argv`/`cwd`/`env` are exact and unredacted. For transfers,
`argv: []`, `cwd: null`, `env: []`, and `command` is
`upload {path} ({size} bytes)` or `download {path}`.

Command completion entry:

```json
{"event": "completion", "jti": …, "machine": …, "user": …,
 "sudo": …, "purpose": …, "command": …, "argv": […],
 "cwd": …, "env": […], "at": i64,
 "exit_code": i32|null, "timed_out": bool, "cancelled": bool,
 "stdout_bytes": u64, "stderr_bytes": u64,
 "stdout_sha384_hex": string, "stderr_sha384_hex": string,
 "duration_ms": u64|null,
 "stdout_base64url": string, "stderr_base64url": string,
 "stdout_truncated": bool, "stderr_truncated": bool}
```

Recorded output is the contiguous prefix per stream, capped
at 65536 decoded bytes, unpadded base64url; totals and
hashes cover all bytes read. There is no `signal` field in
the audit completion. The helper appends its completion
entry before sending the final reply.

Transfer outcome entry:

```json
{"event": "transfer_completion"|"transfer_abort",
 "jti": …, "machine": …, "user": …, "sudo": …,
 "purpose": …, "command": …, "at": i64,
 "transfer_id": string, "direction": "upload"|"download",
 "path": string, "bytes_transferred": u64,
 "sha384": string,        // completion only, skipped on abort
 "abort_reason": string}  // abort only, skipped on completion
```

File content is never recorded in transfer audit.

### 11.2 Coordinator audit store and database

The coordinator stores SQLite (WAL, `secure_delete=ON`,
`synchronous=FULL`, file mode `0600`, symlink refused;
schema versioned by migrations, a database newer than the
binary refuses startup naming found/supported versions and
the restore remedy). Tables:

- `session_requests(request_id PK, machine, user, sudo,
  ttl_secs, purpose, ed25519_public_key,
  ml_dsa_65_public_key, status, created_at, expires_at,
  denied_at, requestor_ip, discord_message_id, peer_ip)`
- `approved_sessions(jti PK, request_id UNIQUE, request_hash,
  machine, user, sudo, cnf_thumbprint,
  ed25519_public_key, ml_dsa_65_public_key, token, status,
  issued_at, expires_at, approver_subject,
  approver_auth_time, approver_amr, approver_acr)` — token
  cleared to `""` on revoke/expiry; purpose read via join.
- `seen_nonces(jti, nonce, seen_at, PK(jti, nonce))` —
  shared by create/poll (`jti = request_id`) and
  command/transfer/chunk (`jti` = session `jti`).
- `audit_entries(id PK, jti, machine, user, sudo, purpose,
  command, argv_json, at, command_id, exit_code, timed_out, cancelled,
  stdout_bytes, stderr_bytes, stdout_sha384_hex,
  stderr_sha384_hex, rejection_reason, duration_ms,
  stdout_base64url, stderr_base64url, stdout_truncated,
  stderr_truncated)`
  with a partial unique index on non-empty `command_id`.

Coordinator audit rows are written only for
identity-verified `stream_final` frames completing or
outliving their relay, plus channel-supersede notices
(empty `jti`/`command_id`, purpose `Executor channel
reconnect superseded previous connection.`, command
`channel-reconnect`). Recorded output prefixes accumulate
from accepted chunks only, capped at 65536 bytes per stream
(worst case about 160 KiB per row); `rejection_reason` is
truncated to 512 chars; resent finals dedupe on
`command_id`. Exact argv is stored whole as a JSON string
array in nullable `argv_json` (migration v14; pre-existing
rows keep `NULL`, a malformed stored value reads back as
absent, never partial) and served beside `command` in the
audit snapshot; the running snapshot carries the presented
argv the same way, `null` when it was not a well-formed
string array (#849). Audit rows are never pruned by code.
The UI shows the newest 50.

In-memory only, lost on coordinator restart: UI sessions,
pending OIDC authorizations, channel registry, stream and
transfer state, the create rate-limit
timestamp, provider metadata cache. API sessions, registry,
nonces, and audit persist; executors reconnect and
re-register automatically.

### 11.3 Key files

- Owner-only key files (issuer seeds, channel private keys):
  regular file, mode with no group/other bits, at most 1024
  bytes, checked on the opened handle. Public-key files:
  regular, owned by root or the process euid, not
  group/other-writable, exact length (32 / 1952).
- Key generation writes with `create_new` (refuses
  overwrite), mode `0600` for secrets, fsync per file and
  of the directory after the set; on failure, the partial
  file being written and already-written files of the set
  are removed, so retry is never blocked by a partial set;
  a pre-existing file is never touched.
- Session seeds exist only in the client session file
  (section 12.2). All-zero issuer/session/channel seeds and
  low-order channel keys are refused at load (section 7.2).

### 11.4 Key ceremonies (offline tools)

- Both keygens parse arguments strictly: `--help`/`-h` and
  `--version`/`-V` are accepted only as the sole argument
  (usage/version printed, nothing written); unknown flags,
  flag-like positionals, and missing or excess arguments
  refuse before anything is written.
- `musecutor-keygen <output-dir> <kid>` writes
  `issuer-ed25519.seed` and `issuer-ml-dsa-65.seed` (raw
  32-byte seeds, `0600`), `issuer-ed25519.pub` (32 bytes)
  and `issuer-ml-dsa-65.pub` (1952 bytes) at the default
  file mode, and `master-token` (`0600`, base64url token).
  It prints the `kid`, SHA-384 fingerprints (hex) of both
  public keys, and the master-token SHA-384 hex for
  coordinator config, never the token. The `kid` must be
  non-empty, contain no whitespace, and not start with `-`;
  the same kid is configured on the coordinator, every
  executor, and the helper. Refuses to overwrite.
- `musecutor-channel-keygen <output-dir>` writes
  `channel-private.key` (32 bytes, `0600`) and
  `channel-public.key` (32 bytes, default file mode) and
  prints the public key hex for pinning (executor allowlist
  or coordinator pin). Refuses to overwrite.

## 12. Client behaviour

### 12.1 Configuration

`--base-url` or `MUSECUTOR_BASE_URL`; `MUSECUTOR_BEARER_TOKEN`
from the environment only (a command-line value is a parse
error and is never echoed); `SSL_CERT_FILE` adds PEM roots
to the webpki set (an unreadable or certificate-free file is
a loud error, never a silent fallback). TLS is rustls with
the aws-lc-rs provider. Coordinator, executor, and helper
configuration is environment/flag based with all-or-none
groups (issuer signing, previous issuer, OIDC, channel,
notifier); partial groups refuse startup naming the missing
variables, and secret values are env-only and never logged.
See `.llms/runtime.md` for the full variable list.

### 12.2 Session file

```json
{"version": 1, "request_id": string, "token": string,
 "ed25519_seed": "<base64url, 32 bytes>",
 "ml_dsa_65_seed": "<base64url, 32 bytes>"}
```

Exactly these fields; `version` other than 1 is refused, not
guessed; all-zero seeds are refused. The file is reserved
before the session request with `create_new` at mode exactly
`0600`, never overwritten (including via symlink); an
existing empty file is reported as a stale reservation, a
non-empty one as already existing. On any start-session
failure the reservation is deleted. Reads cap at 64 KiB,
require a regular file opened `O_NOFOLLOW|O_NONBLOCK` with
matching dev/ino, `nlink == 1`, and no group/other mode
bits, and validate version, ids, seeds, and token metadata
up front. Before signing anything the client refuses an
expired session (`now >= exp`).

`start-session` prints `request {request_id} pending
approval` to stderr and, on success, only metadata JSON to
stdout: `{"machine", "user", "expiry", "remaining_secs",
"sudo", "jti"}`. Upload success prints
`{"transfer_id", "path", "size", "sha384"}`; download
success `{"transfer_id", "destination", "size", "sha384"}`
(sha384 base64url, not hex).

### 12.3 Commands and exit codes

```text
musecutor-client start-session <machine> <user> [--sudo]
    [--ttl SECS] --session-file <path> <purpose...>
musecutor-client run-command [--elevate] [--plain]
    [--timeout-secs SECS] [--cwd PATH] [--env KEY=VALUE]...
    <session.json> <purpose...> -- <argv...>
musecutor-client curl-command [--elevate] [--timeout-secs SECS]
    [--cwd PATH] [--env KEY=VALUE]...
    <session.json> <purpose...> -- <argv...>
musecutor-client upload [--overwrite] [--mode OCTAL]
    <session.json> <purpose...> -- <local-source> <absolute-destination>
musecutor-client download [--overwrite] [--mode OCTAL]
    [--max-bytes BYTES]
    <session.json> <purpose...> -- <absolute-source> <local-destination>
```

`--timeout-secs` defaults to 120, range `1..=120`.
`--mode` is octal, at most `0o777`. `curl-command` prints
the equivalent single-use `curl -sS -X POST …/v1/commands`
invocation (contains token and a fresh proof, never the
seeds; treat it as a credential until used). Purpose words
are joined with single spaces.

`run-command` exit codes:

| Code | Meaning |
| --- | --- |
| command's own code | Normal exit, passed through unchanged (JSON fields / plain markers disambiguate reserved values); a code not fitting `u8` maps to 1 |
| 120 | Transport failure; relay `error` other than `session_revoked`; malformed response |
| 121 | Refused before execution (HTTP error, enumerated refusal, invalid purpose) |
| 122 | Incomplete streamed output (`complete: false`) |
| 124 | Timed out |
| 125 | Cancelled, including `session_revoked` |
| 126 | Executor refusal final (nothing ran) |
| 128 + signal | Killed by signal (overflow maps to 128) |
| 1 | Local failure (session file, expiry, base URL, intake cap) |

Precedence: relay error first (`session_revoked` 125, other
120), then incomplete 122 outranks timeout/cancel/signal/
exit. Other subcommands exit 0 on success and 1 on any
failure; the taxonomy applies only to `run-command`.

### 12.4 Output modes

Default JSON mode prints one line:
`{"response": {…}, "audit": <AuditReport|null>}` where
`response` carries `jti`, `exit_code`, `signal`, `stdout`,
`stderr`, per-stream `*_bytes_received` /
`received_*_bytes` (duplicate totals), `*_truncated`,
`*_binary`, `timed_out`, `cancelled`, `complete`,
executor-reported `stdout_bytes`/`stderr_bytes`, and
`*_sha384_hex`. Per stream, the first 256 KiB are retained;
the rest is counted and discarded, with a truncation suffix
naming retained and total bytes. A stream containing a NUL
byte or invalid UTF-8 anywhere is flagged `*_binary` and
rendered lossy; there is no base64 mode. A partial-error
response (error record after output, or EOF without final
but with output) preserves the output with `complete:
false`, an `error` field, and no executor totals/hashes;
EOF with zero output is a transport error with no JSON.

`--plain` streams exact chunk bytes to stdout/stderr as
records arrive, uncapped, offset-checked per stream, with
stderr markers for incomplete output, timeout, cancel, and
signal death. Executor-refusal text arrives as a stderr
chunk (section 9.3).

Client transport bounds: relay lines capped at 128 KiB,
JSON responses at 128 KiB, error bodies at 16 KiB. HTTP
timeouts per route class (global/per-read): create/poll
45 s/30 s, command 200 s/150 s, transfer start 210 s/195 s
(the executor hashes up to 4 GiB before answering),
transfer chunk 60 s/45 s; resolve 10 s, connect 15 s, send
15 s, receive-response 30 s. Polling retries (section 6.2)
and transfer chunks retry offline/timeout answers with
backoff until the 60 s idle timeout.

## 13. Limits and rate limits

| Limit | Value |
| --- | --- |
| Protocol version | 4 |
| Session lifetime | default 1800 s, max 7200 s, sudo max 1800 s |
| Pending request lifetime | 300 s |
| Session-create rate limit | 1 accepted attempt / 10 s, global |
| Proof freshness | age at most 60 s, future skew at most 60 s |
| Proof nonce | 16..=32 bytes (client sends 16) |
| Purpose | at most 280 chars, one line |
| Memory nonce store | 8192 entries, fail closed |
| Command timeout | 1..=120 s, clamped to session remaining life |
| Command object JSON | at most 16384 bytes |
| Concurrent commands per executor | 4 |
| Concurrent transfers per executor | configured, no default |
| Transfer file size | at most 4 GiB; configured `max_file_bytes` may be lower, no default |
| Transfer ID / path | ID 16..=32 bytes decoded; path at most 4096 bytes |
| Transfer idle deadline | 60 s; at most 64 coordinator transfers |
| Binary transfer piece | plaintext at most 65519 bytes (`[0x00][u16 big-endian envelope length][envelope JSON][raw tail]`); envelope at most 1024 bytes; raw tail at least 1 byte, byte count equal to envelope `length`; full-piece tail exactly `65519 - 3 - envelope_len` bytes; wire at most 65535 bytes |
| Stream chunk raw bytes | 18432 (24 KiB base64url in a `stream` frame) |
| Client chunk | at most 4194304 bytes (4 MiB), sequential |
| JSON channel frame plaintext | at most 32768 bytes in one Noise message |
| Noise channel message | plaintext at most 65519 bytes; wire at most 65535 bytes; WebSocket message/frame caps equal 65535 bytes |
| Handshake deadline | 15 s; 32 concurrent, 64 queued, 20 s queue wait |
| Keepalive | executor ping 30 s, pong deadline 20 s; coordinator inactivity deadline 60 s (operator-configurable), then disconnect grace |
| Reconnect backoff | 1 s doubling to 60 s |
| Executor disconnect grace | 15 s, then in-flight relays fail `executor_disconnected` |
| Coordinator relays | 64 stream + 64 transfer |
| Coordinator dispatch queue | 256 messages per executor instance in the dispatch channel plus 256 in the pump outbound backlog; past the cap dispatch refuses `dispatch_queue_full` |
| Command relay deadline | 130 s (120 + 10 grace) |
| Transfer start/chunk answer deadline | 180 s executor start hash, coordinator waits 190 s; 20 s chunk (retryable) |
| Executor retained chunks / finals | 64 / 64 |
| Helper | 16 pending/in-flight, 1 MiB request line, 30 s request deadline (enforced while busy), 30 s reply stall, terminal reply within command timeout (cap 120 s) + 30 s, 1 elevated at a time |
| Audit output prefix | 65536 bytes per stream (executor, helper, coordinator) |
| JSON-mode retained output | 262144 bytes per stream |
| HTTP body caps | 32 KiB create/poll, 128 KiB command/transfer start, 6 MiB chunk, 4 KiB UI forms |
| OIDC | 16 concurrent logins, 256 pending auths (600 s), metadata cache 3600 s |
| UI session | 900 s; sudo fresh-auth window 300 s |
| Retention | requests 7 d, registry 30 d, audit never pruned |

There is no in-process per-IP failed-auth limit; a
deployment must rate-limit `/ui/login`, `/v1/channel`, and
session create at the fronting layer.

## 14. Sequence diagrams

### 14.1 Session request and approval

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant A as approver (OIDC UI)
    C->>C: generate session keys, request_id, reserve session file
    C->>S: POST /v1/session-requests (master token, body + proof)
    S->>S: rate limit, allowlists, TTL, proof, nonce, insert pending
    S-->>C: 201 request record (pending, expires +300s)
    A->>S: GET /ui/next/requests/{id} (admins group)
    A->>S: POST /ui/next/api/requests/{id}/approve (CSRF, ttl, sudo, fresh 2FA if sudo)
    S->>S: mint jti + claims, dual-sign, registry insert + flip (one tx)
    loop every 5s, max 60
        C->>S: POST /v1/session-requests/{id}/poll (master token, fresh proof)
        S-->>C: {request, token|null}
    end
    C->>C: write session file (0600), print metadata JSON
```

### 14.2 Command

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant E as executor
    C->>S: POST /v1/commands {token, proof, command}
    S->>S: signatures, claims, registry, key binding, proof, nonce
    S->>E: dispatch {command_id, request} (Noise channel)
    E->>E: re-verify all, audit start + fsync, spawn
    loop output
        E-->>S: stream {command_id, chunk}
        S-->>C: {"type":"chunk",…} NDJSON
        S-->>E: stream_ack {next_offset}
    end
    E-->>S: stream_final {stream_final, audit}
    S->>S: write coordinator audit row
    S-->>C: {"type":"final",…,"complete":bool}
    S-->>E: ack {command_id}
```

### 14.3 Elevated command

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant E as executor
    participant H as root helper
    C->>S: POST /v1/commands (sudo session, proof elevate=true)
    S->>E: dispatch {command_id, request}
    E->>E: check helper peer uid == 0
    E->>H: {"type":"execute_streaming","request":…} (Unix socket)
    H->>H: peer allowlist, re-verify all, peer == claims user
    H->>H: audit start + fsync, spawn as root
    loop output
        H-->>E: {"type":"stream_chunk",…}
        E-->>S: stream {command_id, chunk}
        S-->>C: NDJSON chunk
    end
    H->>H: audit completion + fsync
    H-->>E: {"type":"stream_final",…}
    E-->>S: stream_final {stream_final, audit}
    S-->>C: NDJSON final
```

### 14.4 Upload

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant E as executor
    C->>S: POST /v1/transfers {kind:upload, request{token,proof,body}}
    S->>E: upload_start {request}
    E->>E: verify, admit, audit start, open temp (0600)
    E-->>S: transfer_started {size, sha384, next_offset 0}
    S-->>C: {"type":"started",…}
    loop sequential chunks of at most 4 MiB
        C->>S: POST /v1/transfers/{id}/chunks framed envelope + raw bytes
        S->>S: registry + fresh chunk proof re-verified
        S->>E: transfer_offer {offset, length}
        E-->>S: transfer_ack {wanted offset} (pushback or accept)
        opt accepted
            S->>E: binary pieces (internal)
            E-->>S: transfer_ack {next_offset, landed?}
        end
        S-->>C: {"type":"ack",…}
    end
    E->>E: verify SHA-384, mode, atomic land, audit
```

### 14.5 Download

```mermaid
sequenceDiagram
    participant C as client
    participant S as coordinator
    participant E as executor
    C->>C: prepare fresh temp
    C->>S: POST /v1/transfers {kind:download, request{token,proof,body}}
    S->>E: download_start {request}
    E->>E: verify, admit, audit start, open, measure, hash whole file
    E-->>S: transfer_started {size, sha384}
    S-->>C: {"type":"started",…}
    loop sequential ranges of at most 4 MiB
        C->>S: POST /v1/transfers/{id}/chunks {proof, chunk{offset, length}}
        S->>E: transfer_range {offset, length}
        E-->>S: binary pieces + transfer_ack {range end}
        S-->>C: raw range bytes (application/octet-stream, offset header)
    end
    C->>C: verify size + SHA-384, mode, atomic land
```

### 14.6 Revocation

```mermaid
sequenceDiagram
    participant A as approver (UI)
    participant S as coordinator
    participant E as executor
    participant C as client
    A->>S: POST /ui/next/api/sessions/{jti}/revoke (CSRF)
    S->>S: registry row revoked, token cleared
    S->>E: cancel {command_id} per running command
    S->>E: transfer_abort {cancelled} per transfer
    E->>E: SIGKILL process groups, audit completions
    S-->>C: {"type":"error","error":"session_revoked"}
    Note over S,C: later commands/transfers/chunks for jti: 401
```

### 14.7 Executor reconnect and supersede

```mermaid
sequenceDiagram
    participant E as executor
    participant S as coordinator
    E->>S: GET /v1/channel (WebSocket upgrade)
    E->>S: Noise XK msg 1 (initiator, pinned coordinator key)
    S-->>E: Noise XK msg 2
    E->>S: Noise XK msg 3 (executor static key, encrypted)
    E->>S: hello {machine, user, elevation_available, version, protocol_version}
    alt allowlist failure
        S->>S: drop socket silently
    else protocol mismatch
        S-->>E: refused {reason, expected, actual}
    else ok
        S-->>E: welcome {now, version, protocol_version}
        S->>S: register generation, supersede previous connection
        E->>S: resend outcomes, retained chunks, queued frames, retained finals
    end
    loop every 30s
        E->>S: WebSocket ping (20s pong deadline)
    end
    Note over E,S: channel drop: 15s reconnect grace,<br/>reconnect inside it resumes, supersede schedules nothing
    Note over S: still absent after grace: command relays end<br/>executor_disconnected, transfer relays close,<br/>transfers expire at 60 s idle
```

## 15. Security invariants

1. The master token can only request and poll sessions; it
   cannot approve or execute.
2. Every session is human-approved in an OIDC UI scoped to
   exactly `{machine, user, sudo}`; sudo needs a fresh
   second factor and a connected elevation-capable executor.
3. Session tokens and proofs are AND-combined hybrid
   Ed25519 + ML-DSA-65; neither half alone is ever
   sufficient, and there is no algorithm negotiation.
4. Claims are decoded only after both token signatures
   verify; unknown fields are rejected at every layer.
5. Every execution request carries a single-use,
   route-pinned, body-hashed, purpose-bearing proof;
   invalid proofs never burn nonces, valid proofs refused
   after recording burn theirs only in the cases enumerated
   in section 5, and replay is scoped to `(jti, nonce)`.
6. The coordinator registry is checked on every use, so
   revocation and expiry take effect immediately at the
   coordinator; in-flight work is cancelled on revocation.
7. Executors and the helper independently re-verify token,
   claims, key binding, proof, and local policy; channel
   identity is never authorization.
8. Audit start is appended and fsynced before execution or
   file landing; audit failure blocks the action.
9. Commands are argv-form, stdin-null, environment-cleared,
   process-group-killed on timeout/cancel, and capped at
   120 s by client, coordinator, and executor.
10. Elevation exists only through the root helper, which
    re-verifies everything, checks peer credentials before
    and after verification, and runs one command at a time.
    File transfer as root is refused in both directions.
11. Transfer start bodies are inside the proof hash;
    `transfer_id` is never authority; every chunk carries
    its own fresh proof over its metadata.
12. Upload integrity is end-to-end (signed size + SHA-384
    verified by the executor); download bytes land only
    after started-answer verification, with the coordinator-trust
    caveat of section 10.5.
13. Low-order/all-zero keys are refused at load and pin
    time; key files are owner-only and never overwritten;
    session seeds never leave the client session file.
14. Every queue, relay, store, and retained state is
    capped and fails closed or refuses diagnosably rather
    than growing without bound (section 13).
15. Lockstep upgrades only: a protocol-version mismatch is
    refused explicitly, never negotiated or silently
    tolerated.
