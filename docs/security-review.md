# Security review checklist (#22)

First pass performed 2026-12-24 against the implementation;
channel authentication (#15/#100), sudo mechanism (#14),
streaming (#68), and file transfer (#58) have since landed and
the entries below were refreshed 2026-12-26, with stale claims
corrected 2026-12-27 (#692). Current invariants
live in `.llms/security.md`; this file is the review evidence
trail, and entries describe the state at their review date
unless a later correction is noted. A full five-area code
review on 2026-12-26 filed the v1.0 task list as issues
#539-#564.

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
    Accepted by decision (#203, 2026-12-24): reasoning recorded
    in `.llms/security.md`, proof freshness shrunk from
    5 minutes to 60 seconds plus skew allowance as the paired
    mitigation.
- Registry: approval transaction atomicity, revocation immediacy,
  exact claim matching.
  - Verified by registry tests; revocation is a status flip
    checked on every command at the proxy.
  - Verified (#221): exact matching rejects each mismatched
    field (machine, user, sudo, expiry, session-key binding),
    a validly signed token with no registry record, and
    tampered registry fields or session keys; commands verify
    one second before expiry and are rejected at expiry.
  - Verified (#221): widening, denied, and expired approvals
    write no record and leave the request pending or terminal;
    a registry-insert conflict rolls back the approval flip;
    revocation removes the token from poll and is idempotent.
- Master token: hash-only storage, constant-time compare, rate
  limit, rotation procedure.
  - Verified in spec and server core; rotation is a single-hash
    swap (brief create/poll failure window), decided.
  - Hardened in #207: digest compare via `subtle` `ConstantTimeEq`
    instead of a hand-rolled XOR fold, strict 96-hex-digit hash
    config, correct/wrong-token and malformed-config tests.
  - Finding, decided: the create rate limit counts only
    authenticated attempts; failed master-token attempts on
    create and poll are not rate-limited, and the server
    deliberately has no failed-authentication rate limit. The
    token is 32 random bytes, so online guessing is infeasible;
    a global limit would be a lockout denial-of-service.
    Trusted forwarded-IP handling landed in #224 for
    requestor-IP recording (explicit trusted-proxy config,
    default trusts none, spoofed headers from untrusted peers
    ignored, malformed headers fail safe to the peer); it does
    not add a per-IP failed-authentication limit.
    Per-IP rate limiting of the unauthenticated routes at the
    fronting layer is a required deployment duty (#553);
    approval spam stays bounded by the post-auth create limit.
    Reasoning recorded in `.llms/security.md`.
- Approval UI: OIDC state/nonce/PKCE, admins group, CSRF, cookie
  flags, sudo fresh second factor, session fixation.
  - Verified: `axum_csrf` double-submit, tower-sessions cookie
    Secure/HttpOnly/SameSite=Lax scoped to `/ui`, login cycles
    the session id, absolute 15-minute expiry checked on load.
  - Fixed in #362: responses carried no security headers;
    every response now sends `nosniff`, `no-referrer`, frame
    denial, and `Cache-Control: no-store`.
  - Disposition (#718): provider second-factor enrollment is
    a deployment-owned verification, accepted as such; the
    requirement, fail-closed behaviour without it, and the
    residual are recorded once in `.llms/security.md`.
  - Fixed in #423: a far-future `auth_time` read as a negative
    age and counted as fresh; sudo approval now bounds
    `auth_time` on both sides (-60s skew allowance to the
    5-minute window).
  - Reviewed #423 (2026-12-25): provider compromise passes
    every approval check including sudo fresh second factor,
    because subject, group, `auth_time`, `amr`, and `acr` are
    all provider-asserted; execution still requires the master
    token and session-key proof on poll. Evidence and recovery
    in `.llms/security.md`.
  - Fixed in #423: a configured two-factor `acr` was
    requested via `acr_values` but never enforced; sudo
    approval now requires the exact configured `acr` when
    one is set, and fresh authorize requests carry
    `max_age=300`. The far-future `auth_time` bound from
    the same review is the separate change in #444.
  - Findings filed from #423: stale-sudo re-authentication not
    wired (#430), approver attribution not recorded (#431),
    accepted `amr` vocabulary decision (#432), approver subject
    allowlist decision (#433), unused duplicate ID-token claims
    validation (#434). Since landed: stale-sudo re-authentication
    redirects through a fresh provider login and back to the
    pending request (#430), and approver attribution (subject,
    `auth_time`, sorted `amr`, `acr`, provider username when
    asserted) is recorded atomically with the registry record
    (#431, #627).
  - Fixed in #356: the unauthenticated login route inserted one
    in-flight pending-auth entry per hit with no size cap, so a
    login flood inside one 10-minute expiry window grew
    coordinator memory without bound and amplified into a
    provider discovery fetch per hit. Live entries were capped
    at 64 with refusal when full; the current bound (#553) is
    256 live entries with evict-oldest past the cap, so a flood
    can at worst evict an in-flight login the approver retries
    and cannot lock the approver out.
- Executor: local policy independence, audit-before-execute,
  environment clearing, timeout kill, path handling in file
  receiver (traversal, symlink, overwrite).
  - Verified: identity/policy checked before audit append,
    audit append failure blocks execution, environment cleared
    plus a minimal default PATH that caller-supplied `--env`
    pairs can override (they are applied after the default),
    timeout kills the child.
  - Fixed in this pass: buffered `execute()` read pipes only
    after exit, deadlocking on output beyond the pipe buffer
    until the timeout kill. Reader threads now drain both
    streams concurrently; regression test at 1 MiB per stream.
  - Executor host root (#422): accepted explicitly in
    `.llms/security.md` as a compromise level; the executor
    does not survive root on its own host. Blast radius is
    that host/instance (channel-key impersonation until the
    pin is removed, local audit untrustworthy), because
    executor/helper configuration carries issuer public keys
    only, plus the channel private key: no issuer private
    keys, master token, session seeds, or OIDC credentials.
    Recovery is host recovery, session revocation for that
    machine, and channel-key rotation with old-pin removal;
    issuer rotation is not required by this level alone.
  - Fixed in #422: a plain executor instance configured as
    root would have executed non-elevated sessions as root,
    bypassing the sudo flag, fresh-factor approval, and the
    root-owned helper allowlist. Startup now refuses uid 0
    and non-elevated execution refuses a uid-0 identity even
    when the process already is uid 0, with tests.
  - Finding resolved: captured output was unbounded and an
    oversized Result frame exceeded the 32 KiB Noise cap,
    tearing down the channel and resend-looping (#202). The
    captured-output path is deleted; streaming (#68) is the
    only output mode, with bounded queues and backpressure.
  - File transfer is wired end to end (#58): command-shaped
    proof starts in both directions (the signed transfer
    manifest was deleted, #549/#550), windowed-batch upload,
    offset download with trailer size/SHA-384 verification,
    and file transfer as root is refused.
- Channel: authentication both directions, executor-initiated
  reconnect, coordinator compromise blast radius.
  - Verified: Noise XK with pinned static keys both ways,
    allowlist by `(machine, user)`, reverse-connect only,
    channel is identity only and every command re-verifies.
  - Hardened in #365: the pre-registration phase (XK, Hello,
    allowlist, Welcome; executor side also the WebSocket
    connect) runs under a shared 15-second deadline at both
    ends, so an unauthenticated peer cannot hold upgraded
    sockets open indefinitely and a stalled coordinator fails
    the executor attempt into backoff instead of wedging its
    reconnect loop.
- Client relay intake: coordinator NDJSON line buffering.
  - Finding fixed in #366: command assembly, plain relay, and
    transfer records read relay lines with `BufRead::lines()`,
    buffering a single line without bound before parsing, so a
    compromised or malfunctioning coordinator could force
    arbitrary client allocation. All three consumers now share
    one bounded reader capped at 128 KiB per line
    (`MAX_RELAY_LINE_BYTES`), well above the largest legitimate
    chunk/final/result/ack/trailer record; over-cap lines are a
    transport error, with refusal and at-cap tests.
  - Fixed in #344: both channel ends accepted the WebSocket
    library defaults (64 MiB message, 16 MiB frame) although
    no legitimate Noise wire frame exceeds 32 KiB plus the
    AEAD tag; message and frame size are now capped at that
    bound on the coordinator upgrade and the executor
    dial-out.
- Request size: body limits on every body-bearing route.
  - Fixed in #363: create/poll and UI form posts accepted
    the 2 MiB extractor default although legitimate bodies
    are a few KiB; they now cap at 32 KiB and 4 KiB.
  - Since capped (#384): command and transfer-start signed
    envelopes cap at 128 KiB and one windowed upload chunk
    batch at 1 MiB; the channel WebSocket route carries its
    own wire-frame caps. No body-bearing route is uncapped.
- Runtime environment: process hardening, seed file permissions,
  backup encryption, Discord webhook secrecy, log contents.
  - Repo states requirements only; deployment is external.
  - Corrected (#692): audit records deliberately carry
    unredacted command `argv`, `cwd`, and `env` pairs and
    capped recorded output content, so secrets a command
    prints or receives in its environment persist in the
    executor-local audit log by design, mitigated by
    owner-only log permissions; the coordinator audit keeps
    only the lossy command rendering without `env`. Tokens
    and seeds are never logged. Webhook URL is runtime
    configuration, never committed.
- Dependencies: ml-dsa unaudited status, cargo audit, pinned
  versions.
  - Verified: exact pins, cargo-audit in CI, ML-DSA risk and
    hybrid bound recorded in `.llms/`.
  - Disclosed (#716): RUSTSEC-2023-0071 (`rsa` via
    `openidconnect`) is ignored in `.cargo/audit.toml`; no RSA
    private key is held and `rsa` only verifies provider
    signatures, with the acceptance and revisit trigger in
    `.llms/security.md`. Cargo-audit warnings do not gate CI;
    vulnerability advisories do.
- Database write: registry, pending-request, nonce, and audit
  integrity against a writer who has no issuer keys.
  - Verified (#420): an inserted or tampered registry record
    cannot execute, because the proxy requires both issuer
    signatures plus an active record matching the claims and
    session-key binding exactly, and the executor re-verifies
    independently (#221).
  - Finding fixed in #420: approval trusted the stored pending
    row, so database write could plant or widen a request
    (unknown machine or user, TTL or sudo past the caps,
    malformed purpose, over-long pending window) bypassing
    intake, and approval would mint it as stored.
    `Store::approve_and_mint` now re-validates the stored row
    against policy before minting, with tests planting such
    rows directly in SQLite.
  - Residual filed as #439: revocation flip-back, seen-nonce
    deletion, coordinator audit forgery or deletion, and
    within-policy request planting or session-key swapping
    still need a mitigate-or-accept decision each.
