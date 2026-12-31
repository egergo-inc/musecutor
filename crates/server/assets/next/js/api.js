// Snapshot/action client for /ui/next/api/ plus the invalidation
// WebSocket. Snapshots are authoritative; socket events say which
// kinds changed so the client refetches only what it displays.
// Field access tolerates snake_case and camelCase so the client
// does not depend on serialization details.

/**
 * @typedef {Object} PendingRequest
 * @property {string} id
 * @property {number} createdAt  unix seconds
 * @property {number} expiresAt  unix seconds
 * @property {string} machine
 * @property {string} user
 * @property {boolean} sudo
 * @property {number} ttlSecs
 * @property {string} purpose
 * @property {string} fingerprint
 * @property {string} requestorIp
 * @property {string} peerIp
 */

/**
 * @typedef {Object} SessionRow
 * @property {string} jti
 * @property {number} issuedAt
 * @property {number} expiresAt
 * @property {string} machine
 * @property {string} user
 * @property {boolean} sudo
 * @property {string} purpose
 * @property {string} approver
 * @property {number} commandCount
 * @property {number} lastCommandAt  unix seconds, 0 when none
 * @property {string} status  active | expired | revoked
 */

/**
 * @typedef {Object} AuditStream
 * @property {number} bytes
 * @property {string | null} sha384
 * @property {string} text
 * @property {boolean} truncated
 */

/**
 * @typedef {Object} AuditRow
 * @property {string} id
 * @property {number} cursor  audit row id; pagination cursor
 * @property {number} at
 * @property {string} machine
 * @property {string} user
 * @property {boolean} sudo
 * @property {string} purpose
 * @property {string} command
 * @property {string[] | null} argv  exact argv (#849), null when absent
 * @property {string} outcome
 * @property {"ok" | "bad" | "warn"} kind
 * @property {AuditStream | null} stdout
 * @property {AuditStream | null} stderr
 * @property {number | null} durationMs  coordinator-measured runtime (#622)
 * @property {boolean} transfer  a completed/aborted file transfer (#661),
 *   whose command text is `upload {path} ({size} bytes)` or
 *   `download {path}` and whose stdout byte count is bytes moved
 */

/**
 * @typedef {Object} RunningRow
 * @property {string} id  command_id, shared with the audit entry
 * @property {number} startedAt  unix seconds
 * @property {string} machine
 * @property {string} user
 * @property {boolean} sudo  actual root execution, as in audit (#807)
 * @property {boolean} elevated  this command runs as root
 * @property {string} purpose
 * @property {string} command
 * @property {string[] | null} argv  exact argv (#849), null when absent
 * @property {AuditStream} stdout  received bytes + capped prefix
 * @property {AuditStream} stderr
 */

/**
 * @typedef {Object} TransferRow
 * @property {string} id  audit identity, shared with the audit entry
 * @property {string} transferId
 * @property {number} startedAt  unix seconds
 * @property {string} machine
 * @property {string} user
 * @property {boolean} sudo  always false: transfers never elevate (#807)
 * @property {"upload" | "download"} direction
 * @property {string} purpose
 * @property {string} path  executor path; metadata only, never content
 * @property {number} bytes  confirmed bytes so far
 * @property {number | null} totalBytes  whole-file size from the started answer, both directions; null only before it lands
 */

/**
 * @typedef {Object} ExecutorRow
 * @property {string} machine
 * @property {string} user
 * @property {boolean} elevation
 * @property {number} protocol
 * @property {string} pkg
 * @property {number} connectedAt
 * @property {number} lastSeenAt
 */

/** @typedef {"pending" | "sessions" | "audit" | "running" | "executors"} Kind */

/**
 * @typedef {Object} BuildInfo
 * @property {string} version  version label, e.g. v1.1.0 pre-release
 * @property {string} commit  git hash the coordinator was built from
 * @property {string} date  that commit's date
 */

/**
 * @typedef {Object} Snapshot
 * @property {BuildInfo | null} build  coordinator build identity (#781)
 * @property {number} serverNow  unix seconds, for countdown skew
 * @property {number | null} sudoFreshUntil  unix seconds through which
 *   the approver's second factor is fresh for sudo approval, null when
 *   re-authentication is required regardless (#629)
 * @property {PendingRequest[]} pending
 * @property {SessionRow[]} sessions
 * @property {AuditRow[]} audit
 * @property {number} auditTotal  entries retained server-side
 * @property {number | null} auditNextBefore  cursor for older page
 * @property {RunningRow[]} running
 * @property {TransferRow[]} transfers  in-flight transfers (#661)
 * @property {ExecutorRow[]} executors
 */

export class ApiError extends Error {
  /**
   * @param {number} status
   * @param {string} code
   * @param {string} [redirect]
   */
  constructor(status, code, redirect) {
    super(code);
    this.status = status;
    this.code = code;
    this.redirect = redirect;
  }
}

/** @returns {string} */
function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") || "" : "";
}

/**
 * @param {unknown} value
 * @returns {Record<string, unknown>}
 */
function obj(value) {
  return value && typeof value === "object"
    ? /** @type {Record<string, unknown>} */ (value)
    : {};
}

/**
 * First present field among names.
 * @param {Record<string, unknown>} row
 * @param {...string} names
 * @returns {unknown}
 */
function pick(row, ...names) {
  for (const name of names) {
    if (row[name] !== undefined && row[name] !== null) return row[name];
  }
  return undefined;
}

/** @param {unknown} v @returns {string} */
const str = (v) => (v === undefined || v === null ? "" : String(v));
/** @param {unknown} v @returns {number} */
const num = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
};
/** @param {unknown} v @returns {boolean} */
const bool = (v) => v === true || v === 1 || v === "true";
/**
 * Exact argv (#849): only an array of strings counts;
 * anything else (absent, null, mixed types) is null, never
 * a partial argv.
 * @param {unknown} v
 * @returns {string[] | null}
 */
const argv = (v) =>
  Array.isArray(v) && v.every((element) => typeof element === "string")
    ? v
    : null;

/**
 * Unix seconds from a seconds, milliseconds or RFC3339 value.
 * @param {unknown} v
 * @returns {number}
 */
function secs(v) {
  if (typeof v === "string" && /[Tt]/.test(v)) {
    const parsed = Date.parse(v);
    return Number.isFinite(parsed) ? Math.floor(parsed / 1000) : 0;
  }
  const n = num(v);
  return n > 1e12 ? Math.floor(n / 1000) : n;
}

/**
 * Rows from a bare array or a wrapped {key: [...]} payload.
 * @param {unknown} payload
 * @param {...string} keys
 * @returns {Record<string, unknown>[]}
 */
function rows(payload, ...keys) {
  const list = Array.isArray(payload)
    ? payload
    : keys.map((key) => obj(payload)[key]).find(Array.isArray);
  return (Array.isArray(list) ? list : []).map(obj);
}

/**
 * @param {unknown} payload
 * @returns {number} server unix seconds, 0 when absent
 */
function serverNow(payload) {
  return secs(pick(obj(payload), "server_time", "serverTime", "now"));
}

/** @param {Record<string, unknown>} r @returns {PendingRequest} */
function pendingRow(r) {
  return {
    id: str(pick(r, "id", "request_id", "requestId")),
    createdAt: secs(pick(r, "created_at", "createdAt", "created")),
    expiresAt: secs(pick(r, "expires_at", "expiresAt", "expires", "expiry")),
    machine: str(r.machine),
    user: str(r.user),
    sudo: bool(r.sudo),
    ttlSecs: num(pick(r, "ttl_secs", "ttlSecs", "ttl")),
    purpose: str(r.purpose),
    fingerprint: str(pick(r, "fingerprint", "key_fingerprint")),
    requestorIp: str(pick(r, "requestor_ip", "requestorIp")),
    peerIp: str(pick(r, "peer_ip", "peerIp")),
  };
}

/** @param {Record<string, unknown>} r @returns {SessionRow} */
function sessionRow(r) {
  return {
    jti: str(pick(r, "jti", "id")),
    issuedAt: secs(pick(r, "issued_at", "issuedAt", "issued", "created_at")),
    expiresAt: secs(pick(r, "expires_at", "expiresAt", "expires", "expiry")),
    machine: str(r.machine),
    user: str(r.user),
    sudo: bool(r.sudo),
    purpose: str(r.purpose),
    // Username when recorded, subject fallback for older rows.
    approver: str(
      pick(r, "approver_username", "approver", "approver_subject", "approved_by"),
    ),
    commandCount: num(pick(r, "command_count", "commandCount")),
    lastCommandAt: secs(pick(r, "last_command_at", "lastCommandAt")),
    status: str(r.status) || "active",
  };
}

/**
 * @param {unknown} v
 * @returns {AuditStream | null}
 */
function stream(v) {
  if (!v || typeof v !== "object") return null;
  const r = obj(v);
  const sha = pick(r, "sha384", "sha_384", "sha", "hash");
  return {
    bytes: num(pick(r, "bytes", "byte_count", "len")),
    sha384: sha ? str(sha) : null,
    text: str(pick(r, "text", "output", "content", "recorded")),
    truncated: bool(r.truncated),
  };
}

/**
 * Recorded output prefix: base64url bytes decoded lossy, so binary
 * renders with replacement characters like the current UI.
 * @param {unknown} v
 * @returns {string}
 */
function recordedText(v) {
  if (!v) return "";
  const text = str(v);
  try {
    const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return text;
  }
}

/**
 * @param {Record<string, unknown>} completion
 * @param {string} prefix  "stdout" | "stderr"
 * @returns {AuditStream}
 */
function completionStream(completion, prefix) {
  return {
    bytes: num(completion[`${prefix}_bytes`]),
    sha384: completion[`${prefix}_sha384_hex`]
      ? str(completion[`${prefix}_sha384_hex`])
      : null,
    text: recordedText(completion[`${prefix}_base64url`]),
    truncated: bool(completion[`${prefix}_truncated`]),
  };
}

/** @param {Record<string, unknown>} r @returns {AuditRow} */
function auditRow(r) {
  const completion = obj(r.completion);
  const hasCompletion = Boolean(r.completion);
  const outcome = str(pick(r, "outcome", "result", "status"));
  const rejection = pick(r, "rejection_reason", "rejectionReason");
  const exitCode = hasCompletion
    ? completion.exit_code
    : pick(r, "exit_code", "exitCode");
  const timedOut = bool(hasCompletion ? completion.timed_out : pick(r, "timed_out", "timedOut"));
  const cancelled = bool(hasCompletion ? completion.cancelled : r.cancelled);
  let label = outcome;
  // A transfer that ran and then timed out was not
  // rejected (#879): it reads as a timeout, like a
  // timed-out command, not a refusal.
  const transferTimeout =
    rejection === "idle_timeout" || rejection === "start_timeout";
  if (!label) {
    if (transferTimeout) label = "timed out";
    else if (rejection) label = `rejected: ${str(rejection)}`;
    else if (!hasCompletion) label = "—";
    else if (timedOut) label = "no exit code, timed out";
    else if (cancelled) label = "no exit code, cancelled";
    else if (exitCode !== undefined && exitCode !== null) label = `exit ${num(exitCode)}`;
    else label = "no exit code";
  }
  const kind = transferTimeout
    ? "warn"
    : rejection || (exitCode !== undefined && exitCode !== null && num(exitCode) !== 0)
      ? "bad"
      : timedOut || cancelled
      ? "warn"
      : label.startsWith("rejected") || /^exit [^0]/.test(label)
        ? "bad"
        : /timed out|cancelled|no exit code/.test(label)
          ? "warn"
          : "ok";
  const commandId = str(pick(r, "command_id", "commandId"));
  const command = str(pick(r, "command", "argv_text"));
  // A transfer audit entry (#661) carries the executor's
  // transfer command text; its outcome reads as a transfer
  // outcome, not a process exit.
  const transfer = /^(upload|download) \//.test(command);
  return {
    // The command_id is the identity the running card used,
    // so expanded output survives completion (#624).
    id: commandId ||
      str(pick(r, "id", "jti")) +
        `@${secs(pick(r, "at", "created_at", "createdAt", "time", "timestamp"))}`,
    cursor: num(r.id),
    at: secs(pick(r, "at", "created_at", "createdAt", "time", "timestamp")),
    machine: str(r.machine),
    user: str(r.user),
    sudo: bool(pick(r, "sudo", "elevated", "elevate")),
    purpose: str(r.purpose),
    command,
    argv: argv(r.argv),
    transfer,
    outcome: transfer && label === "exit 0" ? "completed" : label,
    kind: transfer && label === "exit 0" ? "ok" : kind,
    durationMs: hasCompletion && completion.duration_ms !== undefined && completion.duration_ms !== null
      ? num(completion.duration_ms)
      : null,
    stdout: hasCompletion ? completionStream(completion, "stdout") : stream(r.stdout),
    stderr: hasCompletion ? completionStream(completion, "stderr") : stream(r.stderr),
  };
}

/** @param {Record<string, unknown>} r @returns {RunningRow} */
function runningRow(r) {
  return {
    id: str(pick(r, "command_id", "commandId", "id")),
    startedAt: secs(pick(r, "started_at", "startedAt")),
    machine: str(r.machine),
    user: str(r.user),
    sudo: bool(r.sudo),
    elevated: bool(pick(r, "elevated", "elevate")),
    purpose: str(r.purpose),
    command: str(r.command),
    argv: argv(r.argv),
    stdout: completionStream(r, "stdout"),
    stderr: completionStream(r, "stderr"),
  };
}

/** @param {Record<string, unknown>} r @returns {TransferRow} */
function transferRow(r) {
  const total = pick(r, "total_bytes", "totalBytes");
  return {
    id: str(pick(r, "id", "audit_id", "auditId")),
    transferId: str(pick(r, "transfer_id", "transferId")),
    startedAt: secs(pick(r, "started_at", "startedAt")),
    machine: str(r.machine),
    user: str(r.user),
    sudo: bool(r.sudo),
    direction: str(r.direction) === "upload" ? "upload" : "download",
    purpose: str(r.purpose),
    path: str(r.path),
    bytes: num(r.bytes),
    totalBytes: total === undefined ? null : num(total),
  };
}

/** @param {Record<string, unknown>} r @returns {ExecutorRow} */
function executorRow(r) {
  return {
    machine: str(r.machine),
    user: str(r.user),
    elevation: bool(pick(r, "elevation", "elevation_available", "elevated")),
    protocol: num(pick(r, "protocol", "protocol_version")),
    pkg: str(pick(r, "package", "package_version", "pkg", "version")),
    connectedAt: secs(pick(r, "connected_at", "connectedAt", "connected_since", "connected")),
    lastSeenAt: secs(pick(r, "last_seen_at", "lastSeenAt", "last_seen", "lastSeen")),
  };
}

/**
 * @param {string} path
 * @returns {Promise<unknown>}
 */
async function getJson(path) {
  const response = await fetch(path, {
    credentials: "same-origin",
    headers: { accept: "application/json" },
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    const body = obj(payload);
    throw new ApiError(
      response.status,
      str(pick(body, "error", "code")) || `http_${response.status}`,
      body.redirect ? str(body.redirect) : undefined,
    );
  }
  return payload;
}

/** @type {Record<Kind, {path: string, keys: string[], row: (r: Record<string, unknown>) => unknown}>} */
const KIND_ENDPOINTS = {
  pending: { path: "/ui/next/api/pending", keys: ["pending", "requests", "items"], row: pendingRow },
  sessions: { path: "/ui/next/api/sessions", keys: ["sessions", "items"], row: sessionRow },
  audit: { path: "/ui/next/api/audit", keys: ["audit", "entries", "items"], row: auditRow },
  running: { path: "/ui/next/api/running", keys: ["running", "items"], row: runningRow },
  executors: { path: "/ui/next/api/executors", keys: ["executors", "items"], row: executorRow },
};

/**
 * Fetch only the named snapshot kinds; the result is a partial
 * Snapshot carrying just those lists plus serverNow.
 * @param {Kind[]} kinds
 * @returns {Promise<Partial<Snapshot> & {serverNow: number}>}
 */
export async function fetchKinds(kinds) {
  const payloads = await Promise.all(
    kinds.map((kind) => getJson(KIND_ENDPOINTS[kind].path)),
  );
  /** @type {Record<string, unknown>} */
  const partial = { serverNow: 0 };
  kinds.forEach((kind, i) => {
    const endpoint = KIND_ENDPOINTS[kind];
    partial.serverNow = partial.serverNow || serverNow(payloads[i]);
    // Build identity rides every snapshot envelope (#781);
    // the first payload that carries it wins.
    const build = obj(obj(payloads[i]).build);
    if (!partial.build && (build.version || build.commit || build.date)) {
      partial.build = {
        version: str(build.version),
        commit: str(build.commit),
        date: str(build.date),
      };
    }
    partial[kind] = rows(payloads[i], ...endpoint.keys).map(endpoint.row);
    if (kind === "audit") {
      // Pagination metadata rides the audit payload (#625); a
      // scoped refetch must carry it or the toolbar counts and
      // load-older cursor would go stale.
      const body = obj(payloads[i]);
      partial.auditTotal = num(body.total);
      partial.auditNextBefore =
        body.next_before === null || body.next_before === undefined
          ? null
          : num(body.next_before);
    }
    if (kind === "running") {
      // In-flight transfers ride the running payload
      // (#661); a scoped refetch must carry them or the
      // transfer cards would go stale.
      partial.transfers = rows(payloads[i], "transfers").map(transferRow);
    }
    if (kind === "pending") {
      // The sudo freshness deadline rides the pending payload
      // (#629); a scoped refetch must not drop it, or the
      // approve button would always signal re-authentication.
      const freshUntil = pick(obj(payloads[i]), "sudo_fresh_until", "sudoFreshUntil");
      partial.sudoFreshUntil = freshUntil === undefined ? null : secs(freshUntil);
    }
  });
  return /** @type {Partial<Snapshot> & {serverNow: number}} */ (partial);
}

/**
 * Fetch every snapshot kind.
 * @returns {Promise<Snapshot>}
 */
export async function fetchSnapshot() {
  const partial = await fetchKinds(["pending", "sessions", "audit", "running", "executors"]);
  return /** @type {Snapshot} */ (partial);
}

/**
 * One older audit page behind the cursor (#625). The cursor is
 * the audit row id, so entries recorded while paging cannot
 * duplicate or hide rows.
 * @param {number} before
 * @returns {Promise<{entries: AuditRow[], total: number, nextBefore: number | null}>}
 */
export async function fetchAuditPage(before) {
  const page = await getJson(
    `/ui/next/api/audit?before=${encodeURIComponent(before)}&limit=50`,
  );
  const body = obj(page);
  return {
    entries: rows(page, "audit", "entries", "items").map(auditRow),
    total: num(body.total),
    nextBefore:
      body.next_before === null || body.next_before === undefined
        ? null
        : num(body.next_before),
  };
}

/**
 * @param {string} path
 * @param {Record<string, unknown>} body
 * @returns {Promise<unknown>}
 */
async function postJson(path, body) {
  const response = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "content-type": "application/json",
      accept: "application/json",
      "x-csrf-token": csrfToken(),
    },
    body: JSON.stringify({ csrf: csrfToken(), ...body }),
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    const parsed = obj(payload);
    throw new ApiError(
      response.status,
      str(pick(parsed, "error", "code", "message")) || `http_${response.status}`,
      parsed.redirect ? str(parsed.redirect) : undefined,
    );
  }
  return payload;
}

/**
 * @param {string} id
 * @param {number} ttlSecs
 * @param {boolean} sudo
 * @returns {Promise<unknown>}
 */
export function approve(id, ttlSecs, sudo) {
  return postJson(`/ui/next/api/requests/${encodeURIComponent(id)}/approve`, {
    ttl_secs: ttlSecs,
    sudo,
  });
}

/** @param {string} id @returns {Promise<unknown>} */
export function deny(id) {
  return postJson(`/ui/next/api/requests/${encodeURIComponent(id)}/deny`, {});
}

/** @param {string} jti @returns {Promise<unknown>} */
export function revoke(jti) {
  return postJson(`/ui/next/api/sessions/${encodeURIComponent(jti)}/revoke`, {});
}

/** @returns {Promise<unknown>} */
export function logout() {
  return postJson("/ui/next/api/logout", {});
}

/**
 * Web-push opt-in state (#674): whether the coordinator holds
 * a VAPID keypair, and its public key.
 * @returns {Promise<{enabled: boolean, publicKey: string}>}
 */
export async function fetchPushConfig() {
  const body = obj(await getJson("/ui/next/api/push"));
  return {
    enabled: body.enabled === true,
    publicKey: str(pick(body, "public_key", "publicKey")),
  };
}

/**
 * @param {string} endpoint
 * @param {string} p256dh
 * @param {string} auth
 * @returns {Promise<unknown>}
 */
export function pushSubscribe(endpoint, p256dh, auth) {
  return postJson("/ui/next/api/push/subscribe", {
    endpoint,
    keys: { p256dh, auth },
  });
}

/**
 * @param {string} endpoint
 * @returns {Promise<unknown>}
 */
export function pushUnsubscribe(endpoint) {
  return postJson("/ui/next/api/push/unsubscribe", { endpoint });
}

/**
 * @typedef {Object} UiEvent
 * @property {string} type  "hello" | "invalidate" | "pong"
 * @property {number} revision
 * @property {Kind[]} kinds  touched kinds (invalidate only)
 */

/**
 * Invalidation socket with reconnect backoff. The client sends only
 * ping frames; server frames are parsed and handed to onEvent so
 * the caller can refetch only the kinds that changed.
 * Authorization failure stops the loop for good (#663) and is
 * reported through onUnauthorized; the caller stops its own
 * timers and prompts for reauthorization. Two shapes: an
 * established socket the server closes with a "ui session …"
 * reason (expiry or logout), and a handshake refused before the
 * socket ever opened. The browser WebSocket API hides the
 * handshake HTTP status, so the second shape is confirmed with
 * exactly one snapshot probe: a 401 probe means the session is
 * gone, anything else (network down, 5xx, probe succeeding)
 * keeps the normal reconnect backoff for a transient outage.
 * Either way a dead session costs a bounded handful of 401s,
 * never a retry storm.
 * @param {{onEvent: (event: UiEvent) => void, onState: (connected: boolean) => void,
 *          onUnauthorized: () => void}} hooks
 *
 * A hidden tab does no polling (#662): no ping frames and no
 * reconnect attempts while document.hidden, and a tab that loads
 * hidden does not connect at all until it is first shown. A socket
 * that is already open when the tab hides is kept passively open
 * rather than closed: it costs no client-initiated traffic without
 * pings, invalidation frames arriving meanwhile fetch nothing
 * (the caller records them and refetches only the affected kinds
 * on return, or nothing when none arrived over a socket that
 * stayed connected, #770),
 * and if the fronting layer drops the idle socket the close is
 * noticed and reconnecting is deferred until the tab is visible
 * again. Closing on hide would instead force a fresh handshake
 * (and its 401 risk on an expired session) on every tab switch.
 * @returns {() => void} stop function
 */
export function connectEvents(hooks) {
  let stopped = false;
  let attempt = 0;
  /** @type {WebSocket | null} */
  let socket = null;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let timer = null;
  /** @type {ReturnType<typeof setInterval> | null} */
  let ping = null;

  const scheduleReconnect = () => {
    if (stopped || document.hidden) return;
    attempt += 1;
    const delay = Math.min(15000, 500 * 2 ** Math.min(attempt, 5));
    timer = setTimeout(open, delay);
  };
  const stopPing = () => {
    if (ping) clearInterval(ping);
    ping = null;
  };
  const startPing = () => {
    stopPing();
    ping = setInterval(() => {
      if (socket && socket.readyState === WebSocket.OPEN) socket.send("ping");
    }, 25000);
  };

  const open = () => {
    if (stopped || document.hidden) return;
    if (
      socket &&
      (socket.readyState === WebSocket.OPEN ||
        socket.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }
    const scheme = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${scheme}//${location.host}/ui/next/events`);
    socket = ws;
    let opened = false;
    ws.addEventListener("open", () => {
      opened = true;
      attempt = 0;
      hooks.onState(true);
      if (!document.hidden) startPing();
    });
    ws.addEventListener("message", (message) => {
      let frame = null;
      try {
        frame = JSON.parse(String(message.data));
      } catch {
        frame = null;
      }
      const kinds = Array.isArray(frame?.kinds)
        ? frame.kinds.filter((/** @type {string} */ kind) => kind in KIND_ENDPOINTS)
        : [];
      hooks.onEvent({
        type: typeof frame?.type === "string" ? frame.type : "invalidate",
        revision: num(frame?.revision),
        kinds,
      });
    });
    ws.addEventListener("close", (event) => {
      stopPing();
      if (socket === ws) socket = null;
      hooks.onState(false);
      if (stopped) return;
      if (event.reason.startsWith("ui session")) {
        stopped = true;
        hooks.onUnauthorized();
        return;
      }
      if (document.hidden) {
        // No probe or reconnect while hidden (#662); the
        // visible resync refetch surfaces a dead session
        // through the snapshot 401 path instead.
        return;
      }
      if (opened) {
        scheduleReconnect();
        return;
      }
      // Handshake refused (401, 403, or the server unreachable):
      // one probe decides whether this is a dead session.
      void (async () => {
        try {
          await getJson("/ui/next/api/pending");
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) {
            if (!stopped) {
              stopped = true;
              hooks.onUnauthorized();
            }
            return;
          }
        }
        scheduleReconnect();
      })();
    });
    ws.addEventListener("error", () => {
      ws.close();
    });
  };

  const onVisibility = () => {
    if (stopped) return;
    if (document.hidden) {
      stopPing();
      if (timer) clearTimeout(timer);
      timer = null;
      return;
    }
    if (socket && socket.readyState === WebSocket.OPEN) startPing();
    else if (!socket) open();
  };
  document.addEventListener("visibilitychange", onVisibility);
  open();
  return () => {
    stopped = true;
    document.removeEventListener("visibilitychange", onVisibility);
    if (timer) clearTimeout(timer);
    stopPing();
    if (socket) socket.close();
  };
}
