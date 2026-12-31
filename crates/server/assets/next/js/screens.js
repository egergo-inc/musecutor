// Screen builders. Every server-supplied string is inserted as a text
// node through h(); nothing here builds HTML strings.

import { h, svg } from "./dom.js";
import { formatCommand } from "./format.js";
import { mascot } from "./mascot.js";
import { shellQuoteCommand } from "./shell.js";

/**
 * @typedef {import("./api.js").Snapshot} Snapshot
 * @typedef {import("./api.js").PendingRequest} PendingRequest
 * @typedef {import("./api.js").AuditStream} AuditStream
 * @typedef {import("./api.js").RunningRow} RunningRow
 * @typedef {import("./api.js").TransferRow} TransferRow
 */

/**
 * @typedef {Object} UiState
 * @property {string} auditSearch
 * @property {string} auditFilter
 * @property {boolean} auditLoadingMore
 * @property {"formatted" | "raw"} commandFormat
 * @property {Set<string>} expanded
 * @property {Set<string>} collapsedRunning  running cards start open
 * @property {string} sessionsFilter
 * @property {string | null} confirmRevoke
 * @property {Record<string, {ttl: number, sudo: boolean}>} approval
 * @property {boolean} busy
 */

/**
 * @typedef {Object} Ctx
 * @property {Snapshot} data
 * @property {UiState} ui
 * @property {boolean} connected
 * @property {boolean} unauthorized
 * @property {number} skewSecs  serverNow - clientNow at last snapshot
 * @property {() => void} rerender
 * @property {(msg: string, kind?: string) => void} toast
 * @property {(req: PendingRequest, ttl: number, sudo: boolean) => void} onApprove
 * @property {(req: PendingRequest) => void} onDeny
 * @property {(jti: string) => void} onRevoke
 * @property {() => void} onLoadMoreAudit
 */

/** @param {number} s @returns {string} */
export function fmtDur(s) {
  s = Math.max(0, Math.round(s));
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
  if (s >= 60) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
  return `${s}s`;
}

/** @param {number} s @returns {string} */
export function fmtTTL(s) {
  if (s >= 3600 && s % 3600 === 0) return `${s / 3600} hour${s > 3600 ? "s" : ""}`;
  if (s >= 60 && s % 60 === 0) return `${s / 60} min`;
  return `${s} sec`;
}

// Absolute timestamps render in the browser's local timezone, with the
// zone named so the instant is unambiguous. One cached formatter;
// undefined locale/timeZone means the viewer's own settings.
const localTimeFormat = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
  timeZoneName: "short",
});

/** @param {number} secs @returns {string} */
export function fmtTime(secs) {
  if (!secs) return "—";
  return localTimeFormat.format(new Date(secs * 1000));
}

/**
 * Elapsed-time label, formatted like the expires-in countdown
 * (fmtDur) so it can tick every second without coarse jumps.
 * @param {number} elapsedSecs
 * @returns {string}
 */
export function fmtAgo(elapsedSecs) {
  const s = Math.max(0, Math.round(elapsedSecs));
  if (s < 5) return "just now";
  if (s < 3600) return `${fmtDur(s)} ago`;
  const h = Math.floor(s / 3600);
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  const sec = String(s % 60).padStart(2, "0");
  return `${h}h ${m}m ${sec}s ago`;
}

/**
 * @param {Ctx} ctx
 * @param {number} secs
 * @returns {string}
 */
function rel(ctx, secs) {
  return fmtRel(secs, Date.now() / 1000 + ctx.skewSecs);
}

/**
 * Relative time against an explicit now; main.js ticks
 * [data-rel] spans once a second with this (#627). Formatting
 * is fmtAgo's, so activity labels tick at the same resolution
 * as every other elapsed label.
 * @param {number} secs
 * @param {number} nowSecs
 * @returns {string}
 */
export function fmtRel(secs, nowSecs) {
  if (!secs) return "—";
  return fmtAgo(nowSecs - secs);
}

/**
 * Elapsed-time span; main.js ticks [data-ago] once a second, updating
 * textContent in place (no re-render, so the mascot animation and
 * scroll/focus state are untouched).
 * @param {number} secs unix seconds
 * @returns {HTMLElement}
 */
function ago(secs) {
  if (!secs) return h("span", {}, "—");
  return h("span", { class: "ago", "data-ago": String(secs) }, "…");
}

/**
 * Ticking relative-time span.
 * @param {Ctx} ctx
 * @param {number} secs
 * @param {string} prefix
 * @returns {HTMLElement}
 */
function relSpan(ctx, secs, prefix) {
  return h(
    "span",
    { "data-rel": String(secs), "data-rel-prefix": prefix },
    `${prefix}${rel(ctx, secs)}`,
  );
}

/** @param {boolean} sudo @returns {HTMLElement} */
function sudoPill(sudo) {
  return h("span", { class: sudo ? "pill sudo" : "pill nosudo" }, sudo ? "sudo" : "no sudo");
}

/**
 * Countdown span; main.js ticks [data-countdown] once a second.
 * @param {number} expiresAt unix seconds
 * @returns {HTMLElement}
 */
function countdown(expiresAt) {
  return h("span", { class: "countdown", "data-countdown": String(expiresAt) }, "…");
}

/**
 * @param {string} eyebrow
 * @param {string} title
 * @param {string | null} lede
 * @param {(string | Node)[]} bubble
 * @param {import("./mascot.js").MascotState} state
 * @returns {HTMLElement}
 */
function hero(eyebrow, title, lede, bubble, state) {
  return h(
    "section",
    { class: "hero" },
    h("div", { class: "hero-mascot", "aria-hidden": "true" }, mascot(state, undefined, "hero")),
    h(
      "div",
      { class: "hero-copy" },
      h("p", { class: "eyebrow" }, eyebrow),
      h("h1", {}, title),
      lede ? h("p", { class: "lede" }, lede) : null,
      h("span", { class: "bubble" }, bubble),
    ),
  );
}

/**
 * @param {string} heading
 * @param {string} text
 * @returns {HTMLElement}
 */
function emptyCard(heading, text) {
  return h(
    "div",
    { class: "card empty" },
    mascot("sleepy", "Sleepy Pip", "empty"),
    h("h2", {}, heading),
    h("p", {}, text),
  );
}

/**
 * @param {Ctx} ctx
 * @param {string} text
 * @param {string} what
 */
async function copyText(ctx, text, what) {
  try {
    await navigator.clipboard.writeText(text);
    ctx.toast(`${what} copied.`);
  } catch {
    ctx.toast(`Could not copy ${what.toLowerCase()} in this browser.`, "warn");
  }
}

/**
 * Compact command row shared by the running and finished
 * audit cards (#843): the command block carries a small
 * copy icon button overlaid in its top-right corner
 * (space reserved in the block's padding, so the button
 * never covers command text), and output show/hide is a
 * chevron button beside the block instead of full text
 * buttons squeezing the command.
 *
 * Copy (#850) copies the exact argv as a shell-quoted
 * command line, never the lossy space-joined rendering.
 * Without recorded argv there is no faithful text to copy,
 * so the icon is disabled with the reason as its tooltip
 * instead of silently copying a wrong command. The promise
 * is argv-faithful only: cwd, env and elevation are not
 * part of the copied text. Transfer rows pass argv=false
 * and get no copy control; their text was never a command.
 * @param {Ctx} ctx
 * @param {HTMLElement} block command block element (display only)
 * @param {string[] | null | false} argv exact argv (#849),
 *   null when absent, false for transfer rows
 * @param {{open: boolean, onToggle: () => void} | null} toggle
 * @returns {HTMLElement}
 */
function commandRow(ctx, block, argv, toggle) {
  const copyIcon = svg(
    "svg",
    {
      viewBox: "0 0 24 24",
      width: "17",
      height: "17",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "2",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
      focusable: "false",
    },
    svg("rect", { x: "9", y: "9", width: "12", height: "12", rx: "2" }),
    svg("path", {
      d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1",
    }),
  );
  const copyButton =
    argv === false
      ? null
      : !argv || argv.length === 0
        ? h(
            "button",
            {
              class: "btn btn-icon cmd-copy",
              type: "button",
              disabled: true,
              title:
                "Exact argv was not recorded for this command, so there is no faithful command to copy.",
              "aria-label": "Copy command unavailable: exact argv was not recorded",
            },
            copyIcon,
          )
        : h(
            "button",
            {
              class: "btn btn-icon cmd-copy",
              type: "button",
              title: "Copy the exact argv as a shell-quoted command line",
              "aria-label": "Copy command",
              onclick: () => copyText(ctx, shellQuoteCommand(argv), "Command"),
            },
            copyIcon,
          );
  const chevron = toggle
    ? svg(
        "svg",
        {
          class: "chev",
          viewBox: "0 0 24 24",
          width: "19",
          height: "19",
          fill: "none",
          stroke: "currentColor",
          "stroke-width": "2.4",
          "stroke-linecap": "round",
          "stroke-linejoin": "round",
          "aria-hidden": "true",
          focusable: "false",
        },
        svg("path", { d: "m6 9 6 6 6-6" }),
      )
    : null;
  return h(
    "div",
    { class: "row cmd-row" },
    h(
      "div",
      { class: "cmd-wrap grow" },
      block,
      copyButton,
    ),
    toggle
      ? h(
          "button",
          {
            class: "btn btn-icon cmd-toggle",
            type: "button",
            title: toggle.open ? "Hide output" : "Show output",
            "aria-label": toggle.open ? "Hide output" : "Show output",
            "aria-expanded": String(toggle.open),
            onclick: toggle.onToggle,
          },
          chevron,
        )
      : null,
  );
}

/**
 * Command display (#844): formatted layout of the exact argv
 * by default, the raw shell-quoted line (the same text copy
 * produces, #850) when the global toggle says raw. Rows
 * without exact argv render the plain joined string in both
 * positions, as before. Display only — copy derives from
 * argv in commandRow, never from this rendering.
 * @param {Ctx} ctx
 * @param {string[] | null} argv exact argv (#849), null when absent
 * @param {string} command lossy joined rendering (historical rows)
 * @returns {HTMLElement}
 */
function commandBlock(ctx, argv, command) {
  if (!argv || argv.length === 0) {
    return h("code", { class: "cmd grow" }, command);
  }
  if (ctx.ui.commandFormat === "raw") {
    return h("code", { class: "cmd grow" }, shellQuoteCommand(argv));
  }
  const formatted = formatCommand(argv);
  if (!formatted) {
    return h("code", { class: "cmd grow" }, shellQuoteCommand(argv));
  }
  if (formatted.lines) {
    // Nested wrappers (#869): every layer's preamble is a
    // deemphasised line, bodies indented by depth.
    return h(
      "code",
      { class: "cmd grow cmd-formatted" },
      formatted.lines.map((line) =>
        line.preamble
          ? h("span", { class: "cmd-preamble" }, line.text, "\n")
          : `${line.text}\n`,
      ),
    );
  }
  return h(
    "code",
    { class: "cmd grow cmd-formatted" },
    formatted.preamble
      ? h("span", { class: "cmd-preamble" }, formatted.preamble, "\n")
      : null,
    formatted.body,
  );
}

/** @param {Ctx} ctx @returns {Node[]} */
export function screenPending(ctx) {
  const list = ctx.data.pending;
  const n = list.length;
  const state = !ctx.connected ? "droopy" : n ? "wave" : "sleepy";
  const bubble = ctx.unauthorized
    ? ["You are signed out — sign in again and I will catch up."]
    : !ctx.connected
      ? ["I lost the coordinator for a moment — reconnecting…"]
      : n
        ? [h("strong", {}, `${n} request${n > 1 ? "s" : ""}`), " waiting for your decision."]
        : ["All quiet. Nothing needs your approval right now."];
  const cards = list.map((r) =>
    h(
      "article",
      { class: "card req-card" },
      h(
        "div",
        {},
        h(
          "div",
          { class: "row" },
          sudoPill(r.sudo),
          h("span", { class: "pill muted" }, "expires in ", countdown(r.expiresAt)),
        ),
        h("p", { class: "purpose" }, r.purpose),
        h(
          "div",
          { class: "meta" },
          h("span", {}, "Machine ", h("b", {}, r.machine)),
          h("span", {}, "User ", h("b", {}, r.user)),
          h("span", {}, "TTL ", h("b", {}, fmtTTL(r.ttlSecs))),
          h("span", {}, "From ", h("b", { class: "mono" }, r.requestorIp)),
          h("span", {}, "Created ", h("b", {}, ago(r.createdAt))),
        ),
      ),
      h(
        "a",
        { class: "btn btn-primary", href: `/ui/next/requests/${encodeURIComponent(r.id)}` },
        "Review",
      ),
    ),
  );
  return [
    hero(
      "Approval queue",
      "Pending requests",
      null,
      bubble,
      state,
    ),
    h(
      "div",
      { class: "stack" },
      n
        ? cards
        : emptyCard(
            "No pending requests",
            "When an agent asks for a session, it will appear here with its machine, user, sudo flag and purpose — and I will wave at you.",
          ),
    ),
  ];
}

/**
 * @param {Ctx} ctx
 * @param {string | null} id
 * @returns {Node[]}
 */
export function screenRequest(ctx, id) {
  const r = ctx.data.pending.find((x) => x.id === id);
  if (!r) {
    return [
      hero(
        "Approval",
        "Nothing to review",
        "That request is no longer pending.",
        ["It may have expired, or someone already decided."],
        "sleepy",
      ),
      h("p", {}, h("a", { class: "btn", href: "/ui/next/pending" }, "Back to pending")),
    ];
  }
  const a = ctx.ui.approval[r.id] ?? { ttl: r.ttlSecs, sudo: r.sudo };
  ctx.ui.approval[r.id] = a;
  a.ttl = Math.min(Math.max(a.ttl, 1), r.ttlSecs);
  if (!r.sudo) a.sudo = false;

  const ttlHuman = h("b", {}, fmtTTL(a.ttl));
  const ttlInput = /** @type {HTMLInputElement} */ (
    h("input", {
      type: "number",
      id: "ttlInput",
      min: "1",
      max: String(r.ttlSecs),
      step: "60",
      value: String(a.ttl),
      "aria-describedby": "ttlHelp",
    })
  );
  const chips = [300, 900, 1800, 3600, 7200]
    .filter((v) => v <= r.ttlSecs)
    .map((v) =>
      h(
        "button",
        {
          type: "button",
          class: `chip${a.ttl === v ? " sel" : ""}`,
          "data-ttl": String(v),
          onclick: () => {
            a.ttl = v;
            ctx.rerender();
          },
        },
        fmtTTL(v),
      ),
    );
  ttlInput.addEventListener("input", () => {
    const v = Math.min(Math.max(Math.round(Number(ttlInput.value) || 0), 1), r.ttlSecs);
    a.ttl = v;
    ttlHuman.textContent = fmtTTL(v);
    chips.forEach((chip) =>
      chip.classList.toggle("sel", Number(chip.dataset.ttl) === v),
    );
  });
  ttlInput.addEventListener("change", () => {
    ttlInput.value = String(a.ttl);
  });

  // Executor liveness for this request's instance, from the
  // executors snapshot the request route also displays, so it
  // updates live on connect/disconnect invalidation (#877).
  // Approval mints regardless; this only informs the approver.
  const executor = ctx.data.executors.find(
    (e) => e.machine === r.machine && e.user === r.user,
  );
  const executorState = !executor
    ? "Offline"
    : executor.elevation
      ? "Connected · sudo available"
      : "Connected · no sudo";
  const executorBanner = !executor
    ? h(
        "div",
        { class: "sudo-banner" },
        mascot("droopy", "Pip looking droopy", "droopy"),
        h(
          "div",
          {},
          h("strong", {}, "The executor is offline."),
          h("br"),
          h(
            "span",
            { class: "muted" },
            "Approving still mints the session and the TTL runs from approval; " +
              "commands, sudo included, work once the executor reconnects. " +
              "Deny or let it expire if you would rather decide while it is connected.",
          ),
        ),
      )
    : r.sudo && !executor.elevation
      ? h(
          "div",
          { class: "sudo-banner" },
          mascot("droopy", "Pip looking droopy", "droopy"),
          h(
            "div",
            {},
            h("strong", {}, "The executor does not advertise sudo."),
            h("br"),
            h(
              "span",
              { class: "muted" },
              "It is connected without a root helper, so granting sudo will not " +
                "make elevation work. You can narrow sudo off below, or approve " +
                "anyway and elevation will work if a helper appears within the TTL.",
            ),
          ),
        )
      : null;

  // Freshness is a server-computed deadline (#629): the
  // button and banner say up front whether approving with
  // sudo goes straight through or detours through
  // re-authentication first. Narrowing sudo off removes
  // the requirement entirely.
  const serverNow = Date.now() / 1000 + ctx.skewSecs;
  const freshUntil = ctx.data.sudoFreshUntil;
  const sudoFresh = freshUntil !== null && serverNow <= freshUntil;
  const needsReauth = a.sudo && !sudoFresh;
  const sudoBanner = r.sudo
    ? h(
        "div",
        { class: "sudo-banner" },
        mascot("sudo", "Pip with a sudo shield", "sudo"),
        h(
          "div",
          {},
          h("strong", {}, "This request asks for sudo."),
          h("br"),
          h(
            "span",
            { class: "muted" },
            sudoFresh
              ? "Your second factor is fresh, so approving with sudo goes straight through. "
              : "Your second factor is not fresh, so approving with sudo sends you through re-authentication first, then back here. ",
            "You can also narrow sudo off below — you can never widen it on.",
          ),
        ),
      )
    : null;

  const sudoToggle = /** @type {HTMLInputElement} */ (
    h("input", {
      type: "checkbox",
      id: "sudoToggle",
      "aria-label": "Grant sudo (requested; can be narrowed off)",
    })
  );
  sudoToggle.checked = a.sudo;
  sudoToggle.addEventListener("change", () => {
    a.sudo = sudoToggle.checked;
    ctx.rerender();
  });
  const switchRow = r.sudo
    ? h(
        "div",
        { class: "switch-row" },
        h("span", { class: "switch" }, sudoToggle, h("span", { class: "track" })),
        h("label", { for: "sudoToggle" }, h("b", {}, "Grant sudo")),
        h(
          "span",
          { class: "muted small" },
          a.sudo
            ? sudoFresh
              ? "As requested. Your second factor is fresh."
              : "As requested. Re-authentication required to approve."
            : "Narrowed off — session will have no sudo.",
        ),
      )
    : h(
        "p",
        { class: "muted note-top" },
        "Sudo was not requested, so it cannot be granted here.",
      );

  const cell = (/** @type {string} */ k, /** @type {string} */ v, mono = false) =>
    h(
      "div",
      { class: "cell" },
      h("div", { class: "k" }, k),
      h("div", { class: mono ? "v mono" : "v" }, v),
    );

  return [
    h("p", {}, h("a", { class: "back", href: "/ui/next/pending" }, "← Pending requests")),
    hero(
      "Approve session",
      "Review this request",
      null,
      r.sudo
        ? ["Careful with this one — ", h("strong", {}, "sudo"), " is on the table."]
        : ["No sudo here. Still worth reading the purpose twice."],
      !ctx.connected ? "droopy" : r.sudo ? "sudo" : "wave",
    ),
    h(
      "article",
      { class: "card" },
      h("p", { class: "eyebrow" }, "Purpose"),
      h("p", { class: "hero-purpose" }, r.purpose),
      h(
        "p",
        { class: "muted small" },
        "Request expires in ",
        countdown(r.expiresAt),
        " · created ",
        ago(r.createdAt),
      ),
      sudoBanner,
      executorBanner,
      h(
        "div",
        { class: "scope" },
        cell("Machine", r.machine),
        cell("User", r.user),
        cell("Executor", executorState),
        cell("Sudo", r.sudo ? "Requested" : "Not requested"),
        cell("Requested TTL", fmtTTL(r.ttlSecs)),
        cell("Requestor IP", r.requestorIp, true),
        cell("Peer IP", r.peerIp, true),
      ),
      h("label", { class: "f", for: "fingerprint" }, "Session key fingerprint"),
      h(
        "div",
        { class: "row" },
        h("code", { class: "cmd grow", id: "fingerprint" }, r.fingerprint),
        h(
          "button",
          {
            class: "btn btn-small",
            type: "button",
            onclick: () => copyText(ctx, r.fingerprint, "Fingerprint"),
          },
          "Copy",
        ),
      ),
      h(
        "label",
        { class: "f", for: "ttlInput" },
        `Granted TTL (seconds, at most ${r.ttlSecs})`,
      ),
      ttlInput,
      h("span", { class: "muted small", id: "ttlHelp" }, " Currently ", ttlHuman, ". Narrowing only."),
      h("div", { class: "chips", role: "group", "aria-label": "TTL presets" }, chips),
      switchRow,
      h(
        "div",
        { class: "actions" },
        h(
          "button",
          {
            class: "btn btn-deny",
            id: "denyBtn",
            type: "button",
            disabled: ctx.ui.busy,
            onclick: () => ctx.onDeny(r),
          },
          "Deny",
        ),
        h(
          "button",
          {
            class: needsReauth ? "btn btn-approve btn-reauth" : "btn btn-approve",
            id: "approveBtn",
            type: "button",
            disabled: ctx.ui.busy,
            // While freshness still holds, main.js flips the
            // button to its re-auth form the second it lapses.
            ...(a.sudo && sudoFresh && freshUntil !== null
              ? { "data-fresh-until": String(freshUntil) }
              : {}),
            onclick: () => ctx.onApprove(r, a.ttl, a.sudo),
          },
          h(
            "span",
            { class: "btn-label" },
            needsReauth ? "Re-authenticate & approve" : "Approve session",
          ),
        ),
      ),
    ),
  ];
}

/** @param {Ctx} ctx @returns {Node[]} */
export function screenSessions(ctx) {
  const active = ctx.data.sessions.filter((s) => s.status === "active").length;
  const rows = ctx.data.sessions
    .filter((s) => ctx.ui.sessionsFilter === "all" || s.status === "active")
    .map((s) => {
      const pill =
        s.status === "active"
          ? h("span", { class: "pill ok" }, h("span", { class: "cdot" }), "active")
          : s.status === "expired"
            ? h("span", { class: "pill muted" }, "expired")
            : h("span", { class: "pill bad" }, "revoked");
      const action =
        s.status !== "active"
          ? h("span", { class: "muted" }, "—")
          : ctx.ui.confirmRevoke === s.jti
            ? h(
                "span",
                { class: "confirm" },
                h("span", { class: "small" }, h("b", {}, "Revoke now?")),
                h(
                  "button",
                  {
                    class: "btn btn-small btn-deny",
                    disabled: ctx.ui.busy,
                    onclick: () => ctx.onRevoke(s.jti),
                  },
                  "Revoke",
                ),
                h(
                  "button",
                  {
                    class: "btn btn-small",
                    onclick: () => {
                      ctx.ui.confirmRevoke = null;
                      ctx.rerender();
                    },
                  },
                  "Keep",
                ),
              )
            : h(
                "button",
                {
                  class: "btn btn-small",
                  onclick: () => {
                    ctx.ui.confirmRevoke = s.jti;
                    ctx.rerender();
                  },
                },
                "Revoke",
              );
      const expiry =
        s.status === "active"
          ? [countdown(s.expiresAt), h("br"), h("span", { class: "muted small" }, fmtTime(s.expiresAt))]
          : [h("span", { class: "muted" }, fmtTime(s.expiresAt))];
      return h(
        "tr",
        {},
        h(
          "td",
          { "data-k": "Purpose" },
          h("b", {}, s.purpose),
          h("br"),
          h(
            "span",
            { class: "muted small" },
            "issued ",
            relSpan(ctx, s.issuedAt, ""),
            ` · ${fmtTime(s.issuedAt)}`,
          ),
        ),
        h("td", { "data-k": "Scope" }, h("b", {}, s.machine), ` / ${s.user}`, h("br"), sudoPill(s.sudo)),
        h("td", { "data-k": "Approver" }, s.approver || "unknown"),
        h(
          "td",
          { "data-k": "Activity" },
          s.commandCount > 0 && s.lastCommandAt
            ? [
                `${s.commandCount} command${s.commandCount === 1 ? "" : "s"} · `,
                relSpan(ctx, s.lastCommandAt, "last "),
              ]
            : h("span", { class: "muted" }, "no commands yet"),
        ),
        h("td", { "data-k": "Status" }, pill),
        h("td", { "data-k": "Expires" }, expiry),
        h("td", { "data-k": "Action" }, action),
      );
    });
  const segButton = (/** @type {string} */ value, /** @type {string} */ label) =>
    h(
      "button",
      {
        class: ctx.ui.sessionsFilter === value ? "sel" : "",
        onclick: () => {
          ctx.ui.sessionsFilter = value;
          ctx.rerender();
        },
      },
      label,
    );
  return [
    hero(
      "Approved sessions",
      "Sessions",
      null,
      active
        ? [
            h("strong", {}, `${active} active`),
            ` session${active > 1 ? "s" : ""} right now. I am keeping an eye on the clock.`,
          ]
        : ["No active sessions. Everyone is locked out, as it should be."],
      !ctx.connected ? "droopy" : "idle",
    ),
    h(
      "div",
      { class: "toolbar" },
      h(
        "div",
        { class: "seg", role: "group", "aria-label": "Session filter" },
        segButton("all", "All"),
        segButton("active", "Active only"),
      ),
      h("span", { class: "muted small" }, "Countdowns update live."),
    ),
    h(
      "div",
      { class: "card table-card" },
      h(
        "table",
        {},
        h(
          "thead",
          {},
          h(
            "tr",
            {},
            h("th", {}, "Purpose"),
            h("th", {}, "Scope"),
            h("th", {}, "Approver"),
            h("th", {}, "Activity"),
            h("th", {}, "Status"),
            h("th", {}, "Expires"),
            h("th", {}, ""),
          ),
        ),
        h(
          "tbody",
          {},
          rows.length
            ? rows
            : h(
                "tr",
                {},
                h("td", { colspan: "7", class: "muted" }, "No sessions match this filter."),
              ),
        ),
      ),
    ),
  ];
}

/**
 * One recorded-output block. The pre carries the owner's stable
 * key plus the stream name as its scroll anchor and output key
 * (#845), so a re-render can restore its inner scroll position
 * and anchor the page to it while it is being read.
 * @param {string} ownerKey stable card key, e.g. `cmd:{id}`
 * @param {string} name
 * @param {AuditStream | null} st
 * @param {string} [emptyText]
 * @returns {Node[]}
 */
function streamBlock(ownerKey, name, st, emptyText = "(no recorded output)") {
  if (!st) return [];
  return [
    h(
      "div",
      { class: "stream-head" },
      name,
      h(
        "span",
        { class: "muted small" },
        `${st.bytes.toLocaleString()} bytes${st.truncated ? " · truncated at 64 KiB" : ""}`,
      ),
    ),
    st.text
      ? h(
          "pre",
          {
            class: "out",
            "data-scroll-anchor": `${ownerKey}:${name}`,
            "data-output-key": `${ownerKey}:${name}`,
          },
          st.text,
        )
      : h("p", { class: "muted small" }, emptyText),
  ].filter((node) => node !== null);
}

/** Human command duration (#622): 240ms, 1.24s, 3m 12s, 1h 5m. @param {number} ms @returns {string} */
function fmtDuration(ms) {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const secs = ms / 1000;
  if (secs < 60) return `${secs.toFixed(secs < 10 ? 2 : 1)}s`;
  const total = Math.round(secs);
  const m = Math.floor(total / 60);
  const s = total % 60;
  if (m < 60) return s ? `${m}m ${s}s` : `${m}m`;
  const h = Math.floor(m / 60);
  return m % 60 ? `${h}h ${m % 60}m` : `${h}h`;
}

/**
 * One in-flight command card (#624): identity and purpose
 * as its audit entry will carry them, ticking elapsed
 * time, and live stdout/stderr from the capped recorded
 * prefix. Output starts expanded; collapsing is remembered
 * per command, and the expanded identity is the
 * command_id the audit entry keeps on completion.
 * @param {Ctx} ctx
 * @param {RunningRow} r
 * @returns {HTMLElement}
 */
function runningCard(ctx, r) {
  const open = !ctx.ui.collapsedRunning.has(r.id);
  // Mirror the open state into the audit expanded set under
  // the shared command_id, so output stays open when the
  // card transitions to its audit entry (#624).
  if (open) ctx.ui.expanded.add(r.id);
  else ctx.ui.expanded.delete(r.id);
  return h(
    "article",
    { class: "card card-pad running-card", "data-scroll-anchor": `cmd:${r.id}` },
    h(
      "div",
      { class: "row" },
      h("span", { class: "pill running" }, h("span", { class: "cdot" }), "running"),
      // Actual elevation only (#807): one pill, never a
      // session-scope sudo pill beside it.
      r.elevated ? h("span", { class: "pill sudo" }, "elevated") : sudoPill(false),
      h(
        "span",
        { class: "muted small" },
        "elapsed ",
        h("span", { class: "elapsed", "data-elapsed": String(r.startedAt) }, "…"),
        ` · started ${fmtTime(r.startedAt)}`,
      ),
      h(
        "span",
        { class: "muted small spacer" },
        h("b", {}, r.machine),
        ` / ${r.user}`,
      ),
    ),
    h("p", { class: "purpose purpose-sm" }, r.purpose),
    commandRow(ctx, commandBlock(ctx, r.argv, r.command), r.argv, {
      open,
      onToggle: () => {
        if (open) ctx.ui.collapsedRunning.add(r.id);
        else ctx.ui.collapsedRunning.delete(r.id);
        ctx.rerender();
      },
    }),
    open
      ? [
          ...streamBlock(`cmd:${r.id}`, "stdout", r.stdout, "(nothing yet)"),
          ...streamBlock(`cmd:${r.id}`, "stderr", r.stderr, "(nothing yet)"),
        ]
      : null,
  );
}

/**
 * One in-flight transfer card (#661): direction, identity
 * and purpose as its audit entry will carry them, ticking
 * elapsed time, and confirmed byte progress against the
 * total, known in both directions from the started
 * answer (#798, #799) so the progress bar always renders
 * once started. Metadata only: no file content is shown.
 * @param {TransferRow} t
 * @returns {HTMLElement}
 */
function transferCard(t) {
  const pct =
    t.totalBytes !== null && t.totalBytes > 0
      ? Math.min(100, Math.floor((t.bytes / t.totalBytes) * 100))
      : null;
  const progress =
    t.totalBytes !== null
      ? `${t.bytes.toLocaleString()} of ${t.totalBytes.toLocaleString()} bytes${pct !== null ? ` (${pct}%)` : ""}`
      : `${t.bytes.toLocaleString()} bytes so far`;
  return h(
    "article",
    {
      class: "card card-pad running-card",
      "data-scroll-anchor": `transfer:${t.id}`,
    },
    h(
      "div",
      { class: "row" },
      h(
        "span",
        { class: "pill running" },
        h("span", { class: "cdot" }),
        t.direction === "upload" ? "uploading" : "downloading",
      ),
      // No sudo pill: transfers never elevate (#807).
      sudoPill(false),
      h(
        "span",
        { class: "muted small" },
        "elapsed ",
        h("span", { class: "elapsed", "data-elapsed": String(t.startedAt) }, "…"),
        ` · started ${fmtTime(t.startedAt)}`,
      ),
      h(
        "span",
        { class: "muted small spacer" },
        h("b", {}, t.machine),
        ` / ${t.user}`,
      ),
    ),
    h("p", { class: "purpose purpose-sm" }, t.purpose),
    h(
      "div",
      { class: "row" },
      h("code", { class: "cmd grow" }, `${t.direction} ${t.path}`),
    ),
    // A native progress element, not an inline-styled
    // fill: the page CSP is style-src 'self', which
    // blocks inline style attributes.
    pct !== null && t.totalBytes !== null
      ? h("progress", {
          class: "transfer-progress",
          value: String(t.bytes),
          max: String(t.totalBytes),
          "aria-label": `${t.direction} progress`,
        })
      : null,
    h(
      "div",
      { class: "meta meta-top" },
      h("span", {}, "transferred ", h("b", {}, progress)),
    ),
  );
}

/** @param {Ctx} ctx @returns {Node[]} */
export function screenAudit(ctx) {
  const q = ctx.ui.auditSearch.trim().toLowerCase();
  const list = ctx.data.audit.filter(
    (e) =>
      (!ctx.ui.auditFilter || e.kind === ctx.ui.auditFilter) &&
      (!q ||
        [e.command, e.purpose, e.machine, e.user, e.outcome]
          .join(" ")
          .toLowerCase()
          .includes(q)),
  );
  const summary = (/** @type {AuditStream | null} */ st) =>
    !st
      ? "—"
      : `${st.bytes.toLocaleString()} B`;
  const cards = list.map((e) => {
    const open = ctx.ui.expanded.has(e.id);
    const hasOut = Boolean(e.stdout || e.stderr);
    return h(
      "article",
      { class: "card card-pad", "data-scroll-anchor": `cmd:${e.id}` },
      h(
        "div",
        { class: "row" },
        h("span", { class: `pill ${e.kind}` }, h("span", { class: "cdot" }), e.outcome),
        sudoPill(e.sudo),
        h("span", { class: "muted small" }, ago(e.at), ` · ${fmtTime(e.at)}`),
        h(
          "span",
          { class: "muted small spacer" },
          h("b", {}, e.machine),
          ` / ${e.user}`,
        ),
      ),
      h("p", { class: "purpose purpose-sm" }, e.purpose),
      commandRow(
        ctx,
        e.transfer
          ? h("code", { class: "cmd" }, e.command)
          : commandBlock(ctx, e.argv, e.command),
        // Transfer text was never a command: no copy control
        // at all (#850). Command rows copy exact argv only.
        e.transfer ? false : e.argv,
        hasOut
          ? {
              open,
              onToggle: () => {
                if (open) ctx.ui.expanded.delete(e.id);
                else ctx.ui.expanded.add(e.id);
                ctx.rerender();
              },
            }
          : null,
      ),
      h(
        "div",
        { class: "meta meta-top" },
        e.durationMs !== null
          ? h(
              "span",
              {},
              e.transfer ? "moved in " : "ran ",
              h("b", {}, fmtDuration(e.durationMs)),
            )
          : null,
        // A transfer entry's byte count is bytes moved,
        // never recorded output (#661).
        e.transfer
          ? h("span", {}, "transferred ", h("b", {}, summary(e.stdout)))
          : [
              h("span", {}, "stdout ", h("b", {}, summary(e.stdout))),
              h("span", {}, "stderr ", h("b", {}, summary(e.stderr))),
            ],
      ),
      open && hasOut
        ? [
            ...streamBlock(`cmd:${e.id}`, "stdout", e.stdout),
            ...streamBlock(`cmd:${e.id}`, "stderr", e.stderr),
          ]
        : null,
    );
  });

  const search = /** @type {HTMLInputElement} */ (
    h("input", {
      type: "search",
      id: "auditSearch",
      placeholder: "Search command, purpose, machine, user…",
      "aria-label": "Search audit log",
    })
  );
  search.value = ctx.ui.auditSearch;
  search.addEventListener("input", () => {
    ctx.ui.auditSearch = search.value;
    ctx.rerender();
  });
  const filter = /** @type {HTMLSelectElement} */ (
    h(
      "select",
      { id: "auditFilter", "aria-label": "Filter by outcome" },
      h("option", { value: "" }, "All outcomes"),
      h("option", { value: "ok" }, "Succeeded"),
      h("option", { value: "bad" }, "Failed / rejected"),
      h("option", { value: "warn" }, "Timed out / cancelled"),
    )
  );
  filter.value = ctx.ui.auditFilter;
  filter.addEventListener("change", () => {
    ctx.ui.auditFilter = filter.value;
    ctx.rerender();
  });

  const running = ctx.data.running;
  const transfers = ctx.data.transfers ?? [];
  const runningCount = running.length + transfers.length;
  const bubble = runningCount
    ? [
        h("strong", {}, `${runningCount} running now`),
        " — output and transfer progress stream in below, then land here as audit entries.",
      ]
    : ["Everything that ran is written down here. ", h("strong", {}, "Search"), " it like you mean it."];
  return [
    hero(
      "Audit log",
      "Audit",
      null,
      bubble,
      !ctx.connected ? "droopy" : "idle",
    ),
    runningCount
      ? h(
          "div",
          { class: "stack running-now" },
          h("h2", { class: "eyebrow" }, "Running now"),
          running.map((r) => runningCard(ctx, r)),
          transfers.map((t) => transferCard(t)),
        )
      : null,
    h(
      "div",
      { class: "toolbar" },
      search,
      filter,
      h(
        "div",
        { class: "seg", role: "group", "aria-label": "Command display" },
        ...["formatted", "raw"].map((value) =>
          h(
            "button",
            {
              class: ctx.ui.commandFormat === value ? "sel" : "",
              "aria-pressed": String(ctx.ui.commandFormat === value),
              title:
                value === "formatted"
                  ? "Lay commands out for reading: wrapper deemphasised, statements broken up"
                  : "Show the exact shell-quoted command line, as copy produces it",
              onclick: () => {
                ctx.ui.commandFormat = value === "raw" ? "raw" : "formatted";
                ctx.rerender();
              },
            },
            value === "formatted" ? "Formatted" : "Raw",
          ),
        ),
      ),
      h(
        "span",
        { class: "muted small" },
        `${list.length} of ${ctx.data.audit.length} loaded shown · ` +
          `${ctx.data.auditTotal.toLocaleString()} total · ` +
          "search and filter apply to loaded entries · updates live",
      ),
    ),
    // While a command runs and nothing has finished yet,
    // the running section is the content; the empty card
    // would wrongly blame the search.
    cards.length || (runningCount && !q && !ctx.ui.auditFilter)
      ? h("div", { class: "stack" }, cards)
      : h(
          "div",
          { class: "stack" },
          emptyCard(
            "Nothing matches",
            ctx.data.auditNextBefore !== null
              ? "No loaded entries match. Load older commands below to search further back, or clear the filter."
              : "No audit entries match that search. Try fewer words, or clear the outcome filter.",
          ),
    ),
    h(
      "div",
      { class: "toolbar" },
      ctx.data.auditNextBefore !== null
        ? h(
            "button",
            {
              class: "btn",
              id: "auditLoadMore",
              type: "button",
              disabled: ctx.ui.auditLoadingMore,
              onclick: () => ctx.onLoadMoreAudit(),
            },
            ctx.ui.auditLoadingMore ? "Loading…" : "Load older commands",
          )
        : ctx.data.auditTotal > 0
          ? h(
              "span",
              { class: "muted small" },
              `End of the audit log · ${ctx.data.auditTotal.toLocaleString()} entries, all loaded.`,
            )
          : null,
    ),
  ].filter((node) => node !== null);
}

/**
 * One in-flight transfer on an executor card (#813): the same
 * direction and byte progress the Audit screen's transfer card
 * shows, listed here without the card chrome. Elapsed ticks in
 * place through [data-elapsed], like the command row.
 * @param {Ctx} ctx
 * @param {TransferRow} t
 * @returns {HTMLElement}
 */
function execTransferRow(ctx, t) {
  const now = Date.now() / 1000 + ctx.skewSecs;
  const pct =
    t.totalBytes !== null && t.totalBytes > 0
      ? Math.min(100, Math.floor((t.bytes / t.totalBytes) * 100))
      : null;
  const progress =
    t.totalBytes !== null
      ? `${t.bytes.toLocaleString()} of ${t.totalBytes.toLocaleString()} bytes${pct !== null ? ` (${pct}%)` : ""}`
      : `${t.bytes.toLocaleString()} bytes so far`;
  return h(
    "li",
    { class: "exec-running-row" },
    h(
      "div",
      { class: "row" },
      h(
        "span",
        { class: "pill running" },
        h("span", { class: "cdot" }),
        t.direction === "upload" ? "uploading" : "downloading",
      ),
      sudoPill(t.sudo),
      h(
        "span",
        { class: "muted small" },
        "elapsed ",
        h(
          "span",
          { class: "elapsed", "data-elapsed": String(t.startedAt) },
          fmtDur(now - t.startedAt),
        ),
      ),
    ),
    h("p", { class: "purpose" }, t.purpose),
    h("p", { class: "mono exec-running-cmd" }, `${t.direction} ${t.path}`),
    pct !== null && t.totalBytes !== null
      ? h("progress", {
          class: "transfer-progress",
          value: String(t.bytes),
          max: String(t.totalBytes),
          "aria-label": `${t.direction} progress`,
        })
      : null,
    h(
      "div",
      { class: "meta" },
      h("span", {}, "Session user ", h("b", {}, t.user)),
      h("span", {}, "transferred ", h("b", {}, progress)),
      h("a", { href: "/ui/next/audit" }, "Watch in Audit"),
    ),
  );
}

/**
 * One actively running command on an executor card (#636): the
 * same in-flight row the Audit screen streams output for (#624),
 * listed here without output. Elapsed ticks in place through
 * [data-elapsed], like the audit running card.
 * @param {Ctx} ctx
 * @param {RunningRow} r
 * @returns {HTMLElement}
 */
function execRunningRow(ctx, r) {
  const now = Date.now() / 1000 + ctx.skewSecs;
  return h(
    "li",
    { class: "exec-running-row" },
    h(
      "div",
      { class: "row" },
      h("span", { class: "pill ok" }, h("span", { class: "cdot" }), "running"),
      r.elevated
        ? h("span", { class: "pill sudo" }, "elevated")
        : sudoPill(r.sudo),
      h(
        "span",
        { class: "muted small" },
        "elapsed ",
        h(
          "span",
          { class: "elapsed", "data-elapsed": String(r.startedAt) },
          fmtDur(now - r.startedAt),
        ),
      ),
    ),
    h("p", { class: "purpose" }, r.purpose),
    h("p", { class: "mono exec-running-cmd" }, r.command),
    h(
      "div",
      { class: "meta" },
      h("span", {}, "Session user ", h("b", {}, r.user)),
      h("a", { href: "/ui/next/audit" }, "Watch output in Audit"),
    ),
  );
}

/** @param {Ctx} ctx @returns {Node[]} */
export function screenExecutors(ctx) {
  const list = ctx.data.executors;
  // In-flight commands and transfers from the running snapshot
  // (#624, #813), grouped by machine: this screen is the
  // per-executor surface on the same data the Audit screen
  // streams from (#636).
  const running =
    /** @type {{ running?: RunningRow[] }} */ (ctx.data).running ?? [];
  const transfers = ctx.data.transfers ?? [];
  const runningTotal = running.length + transfers.length;
  const cards = list.map((e) => {
    const mine = running.filter((r) => r.machine === e.machine);
    const myTransfers = transfers.filter((t) => t.machine === e.machine);
    const mineCount = mine.length + myTransfers.length;
    return h(
      "article",
      { class: "card" },
      h(
        "div",
        { class: "exec-head" },
        h("span", { class: "exec-dot", "aria-hidden": "true" }),
        h("span", { class: "exec-name" }, e.machine),
        e.elevation
          ? h("span", { class: "pill sudo" }, "elevation available")
          : h("span", { class: "pill nosudo" }, "no elevation"),
      ),
      h(
        "dl",
        { class: "kv" },
        h("dt", {}, "User"),
        h("dd", {}, e.user),
        h("dt", {}, "Protocol"),
        h("dd", { class: "mono" }, `v${e.protocol}`),
        h("dt", {}, "Package"),
        h("dd", { class: "mono" }, e.pkg),
        h("dt", {}, "Connected"),
        h(
          "dd",
          {},
          ago(e.connectedAt),
          " ",
          h("span", { class: "muted small" }, `(${fmtTime(e.connectedAt)})`),
        ),
        h("dt", {}, "Last seen"),
        h("dd", {}, ago(e.lastSeenAt)),
      ),
      h(
        "section",
        { class: "exec-running" },
        h(
          "h3",
          { class: "exec-running-title" },
          mineCount
            ? `Running now (${mineCount})`
            : "Running now",
        ),
        mineCount
          ? h(
              "ul",
              { class: "exec-running-list" },
              mine.map((r) => execRunningRow(ctx, r)),
              myTransfers.map((t) => execTransferRow(ctx, t)),
            )
          : h("p", { class: "muted small" }, "Nothing running."),
      ),
    );
  });
  return [
    hero(
      "Fleet",
      "Executors",
      null,
      list.length
        ? [
            h("strong", {}, `${list.length} executor${list.length > 1 ? "s" : ""}`),
            runningTotal
              ? ` connected, ${runningTotal} running now.`
              : " connected and accounted for.",
          ]
        : ["Nobody is connected. It is very quiet in here."],
      !ctx.connected ? "droopy" : list.length ? "idle" : "sleepy",
    ),
    list.length
      ? h("div", { class: "grid2" }, cards)
      : emptyCard(
          "No executors connected",
          "When an executor dials in, it will show up here with its machine, user and whether elevation is available. Until then, I will just nap.",
        ),
  ];
}
