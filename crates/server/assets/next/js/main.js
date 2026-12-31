// Next-UI entry point: path routing, snapshot state, live refetch on
// WebSocket invalidation, one-second countdown/elapsed ticking. Re-renders
// preserve the anchored scroll position and output-block scroll
// (#845), focus, audit search/caret, expanded output and
// in-progress approval edits. A non-fresh 401 stops every loop and
// asks for reauthorization instead of retrying (#663). A hidden tab
// does no polling at all (#662): no snapshot fetches and no ticker
// work while document.hidden. Becoming visible refreshes only what
// could have changed untracked (#770): nothing when the events
// socket stayed connected the whole hidden period and no
// invalidation arrived, the invalidated kinds when some did, and a
// scoped resync when socket continuity is broken or unknown.

import { $, $$, h } from "./dom.js";
import { captureScrollState, restoreScrollState } from "./scroll.js";
import { mascot } from "./mascot.js";
import { initNotifications } from "./notify.js";
import {
  ApiError,
  approve,
  connectEvents,
  deny,
  fetchAuditPage,
  fetchKinds,
  logout,
  revoke,
} from "./api.js";
import {
  fmtAgo,
  fmtDur,
  fmtRel,
  fmtTTL,
  screenAudit,
  screenExecutors,
  screenPending,
  screenRequest,
  screenSessions,
} from "./screens.js";

/** @typedef {import("./screens.js").Ctx} Ctx */
/** @typedef {import("./api.js").Snapshot} Snapshot */
/** @typedef {import("./api.js").PendingRequest} PendingRequest */
/** @typedef {import("./api.js").Kind} Kind */
/** @typedef {import("./api.js").AuditRow} AuditRow */

/** @type {Snapshot} */
let data = {
  serverNow: 0,
  build: null,
  sudoFreshUntil: null,
  pending: [],
  sessions: [],
  audit: [],
  auditTotal: 0,
  auditNextBefore: null,
  running: [],
  transfers: [],
  executors: [],
};
// Older audit pages loaded on demand (#625), kept across live
// refetches: a refetch only replaces the newest page.
/** @type {AuditRow[]} */
let auditOlder = [];
/** @type {number | null} */
let auditNextBefore = null;
let connected = false;
let unauthorized = false;
/** @type {(() => void) | null} */
let stopEvents = null;
/** @type {ReturnType<typeof setInterval> | null} */
let tickTimer = null;
/** @type {ReturnType<typeof setInterval> | null} */
let refetchTimer = null;
let loaded = false;
let loadError = "";
let skewSecs = 0;
/** @type {Set<Kind>} kinds fetched at least once */
const loadedKinds = new Set();
let refetching = false;
/** @type {Set<Kind> | null} changed kinds queued behind an in-flight refetch */
let queuedKinds = null;
let queuedFull = false;
/** @type {number | null} last feed revision seen; null before first hello */
let lastRevision = null;
/**
 * Hidden-period invalidation tracking (#770), non-null only while
 * the tab is hidden. `continuous` means the events socket was
 * connected at hide time, no fetch was in flight, and no socket
 * state change has been seen since, so every invalidation in the
 * hidden period was delivered and recorded in `kinds` (or `full`
 * for an invalidation naming no kinds). Becoming visible then
 * refreshes exactly that, and nothing when both are empty.
 * @type {{continuous: boolean, kinds: Set<Kind>, full: boolean} | null}
 */
let hiddenTracking = null;
let suppressNavFetch = false;

/** @type {import("./screens.js").UiState} */
const ui = {
  auditSearch: "",
  auditFilter: "",
  auditLoadingMore: false,
  commandFormat: "formatted",
  expanded: new Set(),
  collapsedRunning: new Set(),
  sessionsFilter: "all",
  confirmRevoke: null,
  approval: {},
  busy: false,
};

/**
 * @param {string} msg
 * @param {string} [kind]
 */
function toast(msg, kind = "") {
  const box = $("#toasts");
  if (!box) return;
  const el = h("div", { class: `toast ${kind}` }, msg);
  box.appendChild(el);
  syncToastSpace(box);
  setTimeout(() => {
    el.remove();
    syncToastSpace(box);
  }, 5200);
}

/**
 * Reserve layout space for the fixed toast stack (#854): the
 * stylesheet lifts the mobile sticky approve/deny bar and grows
 * the page bottom padding by `--toasts-h`, so a toast (for
 * example the reconnect notice) never covers the action row or
 * the last controls on a phone-width viewport.
 * @param {HTMLElement} box
 */
function syncToastSpace(box) {
  // Stack height, a 10px gap above it, and the 6px by which the
  // toast stack's bottom offset (18px) exceeds the action bar's
  // (12px), so the bar clears the stack by the full gap.
  const reserved = box.children.length ? box.offsetHeight + 16 : 0;
  document.documentElement.style.setProperty("--toasts-h", `${reserved}px`);
}

/** @returns {string} login URL returning to the current screen */
function loginUrl() {
  return `/ui/login?return_to=${encodeURIComponent(location.pathname)}`;
}

/**
 * The session is gone (401 from a snapshot, an action, or the
 * events socket): stop every loop — snapshot refetch timer,
 * ticker, WebSocket reconnect/ping — and ask the user to sign in
 * again (#663). Nothing retries on its own; an expired tab left
 * open must not generate a 401 storm against the fronting layer.
 * Resuming is the login round-trip, which reloads the page.
 * The sudo fresh_auth_required flow never lands here.
 */
function enterUnauthorized() {
  if (unauthorized) return;
  unauthorized = true;
  connected = false;
  if (tickTimer) clearInterval(tickTimer);
  if (refetchTimer) clearInterval(refetchTimer);
  tickTimer = null;
  refetchTimer = null;
  if (stopEvents) stopEvents();
  render(true);
}

const APP_PREFIX = "/ui/next/";
const SCREENS = ["pending", "sessions", "audit", "executors"];

/**
 * Route for an app-relative path (`pending`, `requests/{id}`), or
 * null when it names no screen.
 * @param {string} rel
 * @returns {{name: string, id: string | null} | null}
 */
function routeFor(rel) {
  const [name = "", id] = rel.split("/");
  if (SCREENS.includes(name)) return { name, id: null };
  if (name === "requests" && id) {
    return { name: "request", id: decodeURIComponent(id) };
  }
  return null;
}

/** @returns {{name: string, id: string | null}} */
function parseRoute() {
  const rel = location.pathname.startsWith(APP_PREFIX)
    ? location.pathname.slice(APP_PREFIX.length)
    : "";
  return routeFor(rel) ?? { name: "pending", id: null };
}

/**
 * Canonical app path for a route.
 * @param {{name: string, id: string | null}} route
 * @returns {string}
 */
function pathFor(route) {
  return route.name === "request" && route.id
    ? `${APP_PREFIX}requests/${encodeURIComponent(route.id)}`
    : APP_PREFIX + route.name;
}

/**
 * Client-side navigation: push (or replace) the path, start at
 * the top, re-render. The server serves the shell for every app
 * path, so refresh and direct loads land on the same screen.
 * @param {string} path
 * @param {boolean} [replace]
 */
function navigate(path, replace = false) {
  if (replace) history.replaceState(null, "", path);
  else history.pushState(null, "", path);
  // Instant, not the global smooth behavior: render() captures
  // the scroll position to anchor it (#845), and navigation must
  // already be at the top when it does.
  window.scrollTo({ left: 0, top: 0, behavior: "instant" });
  render(true);
  // Navigating fetches the destination screen fresh (#633).
  // pushState fires no popstate, so this is the fetch trigger;
  // runAction suppresses it when its finally-refetch covers
  // the destination.
  if (suppressNavFetch) {
    suppressNavFetch = false;
    return;
  }
  void refetch(routeKinds(parseRoute()));
}

/**
 * Old hash links (`#/sessions`, `#/request/{id}`) translate to the
 * equivalent path, replacing the history entry so Back does not
 * return to the fragment form.
 * @returns {boolean} whether a hash route was translated
 */
function translateHashRoute() {
  const rel = location.hash.replace(/^#\/?/, "");
  if (!rel) return false;
  const [name = "", id] = rel.split("/");
  const route =
    name === "request" && id
      ? { name: "request", id: decodeURIComponent(id) }
      : routeFor(rel);
  if (!route) return false;
  navigate(pathFor(route), true);
  return true;
}

/**
 * Snapshot kinds a route displays. Audit shows running cards
 * above the finished entries and Executors lists each
 * executor's running commands, so both display `running`
 * beside their own kind (#624, #636). The request screen
 * shows the target executor's connected/elevation state, so
 * it displays `executors` beside `pending` and updates live
 * on connect/disconnect (#877).
 * @param {{name: string}} route
 * @returns {Kind[]}
 */
function routeKinds(route) {
  if (route.name === "sessions") return ["sessions"];
  if (route.name === "audit") return ["audit", "running"];
  if (route.name === "executors") return ["executors", "running"];
  if (route.name === "request") return ["pending", "executors"];
  return ["pending"];
}

/** @type {Ctx} */
const ctx = {
  get data() {
    return data;
  },
  ui,
  get connected() {
    return connected;
  },
  get unauthorized() {
    return unauthorized;
  },
  get skewSecs() {
    return skewSecs;
  },
  rerender: () => render(true),
  toast,
  onApprove: (req, ttl, sudo) => void doApprove(req, ttl, sudo),
  onDeny: (req) => void doDeny(req),
  onRevoke: (jti) => void doRevoke(jti),
  onLoadMoreAudit: () => void loadMoreAudit(),
};

/**
 * Per-screen tab title, with a pending-count badge: tabs sit open, and
 * a waiting approval is the one thing worth noticing from another tab.
 * @param {{name: string, id: string | null}} route
 */
function updateTitle(route) {
  let screen;
  if (route.name === "request") {
    const req = data.pending.find((r) => r.id === route.id);
    screen = req
      ? `Approve ${req.machine} / ${req.user}${req.sudo ? " (sudo)" : ""}`
      : "Approval";
  } else {
    screen =
      route.name === "sessions"
        ? "Sessions"
        : route.name === "audit"
          ? "Audit"
          : route.name === "executors"
            ? "Executors"
            : "Pending";
  }
  const badge = data.pending.length ? `(${data.pending.length}) ` : "";
  const title = `${badge}${screen} · musecutor`;
  if (document.title !== title) document.title = title;
}

let lastSig = "";

/**
 * @param {boolean} [force]
 */
function render(force = false) {
  const route = parseRoute();
  updateTitle(route);
  $$("[data-nav]").forEach((a) => {
    const on =
      a.dataset.nav === route.name ||
      (route.name === "request" && a.dataset.nav === "pending");
    a.classList.toggle("active", on);
    if (on) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  const badge = $("#pendingBadge");
  if (badge) {
    badge.textContent = String(data.pending.length);
    badge.style.display = data.pending.length ? "" : "none";
  }
  const runningBadge = $("#runningBadge");
  if (runningBadge) {
    // Commands and in-flight transfers share the running
    // badge (#661).
    const runningCount = data.running.length + data.transfers.length;
    runningBadge.textContent = String(runningCount);
    runningBadge.style.display = runningCount ? "" : "none";
  }
  const brand = $("#brandMascot");
  if (brand) {
    const node = mascot(
      !connected ? "droopy" : data.pending.length ? "wave" : "idle",
      undefined,
      "brand",
    );
    // Only swap on a state change: replacing the node restarts its
    // animation, and render() runs every second for countdowns.
    if (brand.firstChild !== node) {
      const phase = mascotPhase(brand);
      brand.replaceChildren(node);
      restoreMascotPhase(brand, phase);
    }
  }
  // Connection state (#866): dot plus text in the desktop
  // header; on narrow viewports the label hides (bare dot in
  // the header line) and dot plus text is the hamburger
  // menu's first row. Both labels carry the same words.
  const liveText = connected
    ? "Live"
    : unauthorized
      ? "Signed out"
      : "Reconnecting…";
  const dot = $("#liveDot");
  if (dot) dot.className = `dot${connected ? " on" : ""}`;
  const menuDot = $("#menuDot");
  if (menuDot) menuDot.className = `dot${connected ? " on" : ""}`;
  const liveLabel = $("#liveLabel");
  if (liveLabel) liveLabel.textContent = liveText;
  const menuLabel = $("#menuLabel");
  if (menuLabel) menuLabel.textContent = liveText;
  const banner = $("#authBanner");
  if (banner) banner.hidden = !unauthorized;
  const bannerLink = $("#authBannerLink");
  if (bannerLink) bannerLink.setAttribute("href", loginUrl());
  // Footer build identity (#781): version, commit, and date
  // from the snapshot envelope, as text only. Empty until the
  // first snapshot lands; the footer itself is on every screen.
  const buildInfo = $("#buildInfo");
  if (buildInfo) {
    const build = data.build;
    buildInfo.textContent = build
      ? `musecutor ${build.version} · ${build.commit} · ${build.date}`
      : "";
  }

  const sig = JSON.stringify([
    route,
    loaded,
    loadError,
    connected,
    unauthorized,
    data.pending.map((r) => r.id),
    data.sessions.map(
      (s) => s.jti + s.status + s.approver + s.commandCount + s.lastCommandAt,
    ),
    data.audit.map((a) => a.id),
    // Output growth re-renders the running card; elapsed
    // time alone does not (the tick updates it in place).
    data.running.map((r) => `${r.id}:${r.stdout.bytes}:${r.stderr.bytes}`),
    // Progress growth re-renders the transfer card (#661).
    data.transfers.map((t) => `${t.id}:${t.bytes}:${t.totalBytes}`),
    data.executors.map((e) => e.machine + e.lastSeenAt),
    ui.auditSearch,
    ui.auditFilter,
    data.auditTotal,
    data.auditNextBefore,
    ui.auditLoadingMore,
    [...ui.expanded],
    [...ui.collapsedRunning],
    ui.sessionsFilter,
    ui.confirmRevoke,
    ui.busy,
    [...loadedKinds].sort(),
  ]);
  if (!force && sig === lastSig) {
    tickCountdowns();
    return;
  }
  lastSig = sig;

  const app = $("#app");
  if (!app) return;
  // Anchor the viewport to the content being read, not the
  // absolute offset: cards arriving or output growing above the
  // reader must not shift what is on screen (#845).
  const scrollState = captureScrollState(app);
  const active = document.activeElement;
  const activeId = active instanceof HTMLElement ? active.id : "";
  const caret =
    activeId === "auditSearch" && active instanceof HTMLInputElement
      ? active.selectionStart
      : null;

  const phase = mascotPhase(app);
  if (unauthorized && !loaded) {
    app.replaceChildren(
      h(
        "div",
        { class: "card empty error-card" },
        mascot("droopy", "Droopy Pip"),
        h("h2", {}, "You are signed out"),
        h(
          "p",
          {},
          "Your session has expired, so polling has stopped. " +
            "Sign in again to resume where you left off.",
        ),
        h(
          "p",
          {},
          h(
            "a",
            { class: "btn btn-reauth", href: loginUrl() },
            "Sign in again",
          ),
        ),
      ),
    );
  } else if (!routeKinds(route).every((kind) => loadedKinds.has(kind)) && !loadError) {
    app.replaceChildren(
      h(
        "div",
        { class: "card empty" },
        mascot("idle", undefined, "loading"),
        h("h2", {}, "Waking the dragon…"),
        h("p", {}, "Loading this screen."),
      ),
    );
  } else if (loadError && !routeKinds(route).every((kind) => loadedKinds.has(kind))) {
    app.replaceChildren(
      h(
        "div",
        { class: "card empty error-card" },
        mascot("droopy", "Droopy Pip", "error"),
        h("h2", {}, "Could not load the snapshot"),
        h("p", {}, loadError),
        h(
          "p",
          {},
          h(
            "button",
            { class: "btn", type: "button", onclick: () => void refetch() },
            "Try again",
          ),
        ),
      ),
    );
  } else {
    const nodes =
      route.name === "pending"
        ? screenPending(ctx)
        : route.name === "request"
          ? screenRequest(ctx, route.id)
          : route.name === "sessions"
            ? screenSessions(ctx)
            : route.name === "audit"
              ? screenAudit(ctx)
              : screenExecutors(ctx);
    app.replaceChildren(...nodes);
  }
  restoreMascotPhase(app, phase);
  tickCountdowns();
  restoreScrollState(app, scrollState);
  if (activeId) {
    const el = document.getElementById(activeId);
    if (el) {
      el.focus({ preventScroll: true });
      if (caret !== null && el instanceof HTMLInputElement) {
        el.setSelectionRange(caret, caret);
      }
    }
  }
}

/**
 * Animation phase of every mascot under root, by animation name.
 * Rebuilding #app removes and reinserts the (cached) mascot node,
 * which restarts its CSS animations; carrying currentTime across
 * the rebuild keeps bob/blink/wave continuous.
 * @param {ParentNode} root
 * @returns {Map<string, number>}
 */
function mascotPhase(root) {
  const phase = new Map();
  root.querySelectorAll(".mascot").forEach((m) => {
    m.querySelectorAll("*").forEach((el) => {
      if (el instanceof Element) {
        el.getAnimations().forEach((a) => {
          if (a instanceof CSSAnimation && typeof a.currentTime === "number") {
            phase.set(a.animationName, a.currentTime);
          }
        });
      }
    });
  });
  return phase;
}

/**
 * @param {ParentNode} root
 * @param {Map<string, number>} phase
 */
function restoreMascotPhase(root, phase) {
  if (!phase.size) return;
  root.querySelectorAll(".mascot").forEach((m) => {
    m.querySelectorAll("*").forEach((el) => {
      if (el instanceof Element) {
        el.getAnimations().forEach((a) => {
          const t = a instanceof CSSAnimation ? phase.get(a.animationName) : undefined;
          if (t !== undefined) a.currentTime = t;
        });
      }
    });
  });
}

function tickCountdowns() {
  // Nobody can see the labels in a hidden tab; the visibility
  // handler ticks once on return so they are never stale on screen.
  if (document.hidden) return;
  const now = Date.now() / 1000 + skewSecs;
  $$("[data-countdown]").forEach((el) => {
    const left = Number(el.dataset.countdown) - now;
    el.textContent = left <= 0 ? "expired" : fmtDur(left);
    el.classList.toggle("urgent", left > 0 && left < 180);
  });
  $$("[data-ago]").forEach((el) => {
    el.textContent = fmtAgo(now - Number(el.dataset.ago));
  });
  // The approve button flips to its re-auth form the second
  // the second factor stops being fresh (#629), instead of
  // waiting for the next snapshot refetch to notice.
  $$("[data-fresh-until]").forEach((el) => {
    if (now > Number(el.dataset.freshUntil)) {
      el.classList.add("btn-reauth");
      const label = el.querySelector(".btn-label");
      if (label) label.textContent = "Re-authenticate & approve";
      delete el.dataset.freshUntil;
    }
  });
  $$("[data-rel]").forEach((el) => {
    const prefix = el.dataset.relPrefix || "";
    el.textContent = `${prefix}${fmtRel(Number(el.dataset.rel), now)}`;
  });
  $$("[data-elapsed]").forEach((el) => {
    el.textContent = fmtDur(now - Number(el.dataset.elapsed));
  });
}

/**
 * Kinds worth fetching now: what the current screen displays, plus
 * pending and running (their badges show on every screen),
 * intersected with the kinds that changed. A null change set means
 * "everything this tab displays" (initial load, resync, safety net).
 * @param {Kind[] | null} changed
 * @returns {Set<Kind>}
 */
function scopedKinds(changed) {
  /** @type {Set<Kind>} */
  const wanted = new Set([...routeKinds(parseRoute()), "pending", "running"]);
  if (changed === null) return wanted;
  return new Set(changed.filter((kind) => wanted.has(kind)));
}

/**
 * Refetch the scoped kinds and merge them into the snapshot.
 * Overlapping calls coalesce: kinds arriving mid-flight queue into
 * one follow-up fetch instead of a request per event.
 * @param {Kind[] | null} [changed]  kinds the feed invalidated, or
 *   null for everything this tab displays
 */
async function refetch(changed = null) {
  if (unauthorized) return;
  if (document.hidden) {
    // No polling in the background (#662). The change is recorded
    // instead (#770): the visibility handler refetches exactly the
    // kinds invalidated while hidden, and nothing when the socket
    // stayed connected and no invalidation arrived.
    if (hiddenTracking) {
      if (changed === null) hiddenTracking.full = true;
      else changed.forEach((kind) => hiddenTracking?.kinds.add(kind));
    }
    return;
  }
  if (refetching) {
    if (changed === null) queuedFull = true;
    else {
      queuedKinds ??= new Set();
      changed.forEach((kind) => queuedKinds?.add(kind));
    }
    return;
  }
  let todo = scopedKinds(changed);
  if (!todo.size) return;
  refetching = true;
  try {
    while (todo.size) {
      if (unauthorized || document.hidden) {
        // Queued changes dropped mid-flight: what the snapshot
        // holds is no longer provably current, so the return
        // resyncs instead of trusting invalidation tracking.
        if (hiddenTracking) hiddenTracking.continuous = false;
        queuedFull = false;
        queuedKinds = null;
        break;
      }
      try {
        const partial = await fetchKinds([...todo]);
        if (partial.audit) {
          // Merge the fresh newest page with older pages already
          // loaded, so a live invalidation never throws away
          // paging progress or scroll. If a burst pushed the
          // head past everything loaded (no overlap), the older
          // pages would leave a silent gap, so they reset
          // instead and the cursor follows the head.
          const head = partial.audit;
          const loadedCursors = new Set(data.audit.map((e) => e.cursor));
          const overlaps = head.some((e) => loadedCursors.has(e.cursor));
          if (auditOlder.length && overlaps && head.length) {
            const tail = head[head.length - 1]?.cursor ?? 0;
            // Everything previously loaded below the new head
            // tail stays, including entries the fresh head just
            // pushed out of its page.
            auditOlder = data.audit.filter((e) => e.cursor < tail);
            partial.audit = [...head, ...auditOlder];
            partial.auditNextBefore = auditNextBefore;
          } else {
            auditOlder = [];
            auditNextBefore = partial.auditNextBefore ?? null;
          }
        }
        data = { ...data, ...partial };
        notifications.sync(data.pending);
        todo.forEach((kind) => loadedKinds.add(kind));
        if (partial.serverNow) {
          skewSecs = partial.serverNow - Date.now() / 1000;
        }
        loaded = true;
        loadError = "";
      } catch (err) {
        if (
          err instanceof ApiError &&
          err.status === 428 &&
          err.code === "fresh_auth_required" &&
          err.redirect
        ) {
          location.href = err.redirect;
          return;
        }
        if (err instanceof ApiError && err.status === 401) {
          enterUnauthorized();
          return;
        }
        if (!loaded) {
          loadError =
            err instanceof Error
              ? `The snapshot request failed (${err.message}).`
              : "The snapshot request failed.";
        }
      }
      render();
      const next = queuedFull ? null : queuedKinds ? [...queuedKinds] : [];
      queuedFull = false;
      queuedKinds = null;
      todo = scopedKinds(next);
    }
  } finally {
    refetching = false;
  }
}

async function loadMoreAudit() {
  if (ui.auditLoadingMore || auditNextBefore === null) return;
  ui.auditLoadingMore = true;
  render(true);
  try {
    const page = await fetchAuditPage(auditNextBefore);
    const seen = new Set(data.audit.map((e) => e.cursor));
    auditOlder = [
      ...auditOlder,
      ...page.entries.filter((e) => !seen.has(e.cursor)),
    ];
    auditNextBefore = page.nextBefore;
    data = {
      ...data,
      audit: [...data.audit.filter((e) => !auditOlder.includes(e)), ...auditOlder],
      auditTotal: page.total,
      auditNextBefore,
    };
  } catch (err) {
    toast(
      err instanceof Error
        ? `Older commands did not load: ${err.message}`
        : "Older commands did not load.",
      "bad",
    );
  } finally {
    ui.auditLoadingMore = false;
    render(true);
  }
}

/**
 * Shared action wrapper: busy state, fresh-auth redirect, error toast,
 * snapshot refetch afterwards either way.
 * @param {() => Promise<unknown>} action
 * @param {string | ((result: unknown) => string)} doneMsg
 * @param {string} [doneKind]
 * @param {string} [nextPath]
 * @param {Kind[]} [refreshKinds]  kinds the action changes
 */
async function runAction(action, doneMsg, doneKind = "", nextPath = "", refreshKinds = []) {
  if (unauthorized) {
    // No request is issued: it could only 401 again. The banner
    // is the way back in.
    toast("You are signed out — sign in again to continue.", "bad");
    return;
  }
  if (ui.busy) return;
  ui.busy = true;
  render(true);
  try {
    const result = await action();
    toast(typeof doneMsg === "function" ? doneMsg(result) : doneMsg, doneKind);
    if (nextPath && location.pathname !== nextPath) {
      // The finally-refetch below covers the destination screen.
      suppressNavFetch = true;
      navigate(nextPath);
    }
  } catch (err) {
    if (err instanceof ApiError && err.code === "fresh_auth_required" && err.redirect) {
      location.href = err.redirect;
      return;
    }
    if (err instanceof ApiError && err.status === 401) {
      enterUnauthorized();
      return;
    }
    toast(
      err instanceof Error ? `That did not go through: ${err.message}` : "That did not go through.",
      "bad",
    );
  } finally {
    ui.busy = false;
    await refetch(refreshKinds.length ? refreshKinds : null);
    render(true);
  }
}

/**
 * @param {PendingRequest} req
 * @param {number} ttl
 * @param {boolean} sudo
 */
function doApprove(req, ttl, sudo) {
  return runAction(
    () => approve(req.id, ttl, sudo),
    `Approved: ${req.machine} / ${req.user}${sudo ? " with sudo" : ""} for ${fmtTTL(ttl)}.`,
    "",
    "/ui/next/sessions",
    ["pending", "sessions"],
  ).then(() => delete ui.approval[req.id]);
}

/** @param {PendingRequest} req */
function doDeny(req) {
  return runAction(
    () => deny(req.id),
    (result) =>
      result && typeof result === "object" && "status" in result && result.status === "not_pending"
        ? `That ${req.machine} / ${req.user} request was no longer pending; nothing was denied.`
        : `Denied the ${req.machine} / ${req.user} request. Nothing was granted.`,
    "bad",
    "/ui/next/pending",
    ["pending"],
  ).then(() => delete ui.approval[req.id]);
}

/** @param {string} jti */
function doRevoke(jti) {
  const session = data.sessions.find((s) => s.jti === jti);
  ui.confirmRevoke = null;
  return runAction(
    () => revoke(jti),
    session
      ? `Revoked the ${session.machine} / ${session.user} session.`
      : "Session revoked.",
    "warn",
    "",
    ["sessions"],
  );
}

const notifications = initNotifications({
  button: /** @type {HTMLButtonElement | null} */ ($("#notifyBtn")),
  toast,
  navigate: (id) => {
    navigate(pathFor({ name: "request", id }));
  },
});

// Header hamburger menu (#866): narrow viewports only (the
// button does not render on desktop, where the controls stay
// inline). Closes on selection, outside tap, and Escape.
const menuBtn = $("#menuBtn");
const headerMenu = $("#headerMenu");
/** @param {boolean} open */
function setMenuOpen(open) {
  if (!menuBtn || !headerMenu) return;
  headerMenu.hidden = !open;
  menuBtn.setAttribute("aria-expanded", String(open));
}
if (menuBtn && headerMenu) {
  menuBtn.addEventListener("click", () => {
    setMenuOpen(headerMenu.hidden);
  });
  headerMenu.addEventListener("click", (event) => {
    if (event.target instanceof Element && event.target.closest("button")) {
      setMenuOpen(false);
    }
  });
  document.addEventListener("click", (event) => {
    if (headerMenu.hidden) return;
    if (
      event.target instanceof Node &&
      !headerMenu.contains(event.target) &&
      !menuBtn.contains(event.target)
    ) {
      setMenuOpen(false);
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !headerMenu.hidden) {
      setMenuOpen(false);
      menuBtn.focus();
    }
  });
}

const logoutBtn = $("#logoutBtn");
if (logoutBtn) {
  logoutBtn.addEventListener("click", () => {
    void (async () => {
      if (unauthorized) {
        location.href = loginUrl();
        return;
      }
      try {
        await logout();
      } catch {
        // Session may already be gone; landing on login is correct.
      }
      location.href = "/ui/login";
    })();
  });
}

window.addEventListener("popstate", () => {
  render(true);
  // Navigating fetches the destination screen fresh.
  void refetch(routeKinds(parseRoute()));
});
window.addEventListener("hashchange", () => {
  translateHashRoute();
});
// In-app links carry real paths (so modified clicks and new tabs
// work); plain clicks navigate client-side without a reload.
document.addEventListener("click", (event) => {
  if (
    event.defaultPrevented ||
    event.button !== 0 ||
    event.metaKey ||
    event.ctrlKey ||
    event.shiftKey ||
    event.altKey
  ) {
    return;
  }
  const anchor =
    event.target instanceof Element ? event.target.closest("a") : null;
  if (!anchor || anchor.target) return;
  const url = new URL(anchor.href, location.href);
  if (url.origin !== location.origin) return;
  const rel = url.pathname.startsWith(APP_PREFIX)
    ? url.pathname.slice(APP_PREFIX.length)
    : null;
  if (rel === null || !routeFor(rel)) return;
  event.preventDefault();
  if (url.pathname !== location.pathname) navigate(url.pathname);
  else window.scrollTo(0, 0);
});
tickTimer = setInterval(() => {
  tickCountdowns();
  // While a command runs and its card is on screen, poll
  // the running snapshot once a second (#624): it covers
  // the server's output-bump coalescing trailing edge and
  // any missed invalidation. Output bumps still arrive
  // immediately over the socket. Both calls are inert
  // while hidden or signed out (#662, #663).
  if (
    !document.hidden &&
    (data.running.length || data.transfers.length) &&
    parseRoute().name === "audit"
  ) {
    void refetch(["running"]);
  }
}, 1000);
// Safety net if an invalidation is ever missed. Both timers are
// inert while the tab is hidden, so a background tab issues no
// requests; the timers also stay out of the hidden-period
// invalidation record (#770), which only real invalidations feed.
refetchTimer = setInterval(() => {
  if (!document.hidden) void refetch();
}, 30000);
document.addEventListener("visibilitychange", () => {
  if (unauthorized) return;
  if (document.hidden) {
    // Start tracking (#770). Continuity requires a connected
    // socket, a loaded snapshot, and no fetch in flight whose
    // result could land (or be dropped) unobserved.
    hiddenTracking = {
      continuous: connected && loaded && !refetching,
      kinds: new Set(),
      full: false,
    };
    return;
  }
  // Local rendering resumes either way; it is not a data refresh.
  tickCountdowns();
  const tracking = hiddenTracking;
  hiddenTracking = null;
  if (!tracking || !tracking.continuous || tracking.full) {
    // Socket continuity broken or unknown (disconnected,
    // reconnected, never connected, loaded hidden), or an
    // invalidation named no kinds: scoped resync as before.
    void refetch();
  } else if (tracking.kinds.size) {
    void refetch([...tracking.kinds]);
  }
  // Continuous socket and no invalidation while hidden: the
  // snapshot is provably current, so no fetch at all.
});

stopEvents = connectEvents({
  onEvent: (event) => {
    if (event.type === "pong") return;
    if (event.type === "hello") {
      // First hello: the initial load covers it. A later hello at a
      // different revision (reconnect, coordinator restart) resyncs
      // everything this tab displays.
      const resync = lastRevision !== null && event.revision !== lastRevision;
      lastRevision = event.revision;
      // A hello means a (re)connect; while hidden that breaks
      // socket continuity even at the same revision (#770).
      if (hiddenTracking) hiddenTracking.continuous = false;
      if (resync) void refetch();
      return;
    }
    if (lastRevision !== null && event.revision <= lastRevision) return;
    lastRevision = event.revision;
    void refetch(event.kinds.length ? event.kinds : null);
  },
  onUnauthorized: () => enterUnauthorized(),
  onState: (state) => {
    if (unauthorized) {
      connected = false;
      render(true);
      return;
    }
    const was = connected;
    connected = state;
    // Any socket state change while hidden breaks continuity:
    // invalidations may have been missed in the gap (#770).
    if (hiddenTracking && was !== state) hiddenTracking.continuous = false;
    if (was && !state) toast("Connection lost — reconnecting…", "bad");
    if (!was && state && loaded) toast("Reconnected. Everything is up to date.");
    render(true);
  },
});

// Boot: translate an old hash link, or canonicalize the app root
// (and any unknown path the shell was served for) to the screen
// being shown, without adding a history entry.
if (!translateHashRoute()) {
  const canonical = pathFor(parseRoute());
  if (location.pathname !== canonical) {
    history.replaceState(null, "", canonical);
  }
}
render(true);
void refetch();
