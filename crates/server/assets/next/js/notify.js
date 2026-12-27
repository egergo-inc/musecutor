// Browser notifications for new pending requests (#637). Opt-in only:
// permission is requested from the header button, never on page load.
// The first snapshot seeds the seen set silently, so the backlog
// already pending when the tab opens never notifies; only request ids
// first seen afterwards do, and only while the tab is hidden or
// unfocused — a visible tab already shows the request live. Plain
// Notification constructor, no service worker.

/** @typedef {import("./api.js").PendingRequest} PendingRequest */

/**
 * @param {{button: HTMLButtonElement | null,
 *          toast: (msg: string, kind?: string) => void,
 *          navigate: (id: string) => void}} hooks
 * @returns {{sync: (pending: PendingRequest[]) => void}}
 */
export function initNotifications(hooks) {
  const supported = "Notification" in window;
  /** @type {Set<string>} */
  const seen = new Set();
  /** @type {Map<string, Notification>} */
  const open = new Map();
  let seeded = false;

  function reflect() {
    const button = hooks.button;
    if (!button) return;
    if (!supported) {
      button.textContent = "Notifications unavailable";
      button.disabled = true;
      button.title = "This browser does not support notifications";
      return;
    }
    const permission = Notification.permission;
    button.setAttribute("aria-pressed", String(permission === "granted"));
    if (permission === "granted") {
      button.textContent = "Notifications on";
      button.disabled = false;
      button.title = "New requests notify while this tab is in the background";
    } else if (permission === "denied") {
      button.textContent = "Notifications blocked";
      button.disabled = true;
      button.title = "Notifications are blocked in the browser site settings";
    } else {
      button.textContent = "Notify me";
      button.disabled = false;
      button.title = "Ask the browser for notification permission";
    }
  }

  if (hooks.button) {
    hooks.button.addEventListener("click", () => {
      if (!supported) return;
      if (Notification.permission === "granted") {
        hooks.toast(
          "Notifications are on. New requests will notify while this tab is in the background.",
        );
        return;
      }
      if (Notification.permission === "denied") return;
      void Notification.requestPermission().then((permission) => {
        reflect();
        if (permission === "granted") {
          hooks.toast("Notifications on — new requests will find you.");
        } else if (permission === "denied") {
          hooks.toast(
            "Notifications blocked. You can allow them in the browser site settings.",
            "warn",
          );
        }
      });
    });
  }
  reflect();

  /** @param {PendingRequest} req */
  function notify(req) {
    const title =
      `New musecutor request: ${req.machine} / ${req.user}` +
      (req.sudo ? " (sudo)" : "");
    const notification = new Notification(title, {
      body: req.purpose,
      tag: `musecutor-request-${req.id}`,
    });
    open.set(req.id, notification);
    notification.addEventListener("click", () => {
      window.focus();
      hooks.navigate(req.id);
      notification.close();
      open.delete(req.id);
    });
    notification.addEventListener("close", () => open.delete(req.id));
  }

  return {
    /**
     * Reconcile with the latest pending snapshot: seed silently on
     * the first call, notify for genuinely new ids afterwards, and
     * close notifications whose request has resolved or expired.
     * @param {PendingRequest[]} pending
     */
    sync(pending) {
      const current = new Set(pending.map((req) => req.id));
      for (const [id, notification] of open) {
        if (!current.has(id)) {
          notification.close();
          open.delete(id);
        }
      }
      const background = document.hidden || !document.hasFocus();
      for (const req of pending) {
        if (seen.has(req.id)) continue;
        seen.add(req.id);
        if (!seeded) continue;
        if (!supported || Notification.permission !== "granted") continue;
        if (!background) continue;
        notify(req);
      }
      seeded = true;
    },
  };
}
