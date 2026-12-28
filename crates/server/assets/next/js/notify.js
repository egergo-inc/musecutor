// Browser notifications for new pending requests (#637), plus
// web-push opt-in (#674). Opt-in only: permission is requested
// from the header button, never on page load. The first
// snapshot seeds the seen set silently, so the backlog already
// pending when the tab opens never notifies; only request ids
// first seen afterwards do, and only while the tab is hidden
// or unfocused — a visible tab already shows the request live.
//
// When the coordinator holds a VAPID keypair, the same button
// subscribes this browser/device through the service worker
// so notifications arrive with no tab open; clicking again
// unsubscribes. The in-page notification remains for open
// tabs, and both paths share the `musecutor-request-{id}` tag
// so they dedupe instead of double-notifying. Without a VAPID
// keypair the button keeps the in-page-only behaviour.

import { fetchPushConfig, pushSubscribe, pushUnsubscribe } from "./api.js";

/** @typedef {import("./api.js").PendingRequest} PendingRequest */

/**
 * Decode an unpadded base64url string to bytes, the form
 * `pushManager.subscribe` takes as `applicationServerKey`.
 * @param {string} text
 * @returns {Uint8Array<ArrayBuffer>}
 */
function base64UrlBytes(text) {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

/**
 * Encode subscription key bytes as unpadded base64url.
 * @param {ArrayBuffer | null} buffer
 * @returns {string}
 */
function base64UrlText(buffer) {
  if (!buffer) return "";
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * @param {{button: HTMLButtonElement | null,
 *          toast: (msg: string, kind?: string) => void,
 *          navigate: (id: string) => void}} hooks
 * @returns {{sync: (pending: PendingRequest[]) => void}}
 */
export function initNotifications(hooks) {
  const supported = "Notification" in window;
  const pushSupported =
    supported && "serviceWorker" in navigator && "PushManager" in window;
  /** @type {Set<string>} */
  const seen = new Set();
  /** @type {Map<string, Notification>} */
  const open = new Map();
  let seeded = false;
  let pushEnabled = false;
  let pushPublicKey = "";
  let subscribed = false;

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
    button.setAttribute(
      "aria-pressed",
      String(permission === "granted" && (!pushEnabled || subscribed)),
    );
    if (permission === "denied") {
      button.textContent = "Notifications blocked";
      button.disabled = true;
      button.title = "Notifications are blocked in the browser site settings";
    } else if (permission === "granted" && subscribed) {
      button.textContent = "Notifications on";
      button.disabled = false;
      button.title =
        "New requests notify even with no tab open. Click to unsubscribe this browser.";
    } else if (permission === "granted" && !pushEnabled) {
      button.textContent = "Notifications on";
      button.disabled = false;
      button.title = "New requests notify while this tab is in the background";
    } else {
      button.textContent = "Notify me";
      button.disabled = false;
      button.title = pushEnabled
        ? "Ask the browser for notification permission and subscribe this browser"
        : "Ask the browser for notification permission";
    }
  }

  /** @returns {Promise<ServiceWorkerRegistration | null>} */
  async function registration() {
    if (!pushSupported) return null;
    return navigator.serviceWorker.register("/ui/next/sw.js", {
      scope: "/ui/next/",
    });
  }

  async function refreshPushState() {
    if (!pushSupported) return;
    try {
      const config = await fetchPushConfig();
      pushEnabled = config.enabled && config.publicKey !== "";
      pushPublicKey = config.publicKey;
      if (pushEnabled) {
        const existing = await navigator.serviceWorker.getRegistration("/ui/next/");
        subscribed = Boolean(
          existing && (await existing.pushManager.getSubscription()),
        );
      }
    } catch {
      pushEnabled = false;
    }
    reflect();
  }

  async function subscribe() {
    const reg = await registration();
    if (!reg) throw new Error("push unsupported");
    const subscription = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: base64UrlBytes(pushPublicKey),
    });
    await pushSubscribe(
      subscription.endpoint,
      base64UrlText(subscription.getKey("p256dh")),
      base64UrlText(subscription.getKey("auth")),
    );
    subscribed = true;
  }

  async function unsubscribe() {
    const reg = await navigator.serviceWorker.getRegistration("/ui/next/");
    const subscription = reg && (await reg.pushManager.getSubscription());
    if (subscription) {
      await pushUnsubscribe(subscription.endpoint);
      await subscription.unsubscribe();
    }
    subscribed = false;
  }

  if (hooks.button) {
    hooks.button.addEventListener("click", () => {
      if (!supported) return;
      void (async () => {
        try {
          if (Notification.permission === "denied") return;
          if (subscribed) {
            await unsubscribe();
            hooks.toast("Notifications off for this browser.");
            reflect();
            return;
          }
          if (Notification.permission !== "granted") {
            const permission = await Notification.requestPermission();
            if (permission !== "granted") {
              if (permission === "denied") {
                hooks.toast(
                  "Notifications blocked. You can allow them in the browser site settings.",
                  "warn",
                );
              }
              reflect();
              return;
            }
          }
          if (pushEnabled) {
            await subscribe();
            hooks.toast(
              "Notifications on — new requests will find you even with no tab open.",
            );
          } else {
            hooks.toast("Notifications on — new requests will find you.");
          }
        } catch {
          hooks.toast("Could not change notification subscription.", "warn");
        }
        reflect();
      })();
    });
  }
  reflect();
  void refreshPushState();

  /** @param {PendingRequest} req */
  function notify(req) {
    const title =
      `New musecutor request: ${req.machine} / ${req.user}` +
      (req.sudo ? " (sudo)" : "");
    const notification = new Notification(title, {
      body: req.purpose,
      icon: "/ui/next/icon-192.png",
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
