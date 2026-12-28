// Web-push service worker (#674). Registered from the next UI
// only after explicit opt-in; shows the notification for a
// pending request even with no tab open, closes it when the
// resolve push reports the request approved, denied, or
// expired (#771), and focuses or opens the request deep link
// on click. The payloads carry no purpose text (they transit
// a third-party push service); the request screen fetches
// the detail on open. The tag matches the in-page
// notification tag so both paths dedupe instead of
// double-notifying.

self.addEventListener("push", (event) => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch {
    payload = {};
  }
  const id = typeof payload.request_id === "string" ? payload.request_id : "";
  if (payload.resolved === true) {
    // Resolve push (#771): close the pending notification
    // with the matching tag and show nothing new. A resolve
    // push without an id closes nothing.
    if (id) {
      event.waitUntil(
        self.registration
          .getNotifications({ tag: `musecutor-request-${id}` })
          .then((notifications) => {
            for (const notification of notifications) notification.close();
          }),
      );
    }
    return;
  }
  const machine = typeof payload.machine === "string" ? payload.machine : "";
  const user = typeof payload.user === "string" ? payload.user : "";
  const sudo = payload.sudo === true;
  const title =
    machine && user
      ? `New musecutor request: ${machine} / ${user}${sudo ? " (sudo)" : ""}`
      : "New musecutor request";
  event.waitUntil(
    self.registration.showNotification(title, {
      body: "Open to review the pending request.",
      icon: "/ui/next/icon-192.png",
      tag: id ? `musecutor-request-${id}` : "musecutor-request",
      data: { requestId: id },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const id = event.notification.data?.requestId || "";
  const path = id
    ? `/ui/next/requests/${encodeURIComponent(id)}`
    : "/ui/next/pending";
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      for (const client of windows) {
        if (new URL(client.url).origin === self.location.origin) {
          await client.focus();
          if ("navigate" in client) await client.navigate(path);
          return;
        }
      }
      await self.clients.openWindow(path);
    })(),
  );
});
