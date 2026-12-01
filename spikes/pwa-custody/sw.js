// All broadcasts carry the same digest. Ignore payload bytes (including
// malformed or empty legacy pushes); never gate notification on a fetch.
self.addEventListener("push", event => {
  event.waitUntil(self.registration.showNotification("Introducer", {
    body: "New board segment available — open to check.",
    navigate: self.registration.scope
  }));
});

// Legacy engines ignore navigate. Never open a URL supplied by a push.
self.addEventListener("notificationclick", event => {
  event.notification.close();
  event.waitUntil((async () => {
    const scope = self.registration.scope;
    const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const existing = windows.find(client => client.url.startsWith(scope));
    if (existing) return existing.focus();
    return self.clients.openWindow(scope);
  })());
});
