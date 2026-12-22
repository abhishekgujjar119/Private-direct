// Service worker — discreet call notifications only.
// Push payloads contain ONLY the disguise text ("Credit card offer"):
// no sender name, no message content, nothing about a call. This worker
// shows exactly that text and nothing else. It caches nothing.
'use strict';

self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  let title = 'Credit card offer';
  try {
    const data = event.data ? event.data.json() : null;
    if (data && typeof data.title === 'string' && data.title) title = data.title;
  } catch { /* keep the disguise text */ }
  event.waitUntil(
    self.registration.showNotification(title, {
      body: '',
      icon: 'icon-192.png',
      badge: 'icon-192.png',
      tag: 'offer',
      renotify: false,
      silent: false,
      data: { url: './' },
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || './';
  event.waitUntil((async () => {
    const url = new URL(target, self.registration.scope).href;
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of windows) {
      if (client.url === url || client.url.startsWith(self.registration.scope)) {
        if ('focus' in client) return client.focus();
      }
    }
    if (self.clients.openWindow) return self.clients.openWindow(url);
    return undefined;
  })());
});

// If the push service rotates the subscription, try to re-subscribe with
// the same application server key. The page re-registers it with the
// server next time the app is opened (it does this on every join).
self.addEventListener('pushsubscriptionchange', (event) => {
  const key = event.oldSubscription && event.oldSubscription.options
    ? event.oldSubscription.options.applicationServerKey : null;
  if (!key) return;
  event.waitUntil(
    self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key })
      .catch(() => {})
  );
});
