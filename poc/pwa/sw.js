// Leave community configuration, cross-origin APIs and public snapshots on the network.
const SHELL = 'introducer-shell-v1';
const assets = new Set(['./', './index.html', './member.js', './style.css', './manifest.webmanifest',
  './icon-192.png', './icon-512.png'].map(path => new URL(path, self.registration.scope).href));
self.addEventListener('install', event => event.waitUntil(caches.open(SHELL).then(cache => cache.addAll([...assets]))));
self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET' || !assets.has(request.url)) return;
  event.respondWith(fetch(request).catch(() => caches.match(request)));
});
