// Leave community configuration, cross-origin APIs and public snapshots on the network.
const SHELL = 'proxeny-shell-v8';
const ZK_CACHE = 'proxeny-zk-v1';
const KEEP_CACHES = new Set([SHELL, ZK_CACHE]);

const shellAssets = new Set([
  './', './index.html', './member.js', './style.css', './manifest.webmanifest',
  './icon-192.png', './icon-512.png',
/* THEME_ASSETS */
].map(path => new URL(path, self.registration.scope).href));

// Content-pinned Semaphore Groth16 artifacts are public and immutable per release.
const zkAssets = new Set([
  './artifacts/semaphore-16.wasm',
  './artifacts/semaphore-16.zkey',
].map(path => new URL(path, self.registration.scope).href));

self.addEventListener('install', event => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(SHELL).then(cache => Promise.all([...shellAssets].map(async url => {
      const response = await fetch(url, { cache: 'no-cache' });
      if (response.ok) await cache.put(url, response);
    }))),
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(key => !KEEP_CACHES.has(key)).map(key => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;

  if (zkAssets.has(request.url)) {
    event.respondWith(
      caches.open(ZK_CACHE).then(async cache => {
        const cached = await cache.match(request);
        if (cached) return cached;
        const response = await fetch(request);
        if (response.ok) await cache.put(request, response.clone());
        return response;
      }),
    );
    return;
  }

  if (!shellAssets.has(request.url)) return;
  event.respondWith(
    fetch(request, { cache: 'no-cache' })
      .then(response => {
        if (response.ok) {
          const copy = response.clone();
          void caches.open(SHELL).then(cache => cache.put(request, copy));
        }
        return response;
      })
      .catch(() => caches.match(request)),
  );
});
