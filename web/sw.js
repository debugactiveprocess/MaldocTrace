// Offline use: the page and the engine are cached so the analyser works
// without a connection once it has been opened. The cache name carries
// the release version (set when the site is built), so a new release
// replaces the old files. Only the page's own files are handled.
'use strict';

const VERSION = 'dev';
const CACHE = 'maldoctrace-' + VERSION;
const ASSETS = ['./', 'index.html', 'app.css', 'app.js', 'md5.js', 'worker.js', 'wasm_exec.js', 'maldoctrace.wasm', 'icon.svg', 'manifest.webmanifest'];

self.addEventListener('install', (e) => {
  // "reload" skips the browser's HTTP cache, which may still hold files of
  // the previous release and would freeze them in the new cache.
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS.map((a) => new Request(a, { cache: 'reload' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k.startsWith('maldoctrace-') && k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then((hit) => hit || fetch(e.request)));
});
