// Scam Bunker service worker: makes the hosted (static) app installable and usable offline.
// Registered by public/pwa.js only in static mode on a secure origin, never by the local server or `npm run dev`.
// scripts/build-pages.js replaces VERSION with a content hash of the build and ASSETS with the app shell file list,
// so every deploy that changes a file gets a fresh cache and an "Update available" prompt.
// Strategy: everything is network-first, with the cache as the offline fallback. Serving cached scripts first
// (stale-while-revalidate) mixed a fresh index.html with the previous deploy's JS and CSS after every update, which
// broke buttons for returning visitors until they found and clicked "Reload". A new worker also takes over at once.
// Never cached: /api/*, the dev live-reload stream, non-GET requests and anything cross-origin (third-party APIs, fonts).
// Shares sent to ./share-target/ are handled by share-sw.js and never go to the network; share-sw.js also adds the
// share option to manifest.webmanifest, so only a device running this worker is offered it.
importScripts('share-sw.js'); // "Share to Scam Bunker": answers ./share-target/ on the device
const VERSION = 'dev';
const ASSETS = ['./', './index.html'];
const PREFIX = 'scam-bunker-';
const CACHE = PREFIX + VERSION;

const scopeUrl = () => new URL(self.registration ? self.registration.scope : './', self.location.href);

function cacheable(request) {
  if (request.method !== 'GET') return false;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return false;
  if (!url.href.startsWith(scopeUrl().href)) return false;
  return !/\/(api|__dev|lists)(\/|$)/.test(url.pathname); // lists/: large, and public/feeds.js keeps its own daily copy
}

const isHtml = (request) => request.mode === 'navigate' || (request.headers.get('accept') || '').includes('text/html');
const storable = (res) => res && res.ok && res.type === 'basic';

async function networkFirst(event) {
  const cache = await caches.open(CACHE);
  try {
    const res = await fetch(event.request);
    if (storable(res)) event.waitUntil(cache.put(event.request, res.clone()));
    return res;
  } catch (err) {
    const hit = await cache.match(event.request, { ignoreSearch: true });
    if (hit) return hit;
    // Only a page navigation falls back to the app shell; a missing script must fail, not turn into HTML.
    return (isHtml(event.request) && ((await cache.match('./index.html')) || (await cache.match('./')))) || Response.error();
  }
}


self.addEventListener('install', (event) => {
  // Don't wait for every old tab to close: an old worker keeps serving the old deploy's files next to new pages.
  self.skipWaiting();
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(ASSETS.map((a) => new Request(a, { cache: 'reload' })))));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k.startsWith(PREFIX) && k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

// pwa.js posts this when the user clicks "Reload" on the update prompt.
self.addEventListener('message', (event) => { if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting(); });

self.addEventListener('fetch', (event) => {
  const share = self.ScamBunkerShare;
  if (share && share.match(event.request)) { event.respondWith(share.respond(event.request)); return; }
  if (!cacheable(event.request)) return;
  if (share && share.isManifest(event.request)) { event.respondWith(share.withShareTarget(networkFirst(event))); return; }
  event.respondWith(networkFirst(event));
});
