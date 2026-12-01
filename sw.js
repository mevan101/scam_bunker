// Scam Bunker service worker: makes the hosted (static) app installable and usable offline.
// Registered by public/pwa.js only in static mode on a secure origin, never by the local server or `npm run dev`.
// scripts/build-pages.js replaces VERSION with a content hash of the build and ASSETS with the app shell file list,
// so every deploy that changes a file gets a fresh cache and an "Update available" prompt.
// Strategy: HTML is network-first (cache fallback); other same-origin assets are stale-while-revalidate.
// Never cached: /api/*, the dev live-reload stream, non-GET requests and anything cross-origin (third-party APIs, fonts).
const VERSION = "c74c18c94722";
const ASSETS = ["./","./ai-cloud.js","./ai-local-worker.js","./ai-local.css","./ai-local.js","./ai.js","./app.css","./app.js","./c2pa.js","./corroborate.js","./custody.js","./dossier.js","./events-core.js","./events.css","./events.js","./factcheck-bd.js","./factcheck.js","./forensics.js","./grading.js","./graph.css","./graph.js","./guide.css","./guide.html","./handoff.css","./handoff.js","./i18n.css","./i18n.js","./icons/icon-192.png","./icons/icon-512.png","./icons/icon-maskable-192.png","./icons/icon-maskable-512.png","./icons/icon.svg","./index.html","./intake-contact.js","./intake-media.css","./intake-media.js","./locales/bn.json","./locales/en.json","./manifest.webmanifest","./osint.css","./osint.js","./provenance.js","./pwa.css","./pwa.js","./relevance.js","./scam.js","./shared/ai-prompt.js","./shared/claims.js","./shared/corroborate-core.js","./shared/direct.js","./shared/ensemble-weights.json","./shared/osint-core.js","./shared/plain-words.js","./shared/prompt.js","./shared/provenance-core.js","./similar.js","./simple.js","./timeline.css","./timeline.js","./tour.js","./video.js"];
const PREFIX = 'scam-bunker-';
const CACHE = PREFIX + VERSION;

const scopeUrl = () => new URL(self.registration ? self.registration.scope : './', self.location.href);

function cacheable(request) {
  if (request.method !== 'GET') return false;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return false;
  if (!url.href.startsWith(scopeUrl().href)) return false;
  return !/\/(api|__dev)(\/|$)/.test(url.pathname);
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
    return (await cache.match(event.request, { ignoreSearch: true })) || (await cache.match('./index.html')) || (await cache.match('./')) || Response.error();
  }
}

async function staleWhileRevalidate(event) {
  const cache = await caches.open(CACHE);
  const cached = await cache.match(event.request);
  const refresh = fetch(event.request).then((res) => { if (storable(res)) return cache.put(event.request, res.clone()).then(() => res); return res; });
  if (cached) { event.waitUntil(refresh.catch(() => {})); return cached; }
  return refresh;
}

self.addEventListener('install', (event) => {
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
  if (!cacheable(event.request)) return;
  event.respondWith(isHtml(event.request) ? networkFirst(event) : staleWhileRevalidate(event));
});
