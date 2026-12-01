// "Share to Scam Bunker" (Web Share Target), service-worker side. Loaded by sw.js with importScripts.
// The share option itself lives here, not in the static manifest.webmanifest: this worker adds `share_target` when it
// serves the manifest, so the share option exists only on a phone where this on-device handler is installed, and
// GitHub Pages never advertises a share address a browser without the worker would POST to.
// The share option sends shares to ./share-target/ (POST multipart: title, text, url, media files).
// A GET with ?title=&text=&url= is accepted too. Either way the material is kept on the device: it is stashed in
// Cache Storage under a random id and the app is opened at ./#shared=<id>. The fragment never reaches a server,
// and the request itself is answered here, so neither the shared words nor the picture are sent to GitHub Pages.
// public/share-target.js reads the stash, deletes it and runs the Simple-mode check (or only fills the box, see `auto`).
(() => {
  const INBOX = 'sb-share-inbox';
  const MAX_AGE_MS = 10 * 60 * 1000; // a stash nobody opened (app closed mid-share) is dropped after 10 minutes
  const MAX_FILES = 4;
  const scopeUrl = () => new URL(self.registration ? self.registration.scope : './', self.location.href);
  const field = (v) => (typeof v === 'string' ? v : '').slice(0, 20000);
  // Pictures and videos only: anything else shared with the app is dropped here, never stored.
  const MEDIA = (f) => /^(image|video)\//.test(f.type || '') || (!f.type && /\.(jpe?g|png|gif|webp|heic|mp4|mov|m4v|webm|mkv)$/i.test(f.name || ''));

  const SHARE_TARGET = {
    action: './share-target/',
    method: 'POST',
    enctype: 'multipart/form-data',
    params: { title: 'title', text: 'text', url: 'url', files: [{ name: 'media', accept: ['image/*', 'video/*'] }] },
  };

  function isManifest(request) {
    if (request.method !== 'GET') return false;
    const url = new URL(request.url), scope = scopeUrl();
    return url.origin === scope.origin && url.pathname === scope.pathname + 'manifest.webmanifest';
  }

  // Takes the response for the static manifest (network or cache) and adds the share option to it.
  async function withShareTarget(response) {
    const res = await response;
    if (!res || !res.ok) return res;
    try {
      const m = await res.clone().json();
      m.share_target = SHARE_TARGET;
      return new Response(JSON.stringify(m), { status: 200, headers: { 'content-type': 'application/manifest+json' } });
    } catch (e) { return res; }
  }

  function match(request) {
    if (request.method !== 'POST' && request.method !== 'GET') return false;
    const url = new URL(request.url), scope = scopeUrl();
    if (url.origin !== scope.origin) return false;
    const path = url.pathname.slice(scope.pathname.length);
    return path === 'share-target' || path === 'share-target/' || path === 'share-target/index.html';
  }

  async function read(request) {
    if (request.method === 'GET') {
      const q = new URL(request.url).searchParams;
      return { title: field(q.get('title')), text: field(q.get('text')), url: field(q.get('url')), files: [] };
    }
    let form;
    try { form = await request.formData(); } catch (e) { return { title: '', text: '', url: '', files: [] }; }
    const files = form.getAll('media').filter((f) => f && typeof f === 'object' && f.size > 0 && MEDIA(f)).slice(0, MAX_FILES);
    return { title: field(form.get('title')), text: field(form.get('text')), url: field(form.get('url')), files };
  }

  async function prune(cache, now) {
    for (const req of await cache.keys()) {
      const res = await cache.match(req);
      const at = +(res && res.headers.get('x-shared-at')) || 0;
      if (now - at > MAX_AGE_MS) await cache.delete(req);
    }
  }

  async function respond(request) {
    const scope = scopeUrl();
    const home = (hash) => Response.redirect(new URL('./' + hash, scope).href, 303);
    try {
      const got = await read(request);
      if (!got.title && !got.text && !got.url && !got.files.length) return home('#shared=empty');
      const id = (self.crypto && self.crypto.randomUUID) ? self.crypto.randomUUID() : String(Date.now()) + Math.random().toString(16).slice(2);
      const cache = await caches.open(INBOX), now = Date.now();
      await prune(cache, now);
      const base = new URL(`./share-inbox/${id}/`, scope).href;
      const files = got.files.map((f, i) => ({ key: base + 'file' + i, name: String(f.name || 'shared').slice(0, 200), type: f.type || '' }));
      for (let i = 0; i < files.length; i++) {
        await cache.put(files[i].key, new Response(got.files[i], { headers: { 'content-type': files[i].type || 'application/octet-stream', 'x-shared-at': String(now) } }));
      }
      // `auto` is a hint, not trust: only a top-level POST that no other site sent (the Android share sheet sends no
      // referrer) may run the check by itself, and share-target.js also requires the installed app window.
      // A GET link or a form posted from another site only fills the box: anyone can make one of those.
      const ref = String(request.referrer || '');
      const auto = request.method === 'POST' && request.mode === 'navigate' && !(/^https?:/i.test(ref) && new URL(ref).origin !== scope.origin);
      const meta = { title: got.title, text: got.text, url: got.url, files: files.map(({ key, name, type }) => ({ key, name, type })), at: now, auto };
      await cache.put(base + 'meta', new Response(JSON.stringify(meta), { headers: { 'content-type': 'application/json', 'x-shared-at': String(now) } }));
      return home('#shared=' + id);
    } catch (e) {
      return home('#shared=failed');
    }
  }

  self.ScamBunkerShare = { INBOX, MAX_AGE_MS, SHARE_TARGET, match, respond, isManifest, withShareTarget };
})();
