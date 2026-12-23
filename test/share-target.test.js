// Zero-dependency tests for "Share to Scam Bunker" (Web Share Target): the manifest's share_target, the service-worker
// side (public/share-sw.js, loaded by sw.js) that answers ./share-target/ on the device and stashes the share in
// Cache Storage, and the page side (public/share-target.js) that reads and deletes the stash. Run: npm test
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const PUB = path.join(__dirname, '../public');
const ST = require('../public/share-target.js');

let failed = 0;
async function test(name, fn) {
  try { await fn(); console.log(`✓ ${name}`); } catch (e) { failed++; console.log(`✗ ${name}\n    ${e.stack.split('\n').slice(0, 4).join('\n    ')}`); }
}

const ORIGIN = 'https://example.test', SCOPE = '/scam_bunker/', BASE = ORIGIN + SCOPE;

// A Cache Storage stand-in shared by the worker and the page, as on a real device.
function fakeCaches() {
  const caches = new Map();
  const key = (r) => (typeof r === 'string' ? new URL(r, BASE).href : r.url);
  const open = async (name) => {
    if (!caches.has(name)) caches.set(name, new Map());
    const m = caches.get(name);
    return {
      match: async (r) => { const v = m.get(key(r)); return v && v.clone(); },
      put: async (r, res) => { m.set(key(r), res); },
      keys: async () => [...m.keys()].map((k) => new Request(k)),
      delete: async (r) => m.delete(key(r)),
    };
  };
  return { api: { open, keys: async () => [...caches.keys()], delete: async (n) => caches.delete(n) }, caches };
}

// The full worker (sw.js + share-sw.js via importScripts) with fetch recorded, so we can prove nothing hits the network.
function worker(cachesApi, network = () => new Response('network')) {
  const handlers = {}, net = [];
  const self = { location: new URL(BASE + 'sw.js'), registration: { scope: BASE }, clients: { claim: async () => {} }, skipWaiting: () => {}, addEventListener: (t, fn) => { handlers[t] = fn; }, crypto: globalThis.crypto };
  const ctx = {
    self, Request, Response, URL, Promise, console, Date, Math, JSON, String, caches: cachesApi,
    fetch: async (r) => { net.push(r.url); return network(r); },
    importScripts: (...files) => { for (const f of files) vm.runInContext(fs.readFileSync(path.join(PUB, f), 'utf8'), ctx); },
  };
  vm.createContext(ctx); vm.runInContext(fs.readFileSync(path.join(PUB, 'sw.js'), 'utf8'), ctx);
  const fetchEvent = async (request) => {
    let responded = null;
    handlers.fetch({ request, waitUntil: () => {}, respondWith: (p) => { responded = p; } });
    return responded ? await responded : null;
  };
  return { self, net, fetchEvent, share: self.ScamBunkerShare };
}

// A top-level navigation, as the share sheet and form posts send it (Node's Request can't be built with mode 'navigate').
const nav = (url, init) => Object.defineProperty(new Request(url, init), 'mode', { value: 'navigate' });
const idFrom = (res) => { const loc = new URL(res.headers.get('location')); assert.strictEqual(loc.origin + loc.pathname, BASE); const m = loc.hash.match(/^#shared=(.+)$/); assert.ok(m, loc.hash); return m[1]; };
const png = () => new File([Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3])], 'Screenshot_20261130.png', { type: 'image/png' });

(async () => {
  await test('the static manifest advertises no share option, so a browser without the worker never POSTs a share to the host', () => {
    const m = JSON.parse(fs.readFileSync(path.join(PUB, 'manifest.webmanifest'), 'utf8'));
    assert.strictEqual(m.share_target, undefined);
  });

  await test('the worker serves the manifest with share_target: POST multipart to ./share-target/ inside scope, title/text/url and an image accept list', async () => {
    const raw = fs.readFileSync(path.join(PUB, 'manifest.webmanifest'), 'utf8');
    const w = worker(fakeCaches().api, () => new Response(raw, { headers: { 'content-type': 'application/manifest+json' } }));
    const res = await w.fetchEvent(new Request(BASE + 'manifest.webmanifest'));
    assert.ok(res, 'the worker must answer the manifest request');
    assert.match(res.headers.get('content-type'), /application\/manifest\+json/);
    const m = await res.json(), st = m.share_target;
    assert.deepStrictEqual({ ...m, share_target: undefined }, { ...JSON.parse(raw), share_target: undefined }, 'everything else is the static manifest');
    assert.ok(st, 'share_target missing');
    assert.strictEqual(st.method, 'POST');
    assert.strictEqual(st.enctype, 'multipart/form-data');
    const action = new URL(st.action, BASE + 'manifest.webmanifest'), scope = new URL(m.scope, BASE + 'manifest.webmanifest');
    assert.ok(action.href.startsWith(scope.href), 'action must be inside the app scope');
    assert.strictEqual(action.href, BASE + 'share-target/');
    assert.ok(w.share.match(new Request(action.href, { method: 'POST' })), 'the worker answers the share address itself');
    assert.deepStrictEqual([st.params.title, st.params.text, st.params.url], ['title', 'text', 'url']);
    assert.ok(Array.isArray(st.params.files) && st.params.files.length === 1);
    assert.strictEqual(st.params.files[0].name, 'media');
    assert.ok(st.params.files[0].accept.includes('image/*'));
    assert.ok(st.params.files[0].accept.every((a) => /^[a-z]+\/(\*|[a-z0-9.+-]+)$/.test(a) || /^\.[a-z0-9]+$/.test(a)));
  });

  await test('isManifest(): only a same-origin GET of the scope manifest; a broken or missing manifest is passed through untouched', async () => {
    const w = worker(fakeCaches().api, () => new Response('not json', { status: 200 }));
    assert.ok(w.share.isManifest(new Request(BASE + 'manifest.webmanifest?v=2')));
    for (const u of [ORIGIN + '/manifest.webmanifest', 'https://evil.test/scam_bunker/manifest.webmanifest', BASE + 'icons/manifest.webmanifest'])
      assert.ok(!w.share.isManifest(new Request(u)), u);
    assert.ok(!w.share.isManifest(new Request(BASE + 'manifest.webmanifest', { method: 'POST' })));
    assert.strictEqual(await (await w.fetchEvent(new Request(BASE + 'manifest.webmanifest'))).text(), 'not json');
    const gone = await w.share.withShareTarget(Promise.resolve(new Response('', { status: 404 })));
    assert.strictEqual(gone.status, 404);
  });

  await test('manifestWhenControlled(): no manifest (so nothing to install) until the worker controls the page, then exactly one', () => {
    const doc = () => {
      const head = [];
      return { head: { appendChild: (el) => head.push(el) }, createElement: () => ({}), querySelector: () => (head.length ? head[0] : null), links: head };
    };
    const ctl = (controller) => { const fns = []; return { controller, addEventListener: (t, fn) => { assert.strictEqual(t, 'controllerchange'); fns.push(fn); }, fire() { fns.forEach((f) => f()); } }; };

    const early = doc(), sw = ctl(null);
    assert.strictEqual(ST.manifestWhenControlled(early, sw), false);
    assert.strictEqual(early.links.length, 0, 'a first visit offers no manifest before the worker takes over');
    sw.fire();
    assert.strictEqual(early.links.length, 0, 'a controllerchange with no controller adds nothing');
    sw.controller = {}; sw.fire(); sw.fire();
    assert.deepStrictEqual(early.links, [{ rel: 'manifest', href: 'manifest.webmanifest' }]);

    const later = doc();
    assert.strictEqual(ST.manifestWhenControlled(later, ctl({})), true);
    assert.deepStrictEqual(later.links, [{ rel: 'manifest', href: 'manifest.webmanifest' }], 'a controlled page gets it at once');

    const server = doc();
    assert.strictEqual(ST.manifestWhenControlled(server, undefined), false);
    assert.strictEqual(server.links.length, 0, 'no worker (server mode, old browsers): no manifest');
  });

  await test('a static ./share-target/ page exists for shares that arrive without the service worker', () => {
    const html = fs.readFileSync(path.join(PUB, 'share-target/index.html'), 'utf8');
    assert.match(html, /Open Scam Bunker/);
    assert.match(html, /location\.replace\('\.\.\/#' \+ s\)/, 'GET text/url are handed to the app in the fragment');
    assert.doesNotMatch(html, /fetch\(|XMLHttpRequest|sendBeacon/);
  });

  await test('index.html loads share-target.js after simple.js', () => {
    const html = fs.readFileSync(path.join(PUB, 'index.html'), 'utf8');
    const a = html.indexOf('<script defer src="simple.js"'), b = html.indexOf('<script defer src="share-target.js"');
    assert.ok(a > 0 && b > a);
  });

  await test('match(): only same-origin GET/POST to ./share-target inside the scope', () => {
    const { share } = worker(fakeCaches().api);
    const yes = [BASE + 'share-target/', BASE + 'share-target', BASE + 'share-target/index.html', BASE + 'share-target/?text=hi'];
    for (const u of yes) { assert.ok(share.match(new Request(u, { method: 'POST' })), u); assert.ok(share.match(new Request(u)), u); }
    const no = [BASE + 'share-targetx', BASE + 'api/share-target', ORIGIN + '/share-target/', 'https://evil.test/scam_bunker/share-target/', BASE + 'share-target/other'];
    for (const u of no) assert.ok(!share.match(new Request(u, { method: 'POST' })), u);
    assert.ok(!share.match(new Request(BASE + 'share-target/', { method: 'PUT' })));
  });

  await test('POST multipart (text + screenshot): answered on the device, stashed, redirected to ./#shared=<id>, then read and deleted by the page', async () => {
    const c = fakeCaches(), w = worker(c.api);
    const fd = new FormData();
    fd.append('title', ''); fd.append('text', 'Your parcel is held. Pay the fee: https://parcel-fee.example/pay');
    fd.append('url', ''); fd.append('media', png());
    const res = await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd }));
    assert.ok(res, 'service worker must answer the share');
    assert.strictEqual(res.status, 303);
    assert.deepStrictEqual(w.net, [], 'nothing was sent to the network');
    const id = idFrom(res);
    const inbox = c.caches.get(ST.INBOX);
    assert.strictEqual(inbox.size, 2, 'meta + one file');
    assert.ok([...inbox.keys()].every((k) => k.startsWith(`${BASE}share-inbox/${id}/`)));

    const got = await ST.takeShare(c.api, id, BASE);
    assert.strictEqual(got.text, 'Your parcel is held. Pay the fee: https://parcel-fee.example/pay');
    assert.strictEqual(got.files.length, 1);
    assert.strictEqual(got.files[0].name, 'Screenshot_20261130.png');
    assert.strictEqual(got.files[0].type, 'image/png');
    assert.deepStrictEqual([...new Uint8Array(await got.files[0].arrayBuffer())], [0x89, 0x50, 0x4e, 0x47, 1, 2, 3]);
    assert.strictEqual(got.auto, true, 'a share from the share sheet (no referrer) runs the check');
    assert.strictEqual(inbox.size, 0, 'the stash is deleted once read');
    assert.strictEqual(await ST.takeShare(c.api, id, BASE), null, 'a share can be read only once');
  });

  await test('GET ?title=&text=&url= is answered on the device too (no network), and kept out of the redirect URL', async () => {
    const c = fakeCaches(), w = worker(c.api);
    const res = await w.fetchEvent(new Request(BASE + 'share-target/?title=Bank&text=Verify%20your%20account&url=https%3A%2F%2Fbank-verify.example%2F'));
    assert.deepStrictEqual(w.net, []);
    const loc = res.headers.get('location');
    assert.doesNotMatch(loc, /Verify|bank-verify/, 'shared words are not put in any URL');
    const got = await ST.takeShare(c.api, idFrom(res), BASE);
    assert.deepStrictEqual([got.title, got.text, got.url, got.files.length], ['Bank', 'Verify your account', 'https://bank-verify.example/', 0]);
    assert.strictEqual(ST.composeText(got), 'Bank\nVerify your account\nhttps://bank-verify.example/');
    assert.strictEqual(got.auto, false, 'a GET link only fills the box');
  });

  await test('empty, unreadable and oversized shares: clear outcomes, never a stuck page', async () => {
    const c = fakeCaches(), w = worker(c.api);
    const empty = await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: new FormData() }));
    assert.strictEqual(new URL(empty.headers.get('location')).hash, '#shared=empty');
    const bad = await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', headers: { 'content-type': 'multipart/form-data; boundary=x' }, body: 'not multipart' }));
    assert.strictEqual(new URL(bad.headers.get('location')).hash, '#shared=empty');
    const fd = new FormData(); fd.append('text', 'x'.repeat(50000));
    for (let i = 0; i < 6; i++) fd.append('media', png());
    fd.append('media', new File([], 'empty.png', { type: 'image/png' }));
    const big = await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd }));
    const got = await ST.takeShare(c.api, idFrom(big), BASE);
    assert.strictEqual(got.text.length, 20000);
    assert.strictEqual(got.files.length, 4, 'at most four files, empty ones dropped');
    const broken = worker({ open: async () => { throw new Error('QuotaExceededError'); } });
    const fd2 = new FormData(); fd2.append('text', 'hello');
    const failed2 = await broken.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd2 }));
    assert.strictEqual(new URL(failed2.headers.get('location')).hash, '#shared=failed');
  });

  await test('a form posted to ./share-target/ by another site only fills the box; same-origin POST still runs', async () => {
    const c = fakeCaches(), w = worker(c.api);
    const post = async (referrer) => { const fd = new FormData(); fd.append('text', 'Claim your prize'); return ST.takeShare(c.api, idFrom(await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd, referrer }))), BASE); };
    assert.strictEqual((await post('https://evil.test/page')).auto, false);
    assert.strictEqual((await post(BASE)).auto, true);
  });

  await test('a fetch() POST (not a navigation) never runs the check by itself; autoRun also needs the installed app window', async () => {
    const c = fakeCaches(), w = worker(c.api);
    const fd = new FormData(); fd.append('text', 'Claim your prize');
    const got = await ST.takeShare(c.api, idFrom(await w.fetchEvent(new Request(BASE + 'share-target/', { method: 'POST', body: fd }))), BASE);
    assert.strictEqual(got.auto, false);
    assert.strictEqual(ST.autoRun({ auto: true, standalone: true }), true);
    for (const v of [{ auto: true, standalone: false }, { auto: false, standalone: true }, { auto: 'true', standalone: true }, { auto: 1, standalone: 1 }, {}]) assert.strictEqual(ST.autoRun(v), false, JSON.stringify(v));
  });

  await test('shared data stays plain data: non-media files are dropped, odd meta fields become empty strings', async () => {
    const c = fakeCaches(), w = worker(c.api);
    const fd = new FormData(); fd.append('text', 'see attached');
    fd.append('media', new File(['<script>alert(1)</script>'], 'page.html', { type: 'text/html' }));
    fd.append('media', new File(['MZ'], 'setup.exe', { type: 'application/octet-stream' }));
    fd.append('media', png());
    const got = await ST.takeShare(c.api, idFrom(await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd }))), BASE);
    assert.deepStrictEqual(got.files.map((f) => f.type), ['image/png']);
    const inbox = await c.api.open(ST.INBOX), dir = BASE + 'share-inbox/odd/';
    await inbox.put(dir + 'meta', new Response(JSON.stringify({ title: { toString: 1 }, text: ['a'], url: 42, at: Date.now(), auto: 'yes', files: [] })));
    const odd = await ST.takeShare(c.api, 'odd', BASE);
    assert.deepStrictEqual([odd.title, odd.text, odd.url, odd.auto], ['', '', '', false]);
  });

  await test('page side: an expired share is refused and deleted even if no newer share pruned it; pruneInbox clears leftovers', async () => {
    const c = fakeCaches(), w = worker(c.api);
    const fd = new FormData(); fd.append('text', 'left behind'); fd.append('media', png());
    const id = idFrom(await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd })));
    const later = Date.now() + ST.MAX_AGE_MS + 1000;
    assert.strictEqual(await ST.takeShare(c.api, id, BASE, later), null);
    assert.strictEqual(c.caches.get(ST.INBOX).size, 0, 'meta and file deleted');
    const fd2 = new FormData(); fd2.append('text', 'also left'); fd2.append('media', png());
    await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd2 }));
    assert.strictEqual(await ST.pruneInbox(c.api, Date.now()), 0, 'fresh shares are kept');
    assert.strictEqual(await ST.pruneInbox(c.api, later), 2);
    assert.strictEqual(c.caches.get(ST.INBOX).size, 0);
  });

  await test('stashes nobody opened are dropped after MAX_AGE_MS', async () => {
    const c = fakeCaches(), w = worker(c.api);
    const fd = new FormData(); fd.append('text', 'old');
    const old = idFrom(await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd })));
    const realNow = Date.now;
    try {
      Date.now = () => realNow() + w.share.MAX_AGE_MS + 1000;
      const fd2 = new FormData(); fd2.append('text', 'new');
      const fresh = idFrom(await w.fetchEvent(nav(BASE + 'share-target/', { method: 'POST', body: fd2 })));
      assert.strictEqual(await ST.takeShare(c.api, old, BASE), null);
      assert.strictEqual((await ST.takeShare(c.api, fresh, BASE)).text, 'new');
    } finally { Date.now = realNow; }
  });

  await test('ordinary requests keep the normal routes: /api, cross-origin and other POSTs are not touched', async () => {
    const w = worker(fakeCaches().api);
    assert.strictEqual(await w.fetchEvent(new Request(BASE + 'api/status')), null);
    assert.strictEqual(await w.fetchEvent(new Request(BASE + 'api/analyze', { method: 'POST', body: '{}' })), null);
    assert.strictEqual(await w.fetchEvent(new Request('https://other.test/x')), null);
    assert.strictEqual(await w.fetchEvent(new Request(BASE + 'upload', { method: 'POST', body: 'x' })), null);
  });

  await test('takeShare(): bad ids and foreign file keys are ignored', async () => {
    const c = fakeCaches();
    assert.strictEqual(await ST.takeShare(c.api, '../x', BASE), null);
    assert.strictEqual(await ST.takeShare(null, 'abc', BASE), null);
    const cache = await c.api.open(ST.INBOX);
    await cache.put(BASE + 'app.js', new Response('app'));
    await cache.put(BASE + 'share-inbox/abc/meta', new Response(JSON.stringify({ text: 'hi', at: Date.now(), files: [{ key: BASE + 'app.js', name: 'a', type: 'image/png' }] })));
    const got = await ST.takeShare(c.api, 'abc', BASE);
    assert.deepStrictEqual([got.text, got.files.length], ['hi', 0]);
    assert.ok(await cache.match(BASE + 'app.js'), 'entries outside this share are left alone');
  });

  await test('parseHash(): #shared=<id> auto-runs; #text=/#url= only prefill; anything else is ignored', () => {
    assert.deepStrictEqual(ST.parseHash('#shared=3f2a-9c'), { kind: 'shared', id: '3f2a-9c' });
    assert.deepStrictEqual(ST.parseHash('#text=Hello%20there&url=https%3A%2F%2Fa.example'), { kind: 'prefill', title: '', text: 'Hello there', url: 'https://a.example' });
    for (const h of ['', '#', '#tour', '#shared=', '#shared=../../x', '#text=', '#guide-submit']) assert.strictEqual(ST.parseHash(h), null, h);
  });

  await test('composeText(): one block, no repeated link or title', () => {
    assert.strictEqual(ST.composeText({ text: 'Look https://a.example', url: 'https://a.example' }), 'Look https://a.example');
    assert.strictEqual(ST.composeText({ title: 'https://a.example', url: 'https://a.example' }), 'https://a.example');
    assert.strictEqual(ST.composeText({ title: 'Win a phone', text: 'Claim now', url: 'https://a.example' }), 'Win a phone\nClaim now\nhttps://a.example');
    assert.strictEqual(ST.composeText({}), '');
  });

  await test('shareHintWanted(): Android Chrome/Samsung, static, not installed; never iOS, Firefox, webviews, desktop or server mode', () => {
    const chrome = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
    const samsung = 'Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36';
    assert.ok(ST.shareHintWanted({ ua: chrome, isStatic: true }));
    assert.ok(ST.shareHintWanted({ ua: samsung, isStatic: true }));
    assert.ok(!ST.shareHintWanted({ ua: chrome, isStatic: true, standalone: true }), 'already installed');
    assert.ok(!ST.shareHintWanted({ ua: chrome, isStatic: false }), 'server mode has no service worker');
    assert.ok(!ST.shareHintWanted({ ua: 'Mozilla/5.0 (Android 14; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0', isStatic: true }));
    assert.ok(!ST.shareHintWanted({ ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1', isStatic: true }));
    assert.ok(!ST.shareHintWanted({ ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36', isStatic: true }));
    assert.ok(!ST.shareHintWanted({ ua: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', isStatic: true }));
  });

  await test('guide: install-and-share section, says iOS and Firefox are not supported, gives copy-paste fallback', () => {
    const g = fs.readFileSync(path.join(PUB, 'guide.html'), 'utf8');
    const sec = g.slice(g.indexOf('id="share"'), g.indexOf('</section>', g.indexOf('id="share"')));
    assert.match(sec, /Install and share from any app/);
    assert.match(sec, /Android/);
    assert.match(sec, /iPhone[\s\S]*Firefox[\s\S]*do not support/);
    assert.match(sec, /Copy and paste/);
    assert.match(sec, /nothing is uploaded/);
  });

  console.log(failed ? `\n${failed} share-target test(s) failed` : '\nall share-target tests passed');
  process.exit(failed ? 1 : 0);
})();
