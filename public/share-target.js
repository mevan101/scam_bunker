// "Share to Scam Bunker" (Web Share Target), page side. See public/share-sw.js for the service-worker side.
// - ./#shared=<id>: something was shared to the installed app. Read it from the on-device inbox, delete it,
//   put it in the Simple box and run the check straight away. Nothing is uploaded. If share-sw.js marked it
//   auto:false (a GET link, or a form posted by another site), it only fills the box.
// - ./#text=…&url=…&title=…: prefill only (used by share-target/index.html when no service worker answered).
//   A link like this can come from anywhere, so the person still presses Check it.
// - On Android browsers that support share targets, a one-line hint under the box explains how to install the
//   app and share to it. iOS and Firefox don't support share targets: people copy and paste instead.
// Pure helpers are exported as window.ScamBunkerShareTarget (and module.exports) for tests.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;
  const INBOX = 'sb-share-inbox';
  const MAX_AGE_MS = 10 * 60 * 1000; // same as share-sw.js: a share nobody opened in time is dropped

  // One text block from what the sharing app sent. Android often repeats the link inside `text`.
  function composeText({ title, text, url } = {}) {
    const t = String(text || '').trim(), u = String(url || '').trim(), ti = String(title || '').trim();
    const parts = [];
    if (ti && !t.includes(ti) && ti !== u) parts.push(ti);
    if (t) parts.push(t);
    if (u && !t.includes(u)) parts.push(u);
    return parts.join('\n').slice(0, 20000);
  }

  function parseHash(hash) {
    const h = String(hash || '').replace(/^#/, '');
    const m = h.match(/^shared=([A-Za-z0-9-]{1,80})$/);
    if (m) return { kind: 'shared', id: m[1] };
    if (!/^(text|url|title)=/.test(h)) return null;
    let q; try { q = new URLSearchParams(h); } catch (e) { return null; }
    const out = { kind: 'prefill', title: q.get('title') || '', text: q.get('text') || '', url: q.get('url') || '' };
    return composeText(out) ? out : null;
  }

  // Load a share from the inbox and delete every part of it, whatever happens next.
  async function takeShare(cachesApi, id, base, now = Date.now()) {
    if (!cachesApi || !/^[A-Za-z0-9-]{1,80}$/.test(id || '')) return null;
    const cache = await cachesApi.open(INBOX);
    const dir = new URL(`./share-inbox/${id}/`, base).href;
    const metaRes = await cache.match(dir + 'meta');
    if (!metaRes) return null;
    let meta = {};
    try { meta = await metaRes.json(); } catch (e) { meta = {}; }
    const expired = !(now - (+meta.at || 0) <= MAX_AGE_MS);
    const files = [];
    for (const f of Array.isArray(meta.files) ? meta.files : []) {
      const key = String(f && f.key || '');
      if (!key.startsWith(dir)) continue; // only this share's own entries
      const res = expired ? null : await cache.match(key);
      if (res) files.push(new root.File([await res.blob()], String(f.name || 'shared'), { type: String(f.type || '') }));
      await cache.delete(key);
    }
    await cache.delete(dir + 'meta');
    if (expired) return null;
    const str = (v) => (typeof v === 'string' ? v.slice(0, 20000) : '');
    return { title: str(meta.title), text: str(meta.text), url: str(meta.url), files, auto: meta.auto === true };
  }

  // A share runs the check by itself only when it came from the share sheet (`auto` from share-sw.js) AND opened the
  // installed app window. A web page can post to ./share-target/ too, but it lands in a browser tab: there the shared
  // words only fill the box, as plain text, and nothing is checked or saved until the person presses Check it.
  const autoRun = ({ auto, standalone }) => auto === true && standalone === true;

  // Drop every share nobody opened in time (the app was closed mid-share), so nothing lingers on the device.
  async function pruneInbox(cachesApi, now = Date.now()) {
    if (!cachesApi) return 0;
    const cache = await cachesApi.open(INBOX);
    let n = 0;
    for (const req of await cache.keys()) {
      const res = await cache.match(req);
      const at = +(res && res.headers.get('x-shared-at')) || 0;
      if (!(now - at <= MAX_AGE_MS)) { await cache.delete(req); n++; }
    }
    return n;
  }

  // Share targets work in Chrome, Edge and Samsung Internet on Android, once the app is installed.
  function shareHintWanted({ ua = '', standalone = false, isStatic = false } = {}) {
    return !!isStatic && !standalone && /Android/i.test(ua) && !/Firefox|FxiOS|; wv\)/i.test(ua);
  }

  // The app can be installed only once the service worker controls the page: the manifest link is added then, so
  // every installed copy gets the worker's manifest, which carries the share option (share-sw.js). Before that,
  // and in server mode (no worker), the page has no manifest, so Chrome cannot install a copy without sharing.
  function manifestWhenControlled(doc, sw) {
    const add = () => {
      if (doc.querySelector('link[rel="manifest"]')) return;
      const link = doc.createElement('link');
      link.rel = 'manifest'; link.href = 'manifest.webmanifest';
      doc.head.appendChild(link);
    };
    if (!sw) return false;
    if (sw.controller) { add(); return true; }
    if (sw.addEventListener) sw.addEventListener('controllerchange', () => { if (sw.controller) add(); });
    return false;
  }

  const api = { INBOX, MAX_AGE_MS, composeText, parseHash, takeShare, pruneInbox, autoRun, shareHintWanted, manifestWhenControlled };
  root.ScamBunkerShareTarget = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof document === 'undefined' || !document.getElementById || !document.getElementById('s-form')) return;

  const $ = (s) => document.querySelector(s);
  const SB = () => root.ScamBunker || {};
  const toast = (m) => (SB().toast ? SB().toast(m) : console.warn(m));
  const tx = (k, en) => (root.ScamBunkerI18n ? root.ScamBunkerI18n.tx(k, en) : en);
  const isReady = () => document.documentElement.hasAttribute('data-static') || !!(SB().server && SB().server().online);
  const whenReady = (fn) => (isReady() ? fn() : document.addEventListener('sb:ready', () => fn(), { once: true }));

  function fill(text, file) {
    if (SB().mode && SB().mode() !== 'simple' && SB().setMode) SB().setMode('simple');
    const ta = $('#s-text'), fi = $('#s-fileinput');
    $('#s-file-remove') && !$('#s-file').hidden && $('#s-file-remove').click();
    ta.value = text || '';
    if (file && fi) { const dt = new DataTransfer(); dt.items.add(file); fi.files = dt.files; fi.dispatchEvent(new Event('change', { bubbles: true })); }
  }

  const isStandalone = () => !!((root.matchMedia && ['standalone', 'fullscreen', 'minimal-ui'].some((m) => root.matchMedia(`(display-mode: ${m})`).matches)) || navigator.standalone);

  async function openShared(id) {
    if (id === 'empty' || id === 'failed') {
      fill('', null); $('#s-text').focus();
      toast(id === 'empty' ? tx('share.empty', 'Nothing came through from the share. Paste the message here instead.') : tx('share.failed', 'We couldn’t open what you shared. Paste it here, or add the screenshot with the button.'));
      return;
    }
    let got = null;
    try { got = await takeShare(root.caches, id, location.href); } catch (e) { console.warn('share inbox:', e); }
    if (!got) { fill('', null); $('#s-text').focus(); toast(tx('share.expired', 'That share has expired. Share it again, or paste it here.')); return; }
    const media = got.files.filter((f) => /^(image|video)\//.test(f.type) || /\.(jpe?g|png|gif|webp|heic|mp4|mov|m4v|webm|mkv)$/i.test(f.name));
    fill(composeText(got), media[0] || null);
    if (media.length > 1) toast(tx('share.one-picture', 'Only the first picture is checked. Share the others one at a time.'));
    if (autoRun({ auto: got.auto, standalone: isStandalone() })) $('#s-form').requestSubmit();
    else { const go = $('#s-go'); go && go.focus(); }
  }

  function openPrefill(p) {
    fill(composeText(p), null);
    const go = $('#s-go'); go && go.focus();
  }

  function fromHash() {
    const start = parseHash(location.hash);
    if (!start) return;
    try { history.replaceState(null, '', location.pathname + location.search); } catch (e) { }
    whenReady(() => (start.kind === 'shared' ? openShared(start.id) : openPrefill(start)));
  }
  fromHash();
  root.addEventListener('hashchange', fromHash);
  if (root.caches) pruneInbox(root.caches).catch(() => { });

  manifestWhenControlled(document, root.navigator && navigator.serviceWorker);

  // Android-only hint, with an Install button when the browser offers one.
  let installEvent = null;
  root.addEventListener && root.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvent = e; const b = $('#s-share-install'); if (b) b.hidden = false; });
  root.addEventListener && root.addEventListener('appinstalled', () => { const h = $('#s-share-hint'); if (h) h.remove(); });
  whenReady(() => {
    const standalone = !!(root.matchMedia && root.matchMedia('(display-mode: standalone)').matches);
    if (!shareHintWanted({ ua: navigator.userAgent, standalone, isStatic: !!(SB().isStatic && SB().isStatic()) }) || $('#s-share-hint')) return;
    const p = document.createElement('p');
    p.className = 's-privacy s-share-hint'; p.id = 's-share-hint';
    p.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="18" cy="5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="M8.2 10.8l7.6-4.4M8.2 13.2l7.6 4.4"/></svg>'
      + '<span data-i18n-html="share.hint">' + tx('share.hint', 'On Android, install Scam Bunker, then check anything from any app: tap <b>Share</b> and choose <b>Scam Bunker</b>.') + '</span>'
      + '<button type="button" class="ghost sm" id="s-share-install" data-i18n="share.install" hidden>' + tx('share.install', 'Install app') + '</button>';
    p.querySelector('#s-share-install').addEventListener('click', async () => {
      if (!installEvent) return;
      const ev = installEvent; installEvent = null;
      try { await ev.prompt(); } catch (e) { }
      p.querySelector('#s-share-install').hidden = true;
    });
    if (installEvent) p.querySelector('#s-share-install').hidden = false;
    const after = $('#simple .s-privacy');
    if (after) after.after(p);
  });
})();
