// Community phishing lists: checks every link in a case against whole phishing-domain lists that are downloaded and
// matched on this device. The user's links are never sent anywhere. Lists come from public/shared/feeds-core.js; the
// ScamSniffer list is checked through the existing lookup in public/corroborate.js. Static mode downloads the lists
// directly (CORS-enabled sources only); with the local app the server fetches them (server/feeds.js).
// Cache: IndexedDB, gzip (CompressionStream), refreshed at most once a day; an older copy is used, and marked, when offline.
(function () {
'use strict';
const SB = window.ScamBunker, K = window.ScamBunkerFeedsCore;
if (!SB || !K) return;
const esc = SB.esc, $ = (s, r = document) => r.querySelector(s);
const isStatic = () => !!(SB.isStatic && SB.isStatic());
const viaServer = () => !isStatic() && (SB.server() || {}).online !== false;
const isSimple = () => (typeof SB.mode === 'function' ? SB.mode() : document.documentElement.dataset.mode) === 'simple';
const OFF_KEY = 'scambunker.feeds.off', RETRY_MS = 10 * 60e3;
const SCAMSNIFFER = { id: 'scamsniffer', name: 'ScamSniffer', what: 'crypto scam domains', home: 'https://github.com/scamsniffer/scam-database', license: 'GPL-3.0', cors: true };
const ALL = [...K.LISTS, SCAMSNIFFER];
// Lists this page can really check: on the web version, only those whose server lets a browser download them.
const usable = () => ALL.filter(l => !isStatic() || l.cors || l.hosted);
const offSet = () => new Set(SB.store.get(OFF_KEY, []));

// ---------- cache (IndexedDB, gzip) ----------
let dbp = null;
function db() {
  return dbp || (dbp = new Promise((res, rej) => {
    if (!window.indexedDB) return rej(new Error('No IndexedDB'));
    const r = indexedDB.open('scam-bunker-feeds', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('lists');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  }));
}
async function idb(mode, fn) {
  const d = await db();
  return new Promise((res, rej) => { const t = d.transaction('lists', mode), q = fn(t.objectStore('lists')); t.oncomplete = () => res(q && q.result); t.onerror = t.onabort = () => rej(t.error); });
}
const readCache = id => idb('readonly', s => s.get(id)).catch(() => null);
const writeCache = (id, v) => idb('readwrite', s => s.put(v, id)).catch(() => { });
async function pack(text) {
  if (typeof CompressionStream !== 'function') return { raw: text };
  try { return { gz: await new Response(new Blob([text]).stream().pipeThrough(new CompressionStream('gzip'))).blob() }; } catch { return { raw: text }; }
}
const unpack = rec => rec.raw != null ? Promise.resolve(rec.raw) : new Response(rec.gz.stream().pipeThrough(new DecompressionStream('gzip'))).text();

// ---------- download ----------
async function download(l) {
  if (viaServer()) {
    let r;
    try { r = await fetch('/api/feeds/list', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: l.id }), signal: AbortSignal.timeout(150000) }); }
    catch { throw new Error(`Could not reach the local app to download ${l.name}.`); }
    if (!r.ok) { let m = ''; try { m = (await r.json()).error; } catch { } throw new Error(m || `Could not download ${l.name} right now.`); }
    return { text: await r.text(), fetchedAt: Number(r.headers.get('x-feed-fetched-at')) || Date.now(), upstreamStale: r.headers.get('x-feed-stale') === '1' };
  }
  if (l.hosted) { // the copy published with this site, already in the compact format
    try {
      const get = async f => { const r = await fetch(`lists/${l.id}.${f}`, { signal: AbortSignal.timeout(120000) }); if (!r.ok) throw new Error(String(r.status)); return r; };
      const [meta, gz] = await Promise.all([get('json').then(r => r.json()), get('txt.gz').then(r => r.blob())]);
      if (meta.v !== K.FORMAT || !meta.fetchedAt) throw new Error('format');
      return { text: await unpack({ gz }), fetchedAt: meta.fetchedAt, upstreamStale: !K.fresh(meta.fetchedAt) };
    } catch { throw new Error(`Could not download ${l.name} right now.`); }
  }
  if (!l.cors) throw new Error(`${l.name} does not let browsers download it directly.`);
  let r;
  try { r = await fetch(l.url, { signal: AbortSignal.timeout(120000), credentials: 'omit', referrerPolicy: 'no-referrer' }); }
  catch { throw new Error(`Could not download ${l.name} right now.`); }
  if (!r.ok) throw new Error(`${l.name} answered ${r.status}.`);
  return { text: K.serialize(K.parseList(l.id, await r.text())), fetchedAt: Date.now() };
}

const mem = new Map(), loading = new Map(), failedAt = new Map();
function load(l) {
  const m = mem.get(l.id);
  if (m && K.fresh(m.fetchedAt)) return Promise.resolve(m);
  if (loading.has(l.id)) return loading.get(l.id);
  const p = (async () => {
    let cached = m || null;
    if (!cached) {
      const rec = await readCache(l.id);
      if (rec && rec.v === K.FORMAT) { try { cached = { index: K.buildIndex(await unpack(rec)), fetchedAt: rec.fetchedAt }; } catch { } }
    }
    const keep = (e, note) => { const x = { ...e, stale: !K.fresh(e.fetchedAt) || !!e.upstreamStale, note }; mem.set(l.id, x); return x; };
    if (cached && K.fresh(cached.fetchedAt)) return keep(cached);
    if (cached && navigator.onLine === false) return keep(cached, 'You are offline, so an older copy was used.');
    if (cached && Date.now() - (failedAt.get(l.id) || 0) < RETRY_MS) return keep(cached, cached.note || 'A newer copy could not be downloaded.');
    try {
      const d = await download(l), index = K.buildIndex(d.text);
      writeCache(l.id, { v: K.FORMAT, fetchedAt: d.fetchedAt, count: index.count, ...(await pack(d.text)) });
      return keep({ index, fetchedAt: d.fetchedAt, upstreamStale: d.upstreamStale }, d.upstreamStale ? (isStatic() ? 'This website has no newer copy yet.' : 'The local app could not get a newer copy.') : undefined);
    } catch (e) {
      failedAt.set(l.id, Date.now());
      if (cached) return keep(cached, `${e.message} An older copy was used.`);
      throw e;
    }
  })().finally(() => loading.delete(l.id));
  loading.set(l.id, p);
  return p;
}

// ScamSniffer: reuse the existing lookup (public/corroborate.js: browser-direct in static mode, local server otherwise).
async function scamsniffer(links) {
  const C = window.ScamBunkerCorroborate;
  if (!C || typeof C.scamsniffer !== 'function') throw new Error('The ScamSniffer check is not loaded.');
  const hosts = [...new Set(links.map(u => K.normHost(u)).filter(Boolean))];
  const r = await C.scamsniffer({ domains: hosts });
  const fetchedAt = Date.parse(r.fetchedAt) || Date.now();
  return { fetchedAt, count: r.listSize, stale: !K.fresh(fetchedAt),
    results: (r.results || []).map(x => ({ host: x.domain, listed: !!x.listed && !K.isShared(x.domain) && !K.isShared(x.matched || ''), shared: !!x.listed && (K.isShared(x.domain) || K.isShared(x.matched || '')), matched: x.matched, level: 'domain' })) };
}

// ---------- check a case ----------
async function check(c) {
  const links = K.caseLinks(c);
  if (!links.length) { c.feeds = null; return; }
  const off = offSet(), res = { links: links.length, lists: [], hits: [], shared: [], otherPages: [], at: Date.now() };
  c.feeds = { status: 'run' }; render(c);
  await Promise.all(usable().map(async l => {
    const row = { id: l.id, name: l.name };
    res.lists.push(row);
    if (off.has(l.id)) { row.state = 'off'; return; }
    try {
      const hit = (m, e) => {
        const list = { id: l.id, name: l.name, fetchedAt: e.fetchedAt, stale: !!e.stale };
        if (m.listed) res.hits.push({ host: m.host, matched: m.matched, via: m.via || 'host', level: m.level || 'domain', list });
        else if (m.shared) res.shared.push({ host: m.host, list: l.name });
        else if (m.otherPage) res.otherPages.push({ host: m.host, list: l.name });
      };
      if (l === SCAMSNIFFER) {
        const e = await scamsniffer(links);
        Object.assign(row, { state: e.stale ? 'stale' : 'ok', fetchedAt: e.fetchedAt, count: e.count });
        e.results.forEach(m => hit(m, e));
      } else {
        const e = await load(l);
        Object.assign(row, { state: e.stale ? 'stale' : 'ok', fetchedAt: e.fetchedAt, count: e.index.count, note: e.note });
        for (const u of links) { const m = K.matchHost(e.index, u); if (m) hit(m, e); }
      }
    } catch (e) { row.state = 'error'; row.note = e.message; }
  }));
  const order = id => ALL.findIndex(l => l.id === id);
  res.lists.sort((a, b) => order(a.id) - order(b.id));
  res.hits.sort((a, b) => order(a.list.id) - order(b.list.id));
  c.feeds = res;
}

// One group per host and level: a listed website and a listed page are separate findings.
const groups = hits => { const m = new Map(); for (const h of hits) { const k = (h.level || 'domain') + ' ' + h.host; if (!m.has(k)) m.set(k, { host: h.host, level: h.level || 'domain', hits: [] }); m.get(k).hits.push(h); } return [...m.values()]; };

// Evidence (C2, list name and date) and, when a link is listed, at least a "warning signs" verdict.
function observations(c) {
  const v = c.final || c.local; if (!v) return;
  v.observations = (v.observations || []).filter(o => !o.feeds);
  if (v.feedsRaised && typeof v.feedsRaised === 'object') { Object.assign(v, v.feedsRaised); delete v.feedsRaised; }
  const f = c.feeds; if (!f || !(f.hits || []).length) return;
  for (const g of groups(f.hits)) v.observations.unshift(K.observation(g.host, g.hits, g.level));
  if (['No strong red flags', 'Likely legitimate', 'Insufficient evidence'].includes(v.verdict)) {
    v.feedsRaised = { verdict: v.verdict, category: v.category, risk: v.risk, headline: v.headline };
    v.verdict = 'Suspicious'; v.category = 'Phishing link'; v.risk = Math.max(v.risk || 0, 50);
    v.headline = 'A link in this case is on a community list of known phishing sites. Treat it as phishing until you have checked it another way.';
  }
}
const dateWords = ms => (window.ScamBunkerI18n?.lang?.() === 'bn' ? new Date(ms).toLocaleDateString('bn-BD', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }) : K.plainDate(ms));
function contribute(c) {
  const had = (c.simpleReasons || []).length;
  c.simpleReasons = (c.simpleReasons || []).filter(r => r.source !== 'phishing-lists');
  const add = groups(c.feeds?.hits || []).map(g => { const r = K.plainReason(g.host, g.hits, g.level); r.vars.date = dateWords(r.listDate); return r; });
  // addReasons redraws the answer, which undoes things like an open tour's highlight, so call it only when the answer
  // changes: a listed link, a listing that went away, or a link on its own (its text says how many lists were checked).
  if (!add.length && had === c.simpleReasons.length && !(c.feeds && window.ScamBunkerPlain?.linkOnly?.(c))) return;
  try { SB.addReasons?.(c, add); } catch { }
}
function persist(c) {
  const list = SB.store.get('scambunker.cases', []), row = list.find(x => x.id === c.id);
  if (!row || !c.feeds || c.feeds.status) return;
  const v = c.final || c.local || {};
  Object.assign(row, { feeds: c.feeds, final: c.final || null, local: c.local, verdict: v.verdict, risk: v.risk, headline: v.headline });
  // A page-level hit must not make its whole domain a repeat-offender indicator for later cases.
  const s = K.savedIndicators(row, c.indicators, c.feeds.hits, !!v.feedsRaised);
  row.indicators = s.indicators;
  if (s.feedsIndicators) row.feedsIndicators = s.feedsIndicators; else delete row.feedsIndicators;
  SB.store.set('scambunker.cases', list);
}
// sb:feeds lets the grading module re-grade the case after feed evidence was added or removed.
function update(c) {
  observations(c); contribute(c);
  document.dispatchEvent(new CustomEvent('sb:feeds', { detail: c }));
  persist(c);
  if (SB.current === c) { SB.renderAll(); render(c); }
}
const running = new WeakMap();
function run(c) {
  if (!c) return;
  if (running.has(c)) return running.get(c);
  const p = check(c).catch(() => { c.feeds = null; }).then(() => {
    update(c);
  }).finally(() => running.delete(c));
  running.set(c, p);
  return p;
}

// ---------- Investigator panel (Links tab) ----------
const linksPanel = SB.panel('links');
const ext = (href, label) => /^https?:\/\//i.test(href) ? `<a style="color:var(--blue)" href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(label)}<span class="sr-only"> (opens in a new tab)</span> ↗</a>` : esc(label);
const dateOf = t => t ? `<time datetime="${esc(new Date(t).toISOString())}">${esc(K.isoDate(t))}</time>` : '';
function rowHtml(r) {
  const l = ALL.find(x => x.id === r.id) || {};
  const state = {
    ok: `<span class="w ok">checked</span> list of ${dateOf(r.fetchedAt)} · ${Number(r.count || 0).toLocaleString()} ${r.count === 1 ? "entry" : "entries"}`,
    stale: `<span class="w moderate">older copy</span> list of ${dateOf(r.fetchedAt)} · ${Number(r.count || 0).toLocaleString()} ${r.count === 1 ? "entry" : "entries"}${r.note ? ` · ${esc(r.note)}` : ''}`,
    off: '<span class="w weak">off</span> not checked (turned off below)',
    error: `<span class="w weak">not checked</span> ${esc(r.note || 'Could not download the list.')}`,
  }[r.state] || '';
  return `<li data-feed="${esc(r.id)}"><b>${ext(l.home, l.name || r.id)}</b> <span class="muted">(${esc(l.what || '')}, ${esc(l.license || '')})</span><br>${state}</li>`;
}
function html(c) {
  const f = c.feeds, off = offSet();
  let body;
  if (f.status === 'run') body = '<p class="muted" role="status">Downloading the phishing lists (only the first time each day) and checking the links on this device…</p>';
  else {
    const gs = groups(f.hits);
    body = (gs.length ? `<div class="obs">${gs.map(({ host, level, hits }) => `<div class="ob"><div><span class="k">${level === 'page' ? 'Page' : 'Website'}</span><p><code>${esc(host)}</code></p></div><div><span class="k">Listed on</span><p>${hits.map(h => `${esc(h.list.name)}${h.matched && h.matched !== host ? ` (as <code>${esc(h.matched)}</code>${h.via === 'url' ? ', this exact page only' : ''})` : ''}, list of ${dateOf(h.list.fetchedAt)}${h.list.stale ? ' <span class="w moderate">older copy</span>' : ''}`).join('<br>')}</p></div><span><span class="tag" title="Admiralty grade: C = fairly reliable source, 2 = probably true"><span class="sr-only">Grade </span>C2</span> <span class="w strong">${level === 'page' ? 'page listed' : 'website listed'}</span></span></div>`).join('')}</div>`
      : `<p>${f.links === 1 ? 'The link in this case is not' : `None of the ${f.links} links in this case are`} on the lists checked. That only means these lists have not seen ${f.links === 1 ? 'it' : 'them'}; new phishing sites appear every day.</p>`)
      + ((f.otherPages || []).length ? `<p class="muted">${[...new Set(f.otherPages.map(s => s.host))].map(h => `<code>${esc(h)}</code>`).join(', ')}: another page on this website is on a list, but not this one, so this link is not flagged.</p>` : '')
      + (f.shared.length ? `<p class="muted">${[...new Set(f.shared.map(s => s.host))].map(h => `<code>${esc(h)}</code>`).join(', ')}: a list names this host, but anyone can publish pages on it, so the name alone says nothing about this link.</p>` : '')
      + `<ul class="fd-lists">${f.lists.map(rowHtml).join('')}</ul>`;
  }
  const op = K.byId('openphish');
  return `<section class="fd" aria-labelledby="fd-h" style="overflow-wrap:anywhere"><h3 id="fd-h">Community phishing lists</h3>
    <p class="muted">The whole lists are downloaded ${viaServer() ? 'by the local app' : 'into this browser'} and kept for a day; the links are checked on this device and never sent to a lookup service. A listing is community-sourced evidence (graded C2): a strong lead, not proof.</p>
    ${body}
    <fieldset class="fd-opts" style="border:0;padding:0;min-width:0;margin:.75rem 0;display:flex;flex-wrap:wrap;gap:.4rem 1.25rem"><legend style="font-weight:600;margin-bottom:.4rem">Lists to use</legend>${usable().map(l => `<label style="display:inline-flex;align-items:center;gap:.4rem"><input type="checkbox" data-feed-toggle="${esc(l.id)}" ${off.has(l.id) ? '' : 'checked'}> ${esc(l.name)}</label>`).join('')}</fieldset>
    <p class="muted fd-credit">${esc(op.credit)} ${ext(op.terms, 'OpenPhish terms')}. Phishing.Database (MIT), MetaMask eth-phishing-detect (DBAD Public Licence) and ScamSniffer (GPL-3.0) are downloaded at runtime${isStatic() ? '; this website serves its own copy of Phishing.Database, unchanged apart from its format' : ' and not redistributed'}.</p></section>`;
}
function render(c) {
  if (!linksPanel) return;
  const old = $('section.fd', linksPanel);
  // Nothing is shown for a case without links: there is nothing to check.
  if (!c || c !== SB.current || isSimple() || !c.feeds) { if (old) old.remove(); return; }
  const wrap = document.createElement('div'); wrap.innerHTML = html(c);
  const sec = wrap.firstElementChild;
  if (old) old.replaceWith(sec); else linksPanel.append(sec);
}
if (linksPanel) {
  new MutationObserver(() => { if (!$('section.fd', linksPanel) && SB.current) render(SB.current); }).observe(linksPanel, { childList: true });
  linksPanel.addEventListener('change', e => {
    const id = e.target && e.target.dataset && e.target.dataset.feedToggle; if (!id) return;
    const off = offSet(); e.target.checked ? off.delete(id) : off.add(id);
    SB.store.set(OFF_KEY, [...off]);
    const c = SB.current; if (c) run(c);
  });
}

document.addEventListener('sb:case', e => run(e.detail));
document.addEventListener('sb:case-open', e => run(e.detail));
document.addEventListener('sb:case-complete', e => { if (e.detail) update(e.detail); });
document.addEventListener('sb:mode', () => render(SB.current));
['sb:lang', 'sb:lang-ready'].forEach(ev => document.addEventListener(ev, () => { if (SB.current) contribute(SB.current); })); // the date is written in the page's language

window.ScamBunkerFeeds = { run, check, load, lists: ALL };
})();
