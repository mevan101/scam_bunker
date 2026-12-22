// Community phishing-domain lists: list definitions, parsers and the local matcher. Shared by public/feeds.js (browser) and
// server/feeds.js (local app), so both modes give the same answer. Whole lists are downloaded and matched on the user's
// device; the user's links are never sent to a lookup service. Nothing from these lists is committed to main.
// Licences (checked 2026-11-30, see docs/LANDSCAPE.md 1.3 and 5):
//  - Phishing.Database: MIT.
//  - OpenPhish community feed: personal, non-commercial use only (openphish.com/terms.html); fetched by each user at
//    runtime, never redistributed, always credited.
//  - MetaMask eth-phishing-detect: "Don't Be A Dick" Public Licence v1.2 (use freely, credit the source, do not rename or
//    sell the unmodified work). Fetched at runtime and credited; never vendored.
// No dependencies; UMD-style export.
(function (root) {
'use strict';
const DAY = 864e5;
const FORMAT = 2; // version of the compact list text; bump to discard old caches
// cors: true = the list's server sends Access-Control-Allow-Origin, checked from a browser on an https origin
// (2026-11-30), so the static site (GitHub Pages) can download it directly.
// hosted: true = no such header (Phishing.Database moved to its own server in 2026), but the licence allows copies, so the
// Pages build publishes one in lists/ (scripts/fetch-lists.js, refreshed twice a day). A list with neither is local-app only.
const LISTS = [
  { id: 'phishingdb', name: 'Phishing.Database', what: 'active phishing domains', format: 'domains',
    url: 'https://phish.co.za/latest/phishing-domains-ACTIVE.txt', minEntries: 50000,
    home: 'https://github.com/Phishing-Database/Phishing.Database', license: 'MIT', hosted: true, size: '≈4 MB download',
    licenseUrl: 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/LICENSE' },
  { id: 'openphish', name: 'OpenPhish', what: 'community phishing feed', format: 'urls',
    url: 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt',
    home: 'https://openphish.com/', terms: 'https://openphish.com/terms.html', license: 'personal, non-commercial use only', cors: true, size: '≈20 KB',
    credit: 'Phishing data from the OpenPhish Community Feed (openphish.com), for personal, non-commercial use. Turn it off if you use Scam Bunker for an organisation’s work.' },
  { id: 'metamask', name: 'MetaMask eth-phishing-detect', what: 'crypto phishing domains', format: 'metamask',
    url: 'https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json',
    home: 'https://github.com/MetaMask/eth-phishing-detect', license: 'DBAD Public Licence v1.2', cors: true, size: '≈1 MB download' },
];
const byId = id => LISTS.find(l => l.id === id) || null;

// ---------- hostnames ----------
const HOST_RE = /^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]{1,59}|[a-z]{2,63})$/;
function normHost(s) {
  let h = String(s || '').trim().toLowerCase();
  if (!h || h.length > 8192) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(h)) { try { h = new URL(h).hostname; } catch { return null; } }
  if (h.length > 300) return null;
  h = h.replace(/^\*\./, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');
  try { if (/[^\x00-\x7f]/.test(h)) h = new URL('http://' + h).hostname; } catch { return null; }
  return HOST_RE.test(h) ? h : null;
}
// "host/path" without scheme, query, fragment or trailing slash: how OpenPhish URLs are compared.
function urlKey(u) {
  try {
    const x = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : 'http://' + u);
    if (!/^https?:$/.test(x.protocol)) return null;
    const h = normHost(x.hostname); if (!h) return null;
    return h + x.pathname.replace(/\/+$/, '').toLowerCase();
  } catch { return null; }
}

// Hosts where anyone can publish pages under the same name (documents, forms, file shares, path-style storage,
// shorteners). The lists sometimes name these hosts because one page on them was phishing; flagging every link to
// them would be a false alarm, so a name-only match here is reported as "shared host" and only an exact URL match counts.
const SHARED_HOSTS = new Set(['docs.google.com', 'sites.google.com', 'drive.google.com', 'forms.gle', 'plus.google.com', 'appengine.google.com',
  'script.google.com', 'translate.google.com', 'storage.googleapis.com', 'firebasestorage.googleapis.com', 'storage.cloud.google.com',
  'github.com', 'gist.github.com', 'raw.githubusercontent.com', 'gitlab.com', 'bitbucket.org', 'dropbox.com', 'www.dropbox.com',
  'dl.dropboxusercontent.com', 'onedrive.live.com', '1drv.ms', 'forms.office.com', 'sway.office.com', 'forms.microsoft.com', 'bit.ly', 't.co', 'tinyurl.com',
  'is.gd', 'cutt.ly', 'rebrand.ly', 'linktr.ee', 'go.onelink.me', 'app.link', 'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com', 'gateway.pinata.cloud',
  'web.archive.org', 'telegra.ph', 't.me', 'wa.me', 'notion.so', 'medium.com', 'form.jotform.com', 'jotform.com', 'canva.com', 'www.canva.com',
  'padlet.com', 'wetransfer.com', 'we.tl', 'mediafire.com', 'www.mediafire.com', 'archive.org', 'pastebin.com']);
const SHARED_PATTERNS = [/^s3([.-][a-z0-9-]+)*\.amazonaws\.com$/, /^objectstorage\.[a-z0-9-]+\.oraclecloud\.com$/];
// Large platforms whose own domains are not phishing sites even if a list names one of their hosts (lists contain mistakes).
const PLATFORMS = ['google.com', 'googleapis.com', 'youtube.com', 'microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'outlook.com',
  'sharepoint.com', 'apple.com', 'icloud.com', 'amazon.com', 'facebook.com', 'fb.com', 'instagram.com', 'whatsapp.com', 'messenger.com', 'linkedin.com',
  'twitter.com', 'x.com', 'paypal.com', 'github.com', 'githubusercontent.com', 'dropbox.com', 'wikipedia.org', 'yahoo.com', 'cloudflare.com'];
const under = (h, d) => h === d || h.endsWith('.' + d);
const isShared = h => SHARED_HOSTS.has(h) || SHARED_PATTERNS.some(r => r.test(h)) || PLATFORMS.some(d => under(h, d));

// ---------- parsing ----------
// Every list is normalised to the same compact text: one host per line, "u host/path" for URL entries, "a host" for
// allow-list entries. That text is what the server sends and what the browser caches (gzip).
function parseList(id, raw) {
  const l = byId(id); if (!l) throw new Error('Unknown list');
  const hosts = new Set(), urls = new Set(), allow = new Set(), pages = new Set();
  if (l.format === 'metamask') {
    let j; try { j = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch { throw new Error('Unexpected list format'); }
    if (!j || !Array.isArray(j.blacklist)) throw new Error('Unexpected list format');
    for (const d of j.blacklist) { const h = normHost(d); if (h) hosts.add(h); }
    for (const d of j.whitelist || []) { const h = normHost(d); if (h) allow.add(h); }
  } else {
    if (typeof raw !== 'string') throw new Error('Unexpected list format');
    for (let line of raw.split(/\r?\n/)) {
      line = line.trim(); if (!line || line[0] === '#' || line[0] === '!') continue;
      // A URL entry lists that page only: its host is kept separately ("p host") so other pages on it are not flagged.
      if (l.format === 'urls') { const k = urlKey(line); if (k) { const h = k.split('/')[0]; if (k === h) hosts.add(h); else { urls.add(k); pages.add(h); } } }
      else { const h = normHost(line); if (h) hosts.add(h); }
    }
  }
  if (!hosts.size && !urls.size) throw new Error('The list was empty');
  return { hosts: [...hosts], urls: [...urls], allow: [...allow], pages: [...pages] };
}
const serialize = p => [...p.hosts, ...p.urls.map(u => 'u ' + u), ...p.allow.map(a => 'a ' + a), ...(p.pages || []).map(h => 'p ' + h)].join('\n');
function buildIndex(text) {
  const hosts = new Set(), urls = new Set(), allow = new Set(), pages = new Set();
  for (const line of String(text || '').split('\n')) {
    if (!line) continue;
    if (line.startsWith('u ')) urls.add(line.slice(2)); else if (line.startsWith('a ')) allow.add(line.slice(2));
    else if (line.startsWith('p ')) pages.add(line.slice(2)); else hosts.add(line);
  }
  return { hosts, urls, allow, pages, count: hosts.size + urls.size };
}

// ---------- matching ----------
// The exact host, then each parent (login.evil.example → evil.example), never the bare TLD. Entries are kept as listed,
// not reduced to registrable domains, so one bad page on a shared hosting service does not flag every site on it.
function parents(h) { const p = h.split('.'), out = []; for (let i = 0; i < p.length - 1; i++) out.push(p.slice(i).join('.')); return out; }
function matchHost(index, url) {
  const host = normHost(url); if (!host) return null;
  const ps = parents(host);
  if (ps.some(p => index.allow.has(p))) return { host, listed: false, allowed: true };
  // Page-level: only this exact page (query, fragment and trailing slash ignored). Domain-level: the host or a parent.
  // A domain listing wins over a page listing on the same list: it is the wider claim and covers the page.
  const m = ps.find(p => index.hosts.has(p)), sharedM = m && (isShared(host) || isShared(m));
  if (m && !sharedM) return { host, listed: true, matched: m, via: 'host', level: 'domain' };
  const key = urlKey(url);
  if (key && key !== host && index.urls.has(key)) return { host, listed: true, matched: key, via: 'url', level: 'page' };
  if (m) return { host, listed: false, shared: true, matched: m };
  const pg = ps.find(p => index.pages && index.pages.has(p));
  if (pg && !isShared(host) && !isShared(pg)) return { host, listed: false, otherPage: true, matched: pg };
  return { host, listed: false };
}

// Links in a case: the case URL plus every link the rules engine found or extracted (http(s) only), at most 50 distinct URLs.
function caseLinks(c) {
  const H = (c && c.heuristics) || {};
  const raw = [c && c.url, ...(H.links || []).map(l => (l && (l.url || l.host)) || l), ...((H.entities && H.entities.urls) || [])].filter(x => typeof x === 'string' && x);
  const out = [], seen = new Set();
  for (const u of raw) {
    const full = /^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : 'http://' + u;
    if (!/^https?:\/\//i.test(full) || !normHost(full)) continue;
    const k = urlKey(full) || full; if (seen.has(k)) continue; seen.add(k); out.push(full);
    if (out.length >= 50) break;
  }
  return out;
}

// ---------- wording ----------
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const plainDate = ms => { const d = new Date(ms); return isNaN(d) ? 'an unknown date' : `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
const isoDate = ms => new Date(ms).toISOString().slice(0, 10);
const fresh = (t, now = Date.now()) => !!t && now - t < DAY;
const listWords = a => a.length < 2 ? a.join('') : `${a.slice(0, -1).join(', ')} and ${a[a.length - 1]}`;
// hits: [{ host, matched, list: { name, fetchedAt, stale } }] for one host at one level ('domain' or 'page').
function plainReason(host, hits, level = 'domain') {
  const names = [...new Set(hits.map(x => x.list.name))];
  const oldest = Math.min(...hits.map(x => x.list.fetchedAt)), stale = hits.some(x => x.list.stale);
  const src = `${listWords(names)}, list from ${plainDate(oldest)}${stale ? ', an older copy because we couldn’t get a newer one' : ''}`;
  const pages = [...new Set(hits.map(x => x.matched || host))];
  // `key` and `vars` give Simple mode the sentence in the visitor's language; `date` is put in words by public/feeds.js.
  const say = name => ({ key: `feeds.${name}${stale ? '.old' : ''}`, vars: { names: names.join(', '), date: plainDate(oldest), host }, listDate: oldest });
  return level === 'page'
    ? { weight: 'strong', quote: pages[0], source: 'phishing-lists', level, ...say(pages.length > 1 ? 'pages' : 'page'),
      text: pages.length > 1
        ? `${pages.length} pages on ${host} are on a public list of known phishing pages (${pages.join(', ')}; ${src}). Don’t open them or type anything into them. Only those pages are listed, not the rest of ${host}.`
        : `This page is on a public list of known phishing pages (${src}). Don’t open it or type anything into it. Only this page is listed, not the rest of ${host}.` }
    : { weight: 'strong', quote: host, source: 'phishing-lists', level, ...say('site'),
      text: `This website is on a public list of known phishing sites (${src}). Don’t open it or type anything into it.` };
}
// Repeat-offender indicators to save for a case: a page-only listing that raised the verdict must not make its
// whole domain an indicator. The unfiltered list is kept in feedsIndicators so turning the list off restores it.
function savedIndicators(row, current, hits, raised) {
  const base = row.feedsIndicators || row.indicators || current || [], bare = h => h.replace(/^www\./, '');
  // A domain hit covers a page-only hit only on the same host or its www alias: a listing of example.test covers
  // www.example.test, but not pages on example.test from a www-only listing, nor subdomains (a list can allow-list them).
  const dom = new Set((hits || []).filter(h => h.level !== 'page').map(h => h.host));
  const drop = new Set(raised ? (hits || []).filter(h => h.level === 'page' && !dom.has(h.host) && !dom.has(bare(h.host))).map(h => 'domain:' + bare(h.host)) : []);
  const indicators = base.filter(i => !drop.has(i.key));
  return { indicators, feedsIndicators: indicators.length === base.length ? undefined : base };
}
// Domain-level and page-level listings are separate claims and are graded separately: C2 (fairly reliable source,
// probably true) for what the list names, and nothing about the rest of a website when only one page is listed.
function observation(host, hits, level = 'domain') {
  const when = x => `${x.list.name}, list of ${isoDate(x.list.fetchedAt)}${x.list.stale ? ' (stale copy)' : ''}`;
  if (level === 'page') {
    const pages = [...new Set(hits.map(x => x.matched))];
    return { fact: `This exact page (${pages.join(', ')}) is on ${hits.length > 1 ? 'these community phishing lists' : 'a community phishing list'}: ${hits.map(when).join('; ')}`,
      inference: `Community-sourced page-level listing (Admiralty C2: fairly reliable source, probably true). A strong lead that this page is phishing. It says nothing about other pages on ${host}.`,
      weight: 'strong', grade: 'C2', source: 'community phishing lists', feeds: true, level };
  }
  const parts = hits.map(x => `${x.list.name}${x.matched && x.matched !== host ? ` (as ${x.matched})` : ''}, list of ${isoDate(x.list.fetchedAt)}${x.list.stale ? ' (stale copy)' : ''}`);
  return { fact: `${host} is on ${hits.length > 1 ? 'these community phishing lists' : 'a community phishing list'}: ${parts.join('; ')}`,
    inference: 'Community-sourced domain-level listing (Admiralty C2: fairly reliable source, probably true). A strong lead that this site has been used for phishing; lists contain mistakes and old entries, and a domain can change hands.',
    weight: 'strong', grade: 'C2', source: 'community phishing lists', feeds: true, level };
}

const api = { DAY, FORMAT, LISTS, savedIndicators, byId, normHost, urlKey, isShared, SHARED_HOSTS, PLATFORMS, parseList, serialize, buildIndex, parents, matchHost, caseLinks, plainDate, isoDate, fresh, plainReason, observation };
if (typeof module === 'object' && module.exports) module.exports = api;
else root.ScamBunkerFeedsCore = api;
})(typeof window !== 'undefined' ? window : globalThis);
