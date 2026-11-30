'use strict';
// Community phishing lists for the local app (public/feeds.js asks for a whole list; the user's links never reach the
// server or any third party). List definitions and parsing live in public/shared/feeds-core.js. Every download goes
// through guardedRequest (address checked at connect time on every redirect hop, size cap, timeout). Lists are kept in
// memory and in a gzip file cache outside the repo, refreshed at most once a day; if a refresh fails the older copy is
// served and marked stale. Nothing is redistributed: each user's app downloads the lists itself.
const fs = require('fs'), os = require('os'), path = require('path'), zlib = require('zlib');
const { guardedRequest, httpError } = require('./net-guard');
const core = require('../public/shared/feeds-core');

const UA = 'ScamBunker/0.1 (+https://github.com/mevan101/scam_bunker)';
const RETRY_MS = 10 * 60e3;
const CACHE_DIR = process.env.SB_FEEDS_CACHE || path.join(os.homedir(), '.cache', 'scam-bunker', 'feeds');

let request = guardedRequest; // swapped in tests
let cacheDir = CACHE_DIR;
const lists = new Map(), loading = new Map(), failedAt = new Map();
function _set({ request: r, cacheDir: d } = {}) { request = r || guardedRequest; cacheDir = d || CACHE_DIR; lists.clear(); loading.clear(); failedAt.clear(); }

function readDisk(id) {
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(cacheDir, `${id}.v${core.FORMAT}.json`), 'utf8'));
    const gz = fs.readFileSync(path.join(cacheDir, `${id}.v${core.FORMAT}.txt.gz`));
    return meta && meta.fetchedAt ? { fetchedAt: meta.fetchedAt, count: meta.count, gz } : null;
  } catch { return null; }
}
function writeDisk(id, e) {
  try {
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(path.join(cacheDir, `${id}.v${core.FORMAT}.txt.gz`), e.gz);
    fs.writeFileSync(path.join(cacheDir, `${id}.v${core.FORMAT}.json`), JSON.stringify({ fetchedAt: e.fetchedAt, count: e.count }));
  } catch { }
}

async function fetchList(l) {
  const r = await request(l.url, { headers: { 'user-agent': UA, accept: 'text/plain, application/json' }, decompress: true, timeoutMs: 90000, maxBytes: 80 * 1024 * 1024 });
  if (r.status < 200 || r.status >= 300) throw httpError(502, `${l.name} returned HTTP ${r.status}`, 'upstream');
  const text = core.serialize(core.parseList(l.id, r.buffer.toString('utf8')));
  return { fetchedAt: Date.now(), count: text ? text.split('\n').filter(x => x && !/^[ap] /.test(x)).length : 0, gz: zlib.gzipSync(text) };
}

async function getList(id) {
  const l = core.byId(id);
  if (!l) throw httpError(400, 'Unknown list', 'bad_input');
  let e = lists.get(id) || readDisk(id);
  if (e) lists.set(id, e);
  if (e && core.fresh(e.fetchedAt)) return { ...e, stale: false };
  if (e && Date.now() - (failedAt.get(id) || 0) < RETRY_MS) return { ...e, stale: true };
  if (!loading.has(id)) loading.set(id, fetchList(l).then(n => { lists.set(id, n); writeDisk(id, n); return n; }).finally(() => loading.delete(id)));
  try { return { ...(await loading.get(id)), stale: false }; }
  catch (err) {
    failedAt.set(id, Date.now());
    if (e) return { ...e, stale: true };
    throw httpError(504, `Could not download ${l.name} right now.`, 'upstream');
  }
}

// Body: { id }. Response: the normalised list (one host per line, see feeds-core.js), gzip-encoded.
async function listRoute(body, res) {
  const e = await getList(String((body && body.id) || ''));
  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Encoding': 'gzip', 'Cache-Control': 'no-store',
    'X-Feed-Fetched-At': String(e.fetchedAt), 'X-Feed-Count': String(e.count || 0), 'X-Feed-Stale': e.stale ? '1' : '0' });
  res.end(e.gz);
}

const routes = { '/api/feeds/list': listRoute };
module.exports = { routes, getList, _set };
