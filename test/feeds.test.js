// Zero-dependency tests for the community phishing lists (public/shared/feeds-core.js, server/feeds.js).
// Every domain is invented (.example / .test); no network access.
'use strict';
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path'), zlib = require('zlib');
const K = require('../public/shared/feeds-core.js');
const S = require('../server/feeds.js');

const results = [];
async function t(name, fn) { try { await fn(); results.push(['✓', name]); } catch (e) { results.push(['✗', name, e]); } }

const DB_TXT = '# comment\nfake-bank-login.example\nWALLET-CLAIM.test.\nnot a domain\nsites.google.com\n\nlogin.office.com\n';
const OP_TXT = 'https://parcel-fee.example/pay/now\nhttp://docs.google.com/forms/d/e/abc123/viewform\nhttps://bare-host.test/\n';
const MM_JSON = JSON.stringify({ version: 2, tolerance: 1, fuzzylist: ['metamask.io'], whitelist: ['good-swap.example'], blacklist: ['drainer-airdrop.test', 'good-swap.example', 'bad.good-swap.example'] });
const idx = (id, raw) => K.buildIndex(K.serialize(K.parseList(id, raw)));

(async () => {
  await t('hostnames are normalised and validated', () => {
    assert.strictEqual(K.normHost('HTTPS://Fake-Bank-Login.Example:8443/x?y'), 'fake-bank-login.example');
    assert.strictEqual(K.normHost('*.wallet-claim.test.'), 'wallet-claim.test');
    assert.strictEqual(K.normHost('not a domain'), null);
    assert.strictEqual(K.normHost('localhost'), null);
    assert.strictEqual(K.normHost('https://fake-bank-login.example/track?' + 'x'.repeat(600)), 'fake-bank-login.example');
    assert.strictEqual(K.urlKey('https://Parcel-Fee.example/Pay/now/?q=1#x'), 'parcel-fee.example/pay/now');
  });

  await t('Phishing.Database list: hosts and parents match, comments and junk are skipped', () => {
    const i = idx('phishingdb', DB_TXT);
    assert.strictEqual(i.count, 4);
    assert.deepStrictEqual(K.matchHost(i, 'https://fake-bank-login.example/secure'), { host: 'fake-bank-login.example', listed: true, matched: 'fake-bank-login.example', via: 'host', level: 'domain' });
    const sub = K.matchHost(i, 'http://secure.wallet-claim.test/x');
    assert.ok(sub.listed && sub.matched === 'wallet-claim.test');
    assert.strictEqual(K.matchHost(i, 'https://wallet-claim.test.other.example/').listed, false, 'suffix of another name is not a match');
    assert.strictEqual(K.matchHost(i, 'https://honest-bakery.example/').listed, false);
    assert.strictEqual(K.matchHost(i, 'https://example/'), null, 'bare TLD is not a host');
  });

  await t('shared hosting and big platforms are never flagged by name alone', () => {
    const i = idx('phishingdb', DB_TXT);
    const g = K.matchHost(i, 'https://sites.google.com/view/anything');
    assert.ok(!g.listed && g.shared);
    const o = K.matchHost(i, 'https://login.office.com/');
    assert.ok(!o.listed && o.shared);
  });

  await t('OpenPhish URLs: a listed page flags only that page (page level); host-only entries are domain level', () => {
    const p = K.parseList('openphish', OP_TXT);
    assert.ok(!p.hosts.includes('parcel-fee.example') && p.pages.includes('parcel-fee.example'), 'a URL entry does not list its whole domain');
    const i = idx('openphish', OP_TXT);
    const page = K.matchHost(i, 'https://parcel-fee.example/pay/now/?id=7#x');
    assert.ok(page.listed && page.via === 'url' && page.level === 'page' && page.matched === 'parcel-fee.example/pay/now');
    for (const u of ['https://parcel-fee.example/other', 'https://parcel-fee.example/pay/now/step2', 'https://parcel-fee.example/', 'https://shop.parcel-fee.example/pay/now']) {
      const m = K.matchHost(i, u);
      assert.ok(!m.listed && m.otherPage, u + ' is not flagged, only noted');
    }
    assert.strictEqual(K.matchHost(i, 'https://bare-host.test/a').level, 'domain');
    const both = idx('openphish', 'https://bare-host.test/\nhttps://bare-host.test/login\n');
    const m = K.matchHost(both, 'https://bare-host.test/login');
    assert.ok(m.listed && m.level === 'domain' && m.matched === 'bare-host.test', 'a listed domain is not hidden by a page entry on it');
    const form = K.matchHost(i, 'https://docs.google.com/forms/d/e/abc123/viewform');
    assert.ok(form.listed && form.via === 'url');
    const otherForm = K.matchHost(i, 'https://docs.google.com/forms/d/e/zzz/viewform');
    assert.ok(!otherForm.listed && !otherForm.otherPage, 'another form on the same host is not flagged');
    assert.ok(K.matchHost(i, 'https://bare-host.test/a').listed);
  });

  await t('MetaMask config: blacklist matches, whitelist wins', () => {
    const i = idx('metamask', MM_JSON);
    assert.ok(K.matchHost(i, 'https://drainer-airdrop.test/claim').listed);
    const ok = K.matchHost(i, 'https://bad.good-swap.example/');
    assert.ok(!ok.listed && ok.allowed);
    assert.throws(() => K.parseList('metamask', '{"nope":1}'), /Unexpected list format/);
    assert.throws(() => K.parseList('phishingdb', '# only comments\n'), /empty/);
  });

  await t('compact text form round-trips', () => {
    const p = K.parseList('openphish', OP_TXT), i = K.buildIndex(K.serialize(p));
    assert.deepStrictEqual([...i.hosts].sort(), [...p.hosts].sort());
    assert.deepStrictEqual([...i.urls].sort(), [...p.urls].sort());
  });

  await t('case links: case URL plus detected links, http(s) only, de-duplicated', () => {
    const c = { url: 'https://fake-bank-login.example/a', heuristics: { links: [{ url: 'https://fake-bank-login.example/a/' }, { host: 'wallet-claim.test' }, { url: 'javascript:alert(1)' }, 'ftp://x.example/'] } };
    assert.deepStrictEqual(Array.from(K.caseLinks(c)), ['https://fake-bank-login.example/a', 'http://wallet-claim.test']);
    assert.strictEqual(K.caseLinks({}).length, 0);
    const many = Array.from({ length: 16 }, (_, i) => `https://link-${i}.example/`);
    assert.ok(K.caseLinks({ heuristics: { links: many.slice(0, 15).map(url => ({ url })), entities: { urls: many } } }).includes('https://link-15.example/'));
  });

  await t('evidence is graded C2 with list name and date; Simple wording is plain', () => {
    const at = Date.UTC(2026, 10, 30, 9);
    const hits = [{ host: 'fake-bank-login.example', matched: 'fake-bank-login.example', list: { name: 'Phishing.Database', fetchedAt: at, stale: false } },
      { host: 'fake-bank-login.example', matched: 'fake-bank-login.example', list: { name: 'OpenPhish', fetchedAt: at, stale: true } }];
    const o = K.observation('fake-bank-login.example', hits);
    assert.strictEqual(o.grade, 'C2'); assert.strictEqual(o.weight, 'strong'); assert.ok(o.feeds);
    assert.match(o.fact, /Phishing\.Database, list of 2026-11-30; OpenPhish, list of 2026-11-30 \(stale copy\)/);
    const r = K.plainReason('fake-bank-login.example', hits);
    assert.match(r.text, /^This website is on a public list of known phishing sites \(Phishing\.Database and OpenPhish, list from 30 November 2026, an older copy/);
    assert.doesNotMatch(r.text, /C2|Admiralty|domain/);
    assert.strictEqual(o.level, 'domain'); assert.match(o.inference, /domain-level/);
  });

  await t('saved indicators: a page-only hit drops its domain, www-insensitively, and is restored when the list is off', () => {
    const ind = [{ key: 'domain:parcel-fee.example' }, { key: 'wallet:0xabc' }];
    const page = { host: 'parcel-fee.example', level: 'page' };
    const s1 = K.savedIndicators({}, ind, [page], true);
    assert.deepStrictEqual(s1.indicators.map(i => i.key), ['wallet:0xabc']);
    assert.strictEqual(s1.feedsIndicators, ind);
    // Reopened case: only the filtered indicators are loaded back, then the list is turned off.
    const row = { indicators: s1.indicators, feedsIndicators: s1.feedsIndicators };
    const s2 = K.savedIndicators(row, s1.indicators, [], false);
    assert.deepStrictEqual(s2.indicators.map(i => i.key), ['domain:parcel-fee.example', 'wallet:0xabc']);
    assert.strictEqual(s2.feedsIndicators, undefined);
    // Still open with the filtered copy in memory, the list is turned back on: the saved full list is the base.
    const row2 = { indicators: s2.indicators };
    const s3 = K.savedIndicators(row2, s1.indicators, [page], true);
    assert.deepStrictEqual(s3.feedsIndicators.map(i => i.key), ['domain:parcel-fee.example', 'wallet:0xabc']);
    assert.deepStrictEqual(K.savedIndicators({ indicators: s3.indicators, feedsIndicators: s3.feedsIndicators }, s1.indicators, [], false).indicators.length, 2);
    const www = K.savedIndicators({}, ind, [{ host: 'www.parcel-fee.example', level: 'page' }, { host: 'parcel-fee.example', level: 'domain' }], true);
    assert.ok(www.indicators.some(i => i.key === 'domain:parcel-fee.example'), 'a domain hit on the bare host keeps the indicator');
    assert.strictEqual(K.savedIndicators({}, ind, [page], false).indicators.length, 2, 'kept when feeds did not raise the verdict');
    const wwwOnly = K.savedIndicators({}, [{ type: 'domain', key: 'domain:parcel-fee.example', label: 'parcel-fee.example' }], [{ host: 'parcel-fee.example', level: 'page' }, { host: 'www.parcel-fee.example', level: 'domain' }], true);
    assert.strictEqual(wwwOnly.indicators.length, 0, 'a www-only listing does not cover a page-only hit on the bare domain');
    const sub = K.savedIndicators({}, [{ type: 'domain', key: 'domain:login.parcel-fee.example' }, { type: 'domain', key: 'domain:parcel-fee.example' }],
      [{ host: 'parcel-fee.example', level: 'domain' }, { host: 'login.parcel-fee.example', level: 'page' }], true);
    assert.deepStrictEqual(sub.indicators.map(i => i.key), ['domain:parcel-fee.example'], 'a parent listing does not cover a page-only hit on a subdomain');
  });

  await t('page-level and domain-level listings are graded and worded separately', () => {
    const at = Date.UTC(2026, 10, 30, 9);
    const hits = [{ host: 'parcel-fee.example', matched: 'parcel-fee.example/pay/now', via: 'url', level: 'page', list: { name: 'OpenPhish', fetchedAt: at, stale: false } }];
    const o = K.observation('parcel-fee.example', hits, 'page');
    assert.strictEqual(o.grade, 'C2'); assert.strictEqual(o.level, 'page');
    assert.match(o.fact, /^This exact page \(parcel-fee\.example\/pay\/now\) is on a community phishing list: OpenPhish, list of 2026-11-30/);
    assert.match(o.inference, /page-level.*nothing about other pages on parcel-fee\.example/);
    const r = K.plainReason('parcel-fee.example', hits, 'page');
    assert.strictEqual(r.quote, 'parcel-fee.example/pay/now');
    assert.match(r.text, /^This page is on a public list of known phishing pages \(OpenPhish, list from 30 November 2026\).*Only this page is listed, not the rest of parcel-fee\.example\.$/);
    const two = K.plainReason('parcel-fee.example', [...hits, { ...hits[0], matched: 'parcel-fee.example/pay/later' }], 'page');
    assert.match(two.text, /^2 pages on parcel-fee\.example are on a public list of known phishing pages \(parcel-fee\.example\/pay\/now, parcel-fee\.example\/pay\/later; OpenPhish, list from 30 November 2026\)\..*Only those pages are listed/);
  });

  await t('freshness: refresh at most once a day', () => {
    const now = Date.now();
    assert.ok(K.fresh(now - 23 * 3600e3, now));
    assert.ok(!K.fresh(now - 25 * 3600e3, now));
    assert.ok(!K.fresh(0, now));
  });

  // ---------- server ----------
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-feeds-'));
  const calls = [];
  let fail = false;
  const fake = async (url, opts) => {
    calls.push({ url, opts });
    if (fail) throw new Error('offline');
    const l = K.LISTS.find(x => x.url === url);
    return { status: 200, buffer: Buffer.from(l.id === 'metamask' ? MM_JSON : l.id === 'openphish' ? OP_TXT : DB_TXT) };
  };
  const fakeRes = () => { const r = { head: null, body: null, writeHead(c, h) { r.code = c; r.head = h; }, end(b) { r.body = b; } }; return r; };

  await t('server: downloads through the guarded request with decompression and a size cap', async () => {
    S._set({ request: fake, cacheDir: dir });
    const res = fakeRes();
    await S.routes['/api/feeds/list']({ id: 'phishingdb' }, res);
    assert.strictEqual(calls.length, 1);
    assert.strictEqual(calls[0].url, K.byId('phishingdb').url);
    assert.ok(calls[0].opts.decompress && calls[0].opts.maxBytes > 0 && calls[0].opts.timeoutMs > 0);
    assert.strictEqual(res.code, 200);
    assert.strictEqual(res.head['Content-Encoding'], 'gzip');
    assert.strictEqual(res.head['X-Feed-Stale'], '0');
    assert.strictEqual(res.head['X-Feed-Count'], '4');
    const i = K.buildIndex(zlib.gunzipSync(res.body).toString());
    assert.ok(i.hosts.has('fake-bank-login.example'));
  });

  await t('server: second request within a day is served from cache (memory, then disk)', async () => {
    await S.routes['/api/feeds/list']({ id: 'phishingdb' }, fakeRes());
    assert.strictEqual(calls.length, 1);
    S._set({ request: fake, cacheDir: dir }); // new process: memory empty, disk cache kept
    const res = fakeRes();
    await S.routes['/api/feeds/list']({ id: 'phishingdb' }, res);
    assert.strictEqual(calls.length, 1);
    assert.ok(fs.existsSync(path.join(dir, `phishingdb.v${K.FORMAT}.txt.gz`)));
    assert.strictEqual(res.head['X-Feed-Stale'], '0');
  });

  await t('server: a day-old copy is refreshed; if that fails the old copy is served marked stale', async () => {
    const meta = path.join(dir, `phishingdb.v${K.FORMAT}.json`);
    const m = JSON.parse(fs.readFileSync(meta, 'utf8')); m.fetchedAt -= 2 * 864e5; fs.writeFileSync(meta, JSON.stringify(m));
    S._set({ request: fake, cacheDir: dir }); fail = true;
    const res = fakeRes();
    await S.routes['/api/feeds/list']({ id: 'phishingdb' }, res);
    assert.strictEqual(calls.length, 2);
    assert.strictEqual(res.head['X-Feed-Stale'], '1');
    assert.strictEqual(res.head['X-Feed-Fetched-At'], String(m.fetchedAt));
    await S.routes['/api/feeds/list']({ id: 'phishingdb' }, fakeRes());
    assert.strictEqual(calls.length, 2, 'no retry storm after a failure');
  });

  await t('server: unknown list and no copy at all give clear errors', async () => {
    await assert.rejects(S.routes['/api/feeds/list']({ id: 'https://evil.example/' }, fakeRes()), e => e.status === 400);
    await assert.rejects(S.routes['/api/feeds/list']({ id: 'openphish' }, fakeRes()), e => e.status === 504 && /OpenPhish/.test(e.message));
    fail = false;
  });

  await t('server: OpenPhish and MetaMask parse to the shared compact form', async () => {
    S._set({ request: fake, cacheDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sb-feeds-')) });
    for (const id of ['openphish', 'metamask']) {
      const res = fakeRes();
      await S.routes['/api/feeds/list']({ id }, res);
      const i = K.buildIndex(zlib.gunzipSync(res.body).toString());
      assert.ok(i.count > 0, id);
    }
  });

  await t('the browser module sends only the list id, never case URLs', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'feeds.js'), 'utf8');
    assert.match(src, /JSON\.stringify\(\{ id: l\.id \}\)/);
    assert.doesNotMatch(src, /\?url=|encodeURIComponent\(/);
    assert.doesNotMatch(fs.readFileSync(path.join(__dirname, '..', 'server', 'feeds.js'), 'utf8'), /\bfetch\(/);
  });

  fs.rmSync(dir, { recursive: true, force: true });
  for (const [mark, name, e] of results) console.log(`${mark} ${name}${e ? '\n   ' + (e.stack || e) : ''}`);
  const bad = results.filter(r => r[0] === '✗').length;
  console.log(`\n${results.length - bad}/${results.length} feeds tests passed`);
  process.exit(bad ? 1 : 0);
})();
