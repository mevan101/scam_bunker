// The phishing-list copy published with the website (scripts/fetch-lists.js). Invented lists, no network.
const assert = require('node:assert'), fs = require('node:fs'), os = require('node:os'), path = require('node:path'), zlib = require('node:zlib');
const { fetchLists } = require('../scripts/fetch-lists.js');
const K = require('../public/shared/feeds-core.js');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-lists-'));
const good = async id => ({ gz: zlib.gzipSync('fake-bank-login.example'), count: 60000, fetchedAt: 1760000000000, stale: false, id });
const request = async () => ({ status: 200, buffer: Buffer.from('MIT License') });
const quiet = () => {};
(async () => {
  // Only lists we may redistribute are copied, with their licence, and each one names where the licence is.
  for (const l of K.LISTS.filter(x => x.hosted)) { assert.strictEqual(l.license, 'MIT'); assert.match(l.licenseUrl, /^https:/); assert.ok(!l.cors); }
  let out = path.join(root, 'a');
  assert.deepStrictEqual(await fetchLists({ out, strict: true, getList: good, request, log: quiet }), []);
  assert.deepStrictEqual(fs.readdirSync(path.join(out, 'lists')).sort(), ['phishingdb.LICENSE.txt', 'phishingdb.json', 'phishingdb.txt.gz']);
  const meta = JSON.parse(fs.readFileSync(path.join(out, 'lists', 'phishingdb.json'), 'utf8'));
  assert.strictEqual(meta.v, K.FORMAT); assert.strictEqual(meta.fetchedAt, 1760000000000);
  assert.ok(K.matchHost(K.buildIndex(zlib.gunzipSync(fs.readFileSync(path.join(out, 'lists', 'phishingdb.txt.gz'))).toString()), 'https://fake-bank-login.example/x').listed);
  // A list that has moved, shrunk to almost nothing or is only an old copy counts as failed.
  for (const bad of [async () => { throw new Error('HTTP 404'); }, async id => ({ ...(await good(id)), count: 3 }), async id => ({ ...(await good(id)), stale: true })]) {
    out = path.join(root, 'b' + Math.random());
    assert.ok((await fetchLists({ out, strict: true, getList: bad, request, log: quiet })).includes('phishingdb'));
    assert.ok(!fs.existsSync(path.join(out, 'lists')));
  }
  // A normal deploy keeps the copy that is already on the site, with its real date.
  out = path.join(root, 'c');
  const live = async url => ({ status: 200, buffer: Buffer.from(url.endsWith('.json') ? JSON.stringify({ v: K.FORMAT, fetchedAt: 5 }) : 'x') });
  assert.deepStrictEqual(await fetchLists({ out, site: 'https://site.example/', getList: async () => { throw new Error('down'); }, request: live, log: quiet }), ['phishingdb']);
  assert.strictEqual(JSON.parse(fs.readFileSync(path.join(out, 'lists', 'phishingdb.json'), 'utf8')).fetchedAt, 5);
  fs.rmSync(root, { recursive: true, force: true });
  console.log('✓ published phishing lists');
})().catch(e => { console.error(e); process.exit(1); });
