// Benchmark harness: metrics, parsers, adapters and the committed corpora (offline; no downloads).
const assert = require('assert'), fs = require('fs'), path = require('path'), zlib = require('zlib'), os = require('os');
process.env.BENCH_CACHE = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-bench-'));
const { confusion, calibration, evaluate } = require('./bench/metrics.js');
const { invented, parseCsv, unzip, readXlsx, overlapAudit, norm, script } = require('./bench/datasets.js');
const { rules, fromProvider, ensemble } = require('./bench/detectors.js');
const { runDetector, check, worst, markdown, redact } = require('./bench/run.js');
const { stub, fitLogistic, isTrain } = require('./bench/fit-ensemble.js');
const ds = require('./bench/datasets.js');
const { guardedRequest } = require('../server/net-guard.js');

(async () => {
  // Metrics
  const c = confusion([{ label: 1, flagged: true }, { label: 1, flagged: false }, { label: 0, flagged: true }, { label: 0, flagged: false }, { label: 0, flagged: false }]);
  assert.deepStrictEqual([c.tp, c.fn, c.fp, c.tn], [1, 1, 1, 2]);
  assert.strictEqual(c.precision, 0.5); assert.strictEqual(c.recall, 0.5); assert.strictEqual(c.f1, 0.5); assert.strictEqual(c.fpr, 1 / 3);
  const cal = calibration([{ score: 0.05, label: 0 }, { score: 0.95, label: 1 }, { score: 0.95, label: 0 }]);
  assert.strictEqual(cal.bins[0].n, 1); assert.strictEqual(cal.bins[9].n, 2); assert.strictEqual(cal.bins[9].observed, 0.5);
  assert.ok(Math.abs(cal.ece - (1 / 3 * 0.05 + 2 / 3 * 0.45)) < 1e-9);

  // Parsers
  assert.deepStrictEqual(parseCsv('a,b\n"x, ""y""",2\r\n'), [['a', 'b'], ['x, "y"', '2']]);
  const entry = (name, data, method) => { const body = method ? zlib.deflateRawSync(data) : data, n = Buffer.from(name), h = Buffer.alloc(30); h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(method, 8); h.writeUInt32LE(body.length, 18); h.writeUInt16LE(n.length, 26); return { n, h, body, method }; };
  const zip = files => { const parts = [], cd = []; let off = 0; for (const [name, data, m] of files) { const e = entry(name, Buffer.from(data), m); parts.push(e.h, e.n, e.body); const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(m, 10); c.writeUInt32LE(e.body.length, 20); c.writeUInt16LE(e.n.length, 28); c.writeUInt32LE(off, 42); cd.push(c, e.n); off += 30 + e.n.length + e.body.length; } const cdb = Buffer.concat(cd), end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cdb.length, 12); end.writeUInt32LE(off, 16); return Buffer.concat([...parts, cdb, end]); };
  const z = unzip(zip([['a.txt', 'stored', 0], ['b.txt', 'deflated text', 8]]));
  assert.strictEqual(z['a.txt'].toString(), 'stored'); assert.strictEqual(z['b.txt'].toString(), 'deflated text');
  const xlsx = zip([['xl/sharedStrings.xml', '<sst><si><t>label</t></si><si><t>a &amp; b</t></si></sst>', 8], ['xl/worksheets/sheet1.xml', '<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="B2" t="s"><v>1</v></c><c r="C2"><v>7</v></c></row></sheetData>', 8]]);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(readXlsx(xlsx))), [['label'], [null, 'a & b', '7']]);
  assert.strictEqual(norm('  Hello,  WORLD!! '), 'hello world');
  assert.deepStrictEqual([script('আপনার টাকা'), script('apnar taka'), script('', 'http://x.example'), script('bKash: আপনার টাকা এসেছে')], ['bengali', 'latin', 'url-only', 'mixed']);
  assert.deepStrictEqual(overlapAudit({ a: [{ text: 'Hi there', url: '', label: 0 }, { text: 'hi, there!', url: '', label: 1 }], b: [{ text: 'HI THERE', url: '', label: 0 }] }), { withinDuplicates: { a: 1 }, between: { 'a ∩ b': 1 }, labelConflicts: 1 });
  assert.ok(!/\d{3}/.test(redact('call 01712 345678 or mail a.b@example.com')));

  // Committed corpora: every MISSION category in all three languages, a large benign set, no duplicate texts.
  const inv = invented(), cats = new Set(require('./bench/corpus/scams.js').map(g => g.category));
  for (const g of require('./bench/corpus/scams.js')) for (const lang of ['en', 'bn', 'banglish']) assert.ok(g.items.filter(x => x[0] === lang).length >= 2, `${g.category} needs 2+ ${lang} items`);
  assert.ok(cats.size >= 25);
  const benign = inv.filter(x => !x.label);
  assert.ok(benign.length >= 200, `benign set has ${benign.length}`);
  for (const lang of ['en', 'bn', 'banglish']) assert.ok(benign.filter(x => x.lang === lang).length >= 30, `benign ${lang}`);
  assert.ok(inv.filter(x => x.genuine).length >= 40, 'genuine-notification slice');
  assert.deepStrictEqual(overlapAudit({ invented: inv }).withinDuplicates, {});
  assert.strictEqual(new Set(inv.map(x => x.id)).size, inv.length);

  // Rule detector on the committed corpora meets the CI gate.
  const det = rules(), { results, preds } = await runDetector(det, { invented: inv });
  const thresholds = JSON.parse(fs.readFileSync(path.join(__dirname, 'bench/thresholds.json'), 'utf8'));
  const report = { detector: det, skipped: {}, meta: { invented: { committed: true } }, audit: overlapAudit({ invented: inv }), corpora: results, worst: worst(preds, 20) };
  assert.deepStrictEqual(check(report, thresholds), []);
  assert.ok(check({ corpora: { invented: { overall: { f1: 0.1, fpr: 0.5 }, genuine: null } } }, thresholds).length >= 2, 'gate trips');
  assert.ok(check(report, thresholds, { corpora: { invented: { overall: { f1: results.invented.overall.f1 + 0.05, fpr: 0 } } } }).some(f => /dropped/.test(f)), 'regression trips');
  assert.ok(markdown(report).includes('## Genuine notifications'));

  // Public-dataset text never reaches the committed report.
  const pub = { x: [{ id: 'x:1', label: 0, flagged: true, score: 0.9, public: true, text: 'secret real message', reasons: [] }] };
  assert.strictEqual(worst(pub, 5).falsePositives[0].excerpt, null);

  // Provider contract adapter (PRODUCT.md) and the rules-only stub ensemble.
  const provider = fromProvider({ id: 'p', classify: async (text, { lang }) => ({ scam: lang === 'bn' ? 0.9 : 0.1, labels: { phishing: 0.7 }, model: 'm' }) });
  assert.deepStrictEqual([(await provider.predict({ text: 'x', lang: 'bn' })).flagged, (await provider.predict({ text: 'x', lang: 'en' })).flagged], [true, false]);
  const w = JSON.parse(fs.readFileSync(path.join(__dirname, '../public/shared/ensemble-weights.json'), 'utf8'));
  assert.deepStrictEqual(w, stub(), 'public/shared/ensemble-weights.json is the generator output (node test/bench/fit-ensemble.js)');
  const ens = ensemble([det], w);
  for (const it of inv) { const a = det.predict(it), b = await ens.predict(it); assert.strictEqual(b.flagged, a.flagged, it.id); assert.strictEqual(b.strong, a.strong, it.id); }
  const m = fitLogistic([[0], [0.1], [0.9], [1]], [0, 0, 1, 1], { epochs: 500 });
  assert.ok(m.w[0] > 0 && m.b < 0);


  // Downloads: allowlisted https hosts on every hop, through net-guard, SHA-256 pinned, never executed.
  assert.strictEqual(ds._request(), guardedRequest, 'downloads use server/net-guard.js guardedRequest');
  for (const ok of ['https://archive.ics.uci.edu/x.zip', 'https://huggingface.co/d', 'https://cdn-lfs-us-1.hf.co/x', 'https://prod-dcd-datasets-cache-zipfiles.s3.eu-west-1.amazonaws.com/a.zip']) assert.strictEqual(ds.checkHop(ok), ok);
  for (const bad of ['http://archive.ics.uci.edu/x.zip', 'https://evil.example/x', 'https://archive.ics.uci.edu.evil.example/', 'https://user:pw@huggingface.co/', 'https://huggingface.co:8443/', 'https://169.254.169.254/', 'https://hf.co.evil.example/', 'file:///etc/passwd'])
    assert.throws(() => ds.checkHop(bad), /refusing|invalid/, bad);
  const fake = routes => { const seen = []; ds._setRequest(async (url, opts) => { seen.push(url); assert.strictEqual(opts.followRedirects, false); const r = routes[url]; if (!r) throw new Error('unexpected ' + url); return { status: r.status || 200, location: r.location || null, headers: r.headers || {}, buffer: Buffer.from(r.body || '') }; }); return seen; };
  let seen = fake({ 'https://huggingface.co/a': { status: 302, location: 'https://evil.example/steal' } });
  await assert.rejects(ds.get('https://huggingface.co/a'), /refusing to fetch https:\/\/evil\.example/);
  assert.deepStrictEqual(seen, ['https://huggingface.co/a'], 'a redirect to a non-allowlisted host is never contacted (and not retried)');
  seen = fake({ 'https://huggingface.co/a': { status: 301, location: 'http://huggingface.co/a' } });
  await assert.rejects(ds.get('https://huggingface.co/a'), /https only/);
  seen = fake({ 'https://huggingface.co/a': { status: 302, location: '/b' }, 'https://huggingface.co/b': { status: 302, location: 'https://cdn-lfs.hf.co/c' }, 'https://cdn-lfs.hf.co/c': { body: 'data' } });
  assert.strictEqual((await ds.get('https://huggingface.co/a')).buffer.toString(), 'data');
  assert.deepStrictEqual(seen, ['https://huggingface.co/a', 'https://huggingface.co/b', 'https://cdn-lfs.hf.co/c']);
  fake({ 'https://huggingface.co/a': { status: 302, location: 'https://huggingface.co/a' } });
  await assert.rejects(ds.get('https://huggingface.co/a'), /too many redirects/);
  fake({ 'https://huggingface.co/f': { body: 'tampered' } });
  await assert.rejects(ds.download('https://huggingface.co/f', 'f.bin', { sha: ds.sha256(Buffer.from('original')) }), /SHA-256 mismatch/);
  assert.ok(!fs.existsSync(path.join(ds.CACHE, 'f.bin')), 'a file failing its pin is not cached');
  fs.writeFileSync(path.join(ds.CACHE, 'g.bin'), 'stale');
  fake({ 'https://huggingface.co/g': { body: 'fresh' } });
  assert.strictEqual((await ds.download('https://huggingface.co/g', 'g.bin', { sha: ds.sha256(Buffer.from('fresh')) })).toString(), 'fresh', 'a cached file failing its pin is refetched');
  const src = fs.readFileSync(path.join(__dirname, 'bench/datasets.js'), 'utf8');
  assert.ok(!/\beval\s*\(|new Function|require\(['"](vm|child_process|worker_threads)['"]\)|\bimport\s*\(/.test(src), 'downloaded content is parsed as data, never executed');
  assert.deepStrictEqual([...src.matchAll(/require\('([^']+)'\)/g)].map(m => m[1]).filter(m => m.startsWith('.')), ['../../server/net-guard.js', './corpus/scams.js', './corpus/benign.js', '../fixtures/scam-corpus.js', '../fixtures/benign-corpus.js'], 'datasets.js only requires committed modules');

  // Bengali pages cached under an older pin are dropped and fetched again.
  const bn = ds.PUBLIC['bn-smishing'], page = rows => JSON.stringify({ rows: rows.map(row => ({ row })), num_rows_total: 2 });
  const fresh = [{ label: 'smish', text: 'আপনার পুরস্কার', source: 'Bengali' }, { label: 'normal', text: 'kal dekha hobe', source: 'Banglish' }];
  const base = 'https://datasets-server.huggingface.co/rows?dataset=shariul-islam/bengali-sms-smishing-dataset&config=default&split=test';
  fs.mkdirSync(path.join(ds.CACHE, 'bn-smishing'), { recursive: true });
  fs.writeFileSync(path.join(ds.CACHE, 'bn-smishing/test-0.json'), page([{ label: 'normal', text: 'old', source: 'English' }, fresh[1]]));
  seen = fake({ [`${base}&offset=0&length=100`]: { body: page(fresh) } });
  const pinned = bn.sha; bn.sha = ds.sha256(Buffer.from(JSON.stringify(fresh.map(r => [r.label, r.text, r.source]))));
  try { const r = await bn.load({}); assert.deepStrictEqual(r.items.map(x => [x.label, x.lang]), [[1, 'bn'], [0, 'banglish']]); assert.strictEqual(seen.length, 1); } finally { bn.sha = pinned; }
  ds._setRequest(null);

  // Loader helpers.
  assert.deepStrictEqual(ds.csvLine('https://a.example/x,"Title, with comma",0'), ['https://a.example/x', 'Title, with comma', '0']);
  assert.deepStrictEqual(ds.csvLine('https://b.example/,plain,1'), ['https://b.example/', 'plain', '1']);
  assert.deepStrictEqual(['Adiniza 1.993 TL tutarinda trafik cezasi duzenlenmistir', 'Kargonuz yolda, takip için tıklayın', 'Chase: We blocked a sign-in attempt from a new device. If this was you, no action is needed.'].map(ds.trOrEn), ['tr', 'tr', 'en']);
  assert.strictEqual(isTrain({ id: 'uci-sms:1', text: 'Same text!', url: '' }), isTrain({ id: 'uci-sms:9', text: 'same  TEXT', url: '' }), 'duplicates fall on the same side of the ensemble split');

  // Item 9: offline run (external datasets skipped) must NOT overwrite committed report.md/json; writes .cache/report.partial.md instead.
  const { execFileSync } = require('child_process');
  const repMdPath = path.join(__dirname, 'bench/report.md');
  const repJsonPath = path.join(__dirname, 'bench/report.json');
  const partialMdPath = path.join(ds.CACHE, 'report.partial.md');
  const beforeMd = fs.existsSync(repMdPath) ? fs.readFileSync(repMdPath, 'utf8') : null;
  const beforeJson = fs.existsSync(repJsonPath) ? fs.readFileSync(repJsonPath, 'utf8') : null;
  if (fs.existsSync(partialMdPath)) fs.unlinkSync(partialMdPath);
  const out = execFileSync(process.execPath, [path.join(__dirname, 'bench/run.js'), '--offline'], { encoding: 'utf8' });
  assert.match(out, /partial report.*report\.partial\.md/i, 'stdout explains partial report was written');
  assert.ok(fs.existsSync(partialMdPath), 'report.partial.md written to .cache');
  assert.strictEqual(fs.existsSync(repMdPath) ? fs.readFileSync(repMdPath, 'utf8') : null, beforeMd, 'committed report.md untouched when offline');
  assert.strictEqual(fs.existsSync(repJsonPath) ? fs.readFileSync(repJsonPath, 'utf8') : null, beforeJson, 'committed report.json untouched when offline');

  console.log(`bench harness ok (invented: F1 ${(results.invented.overall.f1 * 100).toFixed(1)}%, benign FPR ${(results.invented.overall.fpr * 100).toFixed(1)}%)`);
})().catch(e => { console.error(e); process.exit(1); });
