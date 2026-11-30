// Bangla OCR accuracy benchmark for public/intake-media.js. Not part of `npm test`: it downloads data and runs a browser.
// Usage: (cd test/e2e && npm ci && npx playwright install chromium) then node test/bench/ocr-bangla.js [--real 100]
//
// 1. Synthetic phone screenshots: invented English and Bangla messages from test/fixtures are drawn onto a canvas in
//    Chromium and read back with the app's own OCR pipeline. Character error rate (CER) is exact here.
// 2. Real Bangla screenshots: images from BD-FakeDetect v2 (Mendeley Data, DOI 10.17632/mc9n3gpw38.2, CC BY 4.0),
//    downloaded at run time into test/bench/.cache/ (git-ignored; never committed: the images show real people).
//    Only the files needed are fetched (HTTP range requests into the 0.99 GB zip) and each is checked against its
//    CRC-32. There is no transcript of the image text, so this part reports proxies: the share of Bangla words read
//    that are real words (found in the dataset's own text), and whether the rule engine flags the dataset's Scam items.
// Zero npm dependencies apart from the dev-only Playwright install in test/e2e.
const fs = require('fs'), path = require('path'), zlib = require('zlib'), { spawn } = require('child_process');
const ROOT = path.join(__dirname, '../..'), CACHE = path.join(__dirname, '.cache/bd-fakedetect');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const N_REAL = +arg('real', 100), SEED = 7, PORT = +arg('port', 4791);
const DATASET = 'https://data.mendeley.com/public-api/datasets/mc9n3gpw38/files?folder_id=root&version=2';
// Used when the file list API is down: the v2 zip's id and size from that API.
const ZIP_FALLBACK = { size: 987776138, content_details: { download_url: 'https://data.mendeley.com/public-files/datasets/mc9n3gpw38/files/1c9fa8cd-1cb1-4a7e-9a81-2812b518f68d/file_downloaded' } };
async function retry(f, n = 4) { for (let i = 1; ; i++) { try { return await f(); } catch (e) { if (i >= n) throw e; await new Promise(r => setTimeout(r, 2000 * i)); } } }
const { chromium } = (() => { try { return require(path.join(ROOT, 'test/e2e/node_modules/@playwright/test')); } catch { return require('@playwright/test'); } })();

// ---------- tiny zip-over-HTTP reader ----------
async function range(url, a, b) {
  return retry(async () => {
    const r = await fetch(url, { headers: { Range: `bytes=${a}-${b}` } });
    if (r.status !== 206) throw new Error(`range request failed: HTTP ${r.status}`);
    return Buffer.from(await r.arrayBuffer());
  });
}
async function zipIndex(url, size) {
  const tail = await range(url, Math.max(0, size - 65557), size - 1), e = tail.lastIndexOf(Buffer.from('PK\x05\x06', 'latin1'));
  const count = tail.readUInt16LE(e + 10), cdSize = tail.readUInt32LE(e + 12), cdOff = tail.readUInt32LE(e + 16);
  const cd = await range(url, cdOff, cdOff + cdSize - 1), out = new Map();
  for (let p = 0, i = 0; i < count; i++) {
    const fl = cd.readUInt16LE(p + 28), el = cd.readUInt16LE(p + 30), cl = cd.readUInt16LE(p + 32);
    out.set(cd.slice(p + 46, p + 46 + fl).toString('utf8'), { method: cd.readUInt16LE(p + 10), crc: cd.readUInt32LE(p + 16), csize: cd.readUInt32LE(p + 20), off: cd.readUInt32LE(p + 42) });
    p += 46 + fl + el + cl;
  }
  return out;
}
async function zipFile(url, ent, name) {
  const file = path.join(CACHE, name.replace(/[\\/]/g, '_'));
  if (fs.existsSync(file)) { const b = fs.readFileSync(file); if ((zlib.crc32(b) >>> 0) === ent.crc) return b; }
  const h = await range(url, ent.off, ent.off + 30 + 1024 + ent.csize), start = 30 + h.readUInt16LE(26) + h.readUInt16LE(28);
  const raw = h.slice(start, start + ent.csize), b = ent.method === 8 ? zlib.inflateRawSync(raw) : raw;
  if ((zlib.crc32(b) >>> 0) !== ent.crc) throw new Error(`CRC mismatch for ${name}`);
  fs.writeFileSync(file, b);
  return b;
}
// ---------- minimal .xlsx sheet reader (shared strings + first sheet) ----------
function readXlsx(buf) {
  const files = new Map();
  const e = buf.lastIndexOf(Buffer.from('PK\x05\x06', 'latin1')), n = buf.readUInt16LE(e + 10);
  for (let p = buf.readUInt32LE(e + 16), i = 0; i < n; i++) {
    const fl = buf.readUInt16LE(p + 28), el = buf.readUInt16LE(p + 30), cl = buf.readUInt16LE(p + 32), off = buf.readUInt32LE(p + 42), cs = buf.readUInt32LE(p + 20), m = buf.readUInt16LE(p + 10);
    const name = buf.slice(p + 46, p + 46 + fl).toString(), s = off + 30 + buf.readUInt16LE(off + 26) + buf.readUInt16LE(off + 28);
    files.set(name, () => (m === 8 ? zlib.inflateRawSync(buf.slice(s, s + cs)) : buf.slice(s, s + cs)).toString('utf8'));
    p += 46 + fl + el + cl;
  }
  const dec = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&amp;/g, '&');
  const text = si => dec([...si.matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)].map(m => m[1]).join(''));
  const ss = [...files.get('xl/sharedStrings.xml')().matchAll(/<si>([\s\S]*?)<\/si>/g)].map(m => text(m[1]));
  const rows = [...files.get('xl/worksheets/sheet1.xml')().matchAll(/<row [^>]*>([\s\S]*?)<\/row>/g)].map(m => {
    const r = {};
    for (const c of m[1].matchAll(/<c r="([A-Z]+)\d+"([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
      const v = /<v>([\s\S]*?)<\/v>/.exec(c[3] || ''), is = /<is>([\s\S]*?)<\/is>/.exec(c[3] || '');
      r[c[1]] = /t="s"/.test(c[2]) && v ? ss[+v[1]] : is ? text(is[1]) : v ? dec(v[1]) : '';
    }
    return r;
  });
  const head = rows.shift();
  return rows.map(r => Object.fromEntries(Object.entries(head).map(([k, h]) => [h, r[k] || ''])));
}

// ---------- metrics ----------
function lev(a, b) {
  a = [...a]; b = [...b]; let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) { const cur = [i]; for (let j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); prev = cur; }
  return prev[b.length];
}
const squash = t => String(t || '').normalize('NFC').replace(/[\s\u200c\u200d]+/g, '');
const cer = (got, want) => lev(squash(got), squash(want)) / Math.max(1, squash(want).length);
const BN = /[\u0980-\u09FF]/;
const words = t => String(t || '').normalize('NFC').toLowerCase().match(/[\p{L}\p{M}\p{N}]+/gu) || [];
const bnWords = t => (String(t || '').normalize('NFC').match(/[\u0980-\u09FF]+/g) || []).filter(w => w.length >= 2);
const rng = (s => () => (s = (s * 16807) % 2147483647) / 2147483647)(SEED);
const pct = x => (100 * x).toFixed(1) + '%';
const median = xs => { const s = xs.slice().sort((a, b) => a - b); return s.length ? s[Math.floor(s.length / 2)] : NaN; };
const mean = xs => xs.reduce((a, b) => a + b, 0) / Math.max(1, xs.length);

(async () => {
  fs.mkdirSync(CACHE, { recursive: true });
  // Synthetic texts: every invented Bangla message in the fixtures, and as many English ones.
  const corp = require(path.join(ROOT, 'test/fixtures/scam-corpus.js')).concat(require(path.join(ROOT, 'test/fixtures/benign-corpus.js')));
  const bnTexts = corp.filter(t => BN.test(t)), enTexts = corp.filter(t => !BN.test(t) && !/\b[13T][a-zA-Z0-9]{25,}\b/.test(t)).slice(0, bnTexts.length);

  // Real images: the Scam items plus a seeded sample of the rest.
  const zipMeta = await retry(async () => { const r = await fetch(DATASET, { headers: { Accept: 'application/json' } }); if (!r.ok) throw new Error(`HTTP ${r.status}`); return (await r.json()).find(f => /\.zip$/.test(f.filename)); })
    .catch(e => { console.log(`Mendeley file list unavailable (${e.message}); using the known v2 zip.`); return ZIP_FALLBACK; });
  const zipUrl = await retry(async () => { const r = await fetch(zipMeta.content_details.download_url, { redirect: 'manual' }); if (r.status >= 500) throw new Error(`HTTP ${r.status}`); return r.headers.get('location') || zipMeta.content_details.download_url; });
  const index = await zipIndex(zipUrl, zipMeta.size), xlsxName = [...index.keys()].find(k => /Dataset\.xlsx$/.test(k));
  const rows = readXlsx(await zipFile(zipUrl, index.get(xlsxName), xlsxName));
  const byImage = new Map([...index.keys()].filter(k => /\/Images\/\d+\.\w+$/.test(k)).map(k => [k.split('/').pop().replace(/\.\w+$/, ''), k]));
  const withImg = rows.map((r, i) => ({ ...r, i, entry: byImage.get(String(r.image_path || '').split('/').pop().replace(/\.\w+$/, '')) })).filter(r => r.entry);
  const isScam = r => /^scam$/i.test(String(r.label).trim());
  const scam = withImg.filter(isScam), rest = withImg.filter(r => !isScam(r)).map(r => [rng(), r]).sort((a, b) => a[0] - b[0]).map(x => x[1]);
  const pick = N_REAL ? scam.concat(rest).slice(0, Math.max(N_REAL, scam.length)) : [];
  // Lexicon: Bangla words used in at least two items' fact-check text, so an image's own item does not vouch for it.
  const seen = new Map();
  rows.forEach((r, i) => new Set(bnWords([r.title, r['content/text'], r['context/investigation description'], r.final_decision, r.Summary].join(' '))).forEach(w => seen.set(w, (seen.get(w) || 0) + 1)));
  const lexicon = new Set([...seen].filter(([, n]) => n >= 2).map(([w]) => w));
  console.log(`BD-FakeDetect: ${rows.length} items, ${withImg.length} with an image in the zip, ${scam.length} labelled Scam; lexicon ${lexicon.size} words. Reading ${pick.length} images.`);
  for (const r of pick) r.buf = await zipFile(zipUrl, index.get(r.entry), r.entry);

  const srv = spawn(process.execPath, ['server.js'], { cwd: ROOT, env: { ...process.env, PORT: String(PORT) }, stdio: 'ignore' });
  await new Promise(r => setTimeout(r, 1500));
  const b = await chromium.launch(), ctx = await b.newContext({ viewport: { width: 390, height: 844 } });
  await ctx.addInitScript(() => localStorage.setItem('scambunker.tour', 'seen'));
  const page = await ctx.newPage();
  const imgs = new Map(pick.map(r => [r.entry.split('/').pop(), r.buf]));
  await page.route('**/__bench/**', rt => { const n = rt.request().url().split('/').pop(); rt.fulfill({ body: imgs.get(n), contentType: 'image/jpeg' }); });
  const read = (src, name) => page.evaluate(async ({ src, name }) => {
    const blob = typeof src === 'string' ? await (await fetch(src)).blob() : await new Promise(res => {
      const W = 390, H = 844, s = 2, c = document.createElement('canvas'); c.width = W * s; c.height = H * s;
      const x = c.getContext('2d'); x.scale(s, s); x.fillStyle = '#f0f2f5'; x.fillRect(0, 0, W, H); x.fillStyle = '#fff'; x.fillRect(0, 0, W, 56);
      x.fillStyle = '#111'; x.font = '600 17px sans-serif'; x.fillText('Messages', 16, 35);
      x.font = '17px "Noto Sans Bengali", "Lohit Bengali", sans-serif';
      const words = src.text.split(/\s+/), lines = []; let line = '';
      for (const w of words) { const t = line ? line + ' ' + w : w; if (x.measureText(t).width > W - 72 && line) { lines.push(line); line = w; } else line = t; }
      lines.push(line);
      x.fillStyle = '#fff'; x.fillRect(16, 80, W - 48, 24 + lines.length * 28); x.fillStyle = '#111';
      lines.forEach((l, i) => x.fillText(l, 28, 108 + i * 28));
      c.toBlob(res, 'image/png');
    });
    const r = await ScamBunkerIntakeMedia.process(new File([blob], name, { type: blob.type || 'image/png' }), { ocr: true });
    const t = (r.ocr && r.ocr.text) || '', u = ScamBunkerIntakeMedia.unwrapOcr(t);
    return { text: t, confidence: r.ocr ? r.ocr.confidence : null, isScreenshot: !!(r.screenshot && r.screenshot.isScreenshot), verdict: DeduceHeuristics.analyze({ text: u }).verdict, notes: r.notes };
  }, { src, name });
  const verdictOf = t => page.evaluate(t => DeduceHeuristics.analyze({ text: t }).verdict, t);
  const flagged = v => !['No strong red flags', 'Insufficient evidence'].includes(v);
  try {
    await page.goto(`http://localhost:${PORT}/`); await page.waitForFunction(() => window.ScamBunkerIntakeMedia && ScamBunkerIntakeMedia.process && window.DeduceHeuristics);
    const syn = {};
    for (const [lang, list] of [['English', enTexts], ['Bangla', bnTexts]]) {
      syn[lang] = [];
      for (let i = 0; i < list.length; i++) { const r = await read({ text: list[i] }, `syn-${lang}-${i}.png`); const truth = `Messages ${list[i]}`, got = new Set(words(r.text)), want = words(truth); syn[lang].push({ cer: cer(r.text, truth), wordAcc: want.filter(w => got.has(w)).length / Math.max(1, want.length), conf: r.confidence, flaggedTruth: flagged(await verdictOf(list[i])), flaggedOcr: flagged(r.verdict) }); }
    }
    const real = [];
    for (const r of pick) {
      const o = await read(`/__bench/${r.entry.split('/').pop()}`, r.entry.split('/').pop());
      const words = bnWords(o.text), valid = words.filter(w => lexicon.has(w)).length;
      const letters = (o.text.match(/\p{L}/gu) || []), bn = letters.filter(ch => BN.test(ch)).length;
      real.push({ scam: isScam(r), words: words.length, valid, bnShare: letters.length ? bn / letters.length : 0, conf: o.confidence, isScreenshot: o.isScreenshot, flaggedOcr: flagged(o.verdict), flaggedText: flagged(await verdictOf(r['content/text'] || r.title)) });
      process.stdout.write('.');
    }
    process.stdout.write('\n');
    const report = [];
    report.push('## Synthetic phone screenshots (invented messages, exact CER)', '', '| Script | Messages | Words read exactly | Median CER | Mean CER | Mean OCR confidence | Flagged from original text | Flagged from OCR text |', '|---|---|---|---|---|---|---|---|');
    for (const [lang, xs] of Object.entries(syn)) report.push(`| ${lang} | ${xs.length} | ${pct(mean(xs.map(x => x.wordAcc)))} | ${pct(median(xs.map(x => x.cer)))} | ${pct(mean(xs.map(x => x.cer)))} | ${mean(xs.map(x => x.conf)).toFixed(0)} | ${xs.filter(x => x.flaggedTruth).length} | ${xs.filter(x => x.flaggedOcr).length} |`);
    if (!real.length) { console.log('\n' + report.join('\n')); return; }
    const withText = real.filter(x => x.words >= 5), W = real.reduce((a, x) => a + x.words, 0), V = real.reduce((a, x) => a + x.valid, 0), sc = real.filter(x => x.scam);
    report.push('', `## Real Bangla screenshots (BD-FakeDetect v2, ${real.length} images: ${sc.length} Scam + ${real.length - sc.length} seeded sample)`, '',
      `- Images where at least 5 Bangla words were read: ${withText.length}/${real.length} (${pct(withText.length / real.length)})`,
      `- Bangla words read that are real words (in the dataset's own text): ${pct(V / Math.max(1, W))} (${V}/${W}); median per image ${pct(median(withText.map(x => x.valid / x.words)))}`,
      `- Median OCR confidence: ${median(real.map(x => x.conf || 0))}`,
      `- Detected as a screenshot (OCR would run automatically): ${real.filter(x => x.isScreenshot).length}/${real.length}`,
      `- Scam items flagged (Suspicious or above) by the rules: from the OCR text ${sc.filter(x => x.flaggedOcr).length}/${sc.length}; from the fact-checker's text of the claim ${sc.filter(x => x.flaggedText).length}/${sc.length}`,
      `- Other items flagged from the OCR text (false alarms on non-scam misinformation): ${real.filter(x => !x.scam && x.flaggedOcr).length}/${real.length - sc.length}`);
    const out = report.join('\n');
    console.log('\n' + out);
    fs.writeFileSync(path.join(CACHE, 'last-report.md'), out + '\n');
  } finally { await b.close(); srv.kill(); }
})().catch(e => { console.error(e); process.exit(1); });
