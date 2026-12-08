// Loads the benchmark corpora. Public datasets are downloaded at run time into test/bench/.cache (git-ignored)
// and never committed; see DATASETS.md for sources and licences. Zero dependencies.
const fs = require('fs'), path = require('path'), zlib = require('zlib'), crypto = require('crypto');

const CACHE = process.env.BENCH_CACHE || path.join(__dirname, '.cache');
const BN = /[\u0980-\u09FF]/;

// FNV-1a: stable ids and deterministic sampling without randomness.
const hash = s => { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h; };
// DEV / TEST split for external corpora (DATASETS.md "DEV / TEST split"): FNV-1a over the normalised text + URL, salted and
// passed through a murmur3 finaliser so the bit is well mixed (raw FNV-1a's low bit is only the parity of the characters).
// Duplicate messages always land on the same side. Rules may be written and tuned on DEV only; TEST is the headline.
const fmix = h => { h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b) >>> 0; h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35) >>> 0; return (h ^ (h >>> 16)) >>> 0; };
const splitOf = (text, url) => fmix(hash('split|' + norm(text) + '|' + (url || ''))) & 1 ? 'test' : 'dev';
const sample = (items, n) => items.length <= n ? items : items.slice().sort((a, b) => hash(a.text + a.url) - hash(b.text + b.url) || (a.id < b.id ? -1 : 1)).slice(0, n);

// Minimal ZIP reader (stored + deflate entries), enough for the UCI archives.
function unzip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('not a zip file');
  const count = buf.readUInt16LE(eocd + 10); let p = buf.readUInt32LE(eocd + 16);
  const out = {};
  for (let k = 0; k < count; k++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('bad zip central directory');
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), nlen = buf.readUInt16LE(p + 28), xlen = buf.readUInt16LE(p + 30), clen = buf.readUInt16LE(p + 32), off = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nlen);
    const start = off + 30 + buf.readUInt16LE(off + 26) + buf.readUInt16LE(off + 28), data = buf.subarray(start, start + csize);
    if (method === 0) out[name] = Buffer.from(data); else if (method === 8) out[name] = zlib.inflateRawSync(data); else throw new Error(`zip method ${method} unsupported`);
    p += 46 + nlen + xlen + clen;
  }
  return out;
}

// One CSV line: plain split (fast on 235k rows) unless it has quoted fields.
const csvLine = l => l.includes('"') ? parseCsv(l)[0] : l.split(',');

// RFC 4180 CSV parser (quoted fields, embedded commas/newlines).
function parseCsv(s) {
  const rows = []; let row = [], f = '', q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === '"') { if (s[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(f); f = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && s[i + 1] === '\n') i++; row.push(f); rows.push(row); row = []; f = ''; }
    else f += c;
  }
  if (f || row.length) { row.push(f); rows.push(row); }
  return rows;
}

const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');
const verify = (buf, want, what) => { const got = sha256(buf); if (want && got !== want) throw new Error(`SHA-256 mismatch for ${what}: expected ${want}, got ${got}`); return buf; };

// Downloads go through server/net-guard.js (address checked at connect time, size cap, timeout) one hop at a time:
// every hop, including each redirect target, must be https on an allowlisted dataset host. Downloaded bytes are only
// parsed as data (zip / csv / xlsx / JSON), never executed, and each artifact is SHA-256 checked before it is used.
const { guardedRequest } = require('../../server/net-guard.js');
const ALLOWED_HOSTS = new Set(['archive.ics.uci.edu', 'huggingface.co', 'datasets-server.huggingface.co', 'data.mendeley.com',
  'prod-dcd-datasets-cache-zipfiles.s3.eu-west-1.amazonaws.com', 'prod-dcd-datasets-public-files-eu-west-1.s3.eu-west-1.amazonaws.com']);
const allowedHost = h => ALLOWED_HOSTS.has(h) || /^[a-z0-9-]+(\.[a-z0-9-]+)*\.hf\.co$/.test(h); // Hugging Face file CDNs (cdn-lfs*.hf.co, cas-bridge.xethub.hf.co)
function checkHop(u) {
  let x; try { x = new URL(u); } catch { throw Object.assign(new Error(`invalid download URL ${u}`), { final: true }); }
  if (x.protocol !== 'https:' || x.username || x.password || x.port || !allowedHost(x.hostname)) throw Object.assign(new Error(`refusing to fetch ${x.protocol}//${x.host}: not an allowlisted dataset host (https only)`), { final: true });
  return x.href;
}
let request = guardedRequest;
const MAX_BYTES = 64 * 1024 * 1024, MAX_REDIRECTS = 5;

async function get(url, headers = {}) {
  let last;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      for (let cur = url, n = 0; ; n++) {
        const res = await request(checkHop(cur), { headers: { 'User-Agent': 'scam-bunker-bench', ...headers }, followRedirects: false, anyStatus: true, maxBytes: MAX_BYTES, timeoutMs: 120000 });
        if (res.status >= 300 && res.status < 400 && res.location) {
          if (n >= MAX_REDIRECTS) throw Object.assign(new Error(`${url}: too many redirects`), { final: true });
          cur = new URL(res.location, cur).href; continue;
        }
        if (res.status >= 200 && res.status < 300) return res;
        last = new Error(`${cur}: HTTP ${res.status}`); if (res.status < 500 && res.status !== 429) last.final = true;
        break;
      }
    } catch (e) { last = e; }
    if (last.final) break;
    await new Promise(r => setTimeout(r, 1000 * (attempt + 1)));
  }
  throw last;
}

const cached = (file, want) => { const dest = path.join(CACHE, file); if (!fs.existsSync(dest)) return null; const b = fs.readFileSync(dest); return !want || sha256(b) === want ? b : null; };
const store = (file, buf) => { const dest = path.join(CACHE, file); fs.mkdirSync(path.dirname(dest), { recursive: true }); fs.writeFileSync(dest + '.tmp', buf); fs.renameSync(dest + '.tmp', dest); return buf; };

// Cached download with a pinned SHA-256 (a changed upstream file is refused, not silently scored).
async function download(url, file, { log = () => {}, sha } = {}) {
  const hit = cached(file, sha); if (hit) return hit;
  log(`downloading ${url}`);
  return store(file, verify((await get(url)).buffer, sha, file));
}

// Fetches one entry of a remote ZIP with HTTP Range requests (central directory, then the entry), so a
// 988 MB archive of images costs ~9 MB when only its spreadsheet is needed.
async function downloadZipEntry(url, entry, file, { log = () => {}, sha, fallback } = {}) {
  const hit = cached(file, sha); if (hit) return hit;
  log(`fetching ${entry} from ${url} (HTTP range)`);
  // Resolve the redirect once (Mendeley -> S3) so every Range request goes straight to the file host.
  let target = null;
  for (let attempt = 0; attempt < 3 && !target; attempt++) {
    const hop = await request(checkHop(url), { headers: { 'User-Agent': 'scam-bunker-bench' }, followRedirects: false, anyStatus: true, maxBytes: 1 << 20, timeoutMs: 60000 }).catch(() => null);
    target = hop?.location ? new URL(hop.location, url).href : null; if (!target) await new Promise(r => setTimeout(r, 1500 * (attempt + 1)));
  }
  // Mendeley's redirect endpoint is intermittently down (HTTP 200 JSON error / 502); fall back to the S3 object it points to.
  // Safe because the extracted entry is SHA-256 pinned.
  target ||= fallback; if (!target) throw new Error(`${url}: no redirect to the file host`);
  const range = async (a, b) => { const res = await get(target, { range: `bytes=${a}-${b}` }); if (res.status !== 206) throw new Error(`${url}: server ignored Range`); return { buf: res.buffer, total: +String(res.headers['content-range']).split('/')[1] }; };
  const tail = await range(0, 0), total = tail.total, end = await range(Math.max(0, total - 65536), total - 1), e = end.buf.lastIndexOf(Buffer.from([0x50, 0x4b, 5, 6]));
  if (e < 0) throw new Error('zip end record not found');
  const cdSize = end.buf.readUInt32LE(e + 12), cdOff = end.buf.readUInt32LE(e + 16), cd = (await range(cdOff, cdOff + cdSize - 1)).buf;
  for (let p = 0; p < cd.length && cd.readUInt32LE(p) === 0x02014b50;) {
    const method = cd.readUInt16LE(p + 10), csize = cd.readUInt32LE(p + 20), nlen = cd.readUInt16LE(p + 28), xlen = cd.readUInt16LE(p + 30), clen = cd.readUInt16LE(p + 32), off = cd.readUInt32LE(p + 42);
    if (cd.toString('utf8', p + 46, p + 46 + nlen) === entry) {
      const lh = (await range(off, off + csize + 30 + nlen + 4096 - 1)).buf, start = 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28), data = lh.subarray(start, start + csize);
      return store(file, verify(method === 8 ? zlib.inflateRawSync(data) : Buffer.from(data), sha, entry));
    }
    p += 46 + nlen + xlen + clen;
  }
  throw new Error(`${entry} not found in ${url}`);
}

// Minimal XLSX reader: first worksheet as rows of strings (shared and inline strings, plain values).
const xmlText = s => s.replace(/&(lt|gt|quot|apos|amp|#\d+|#x[0-9a-f]+);/gi, (m, e) => ({ lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' })[e.toLowerCase()] ?? String.fromCodePoint(/^#x/i.test(e) ? parseInt(e.slice(2), 16) : +e.slice(1)));
const runs = s => xmlText([...s.matchAll(/<t[^>]*>([^<]*)<\/t>/g)].map(x => x[1]).join(''));
function readXlsx(buf) {
  const f = unzip(buf), sst = [...(f['xl/sharedStrings.xml'] || Buffer.alloc(0)).toString('utf8').matchAll(/<si>([\s\S]*?)<\/si>/g)].map(m => runs(m[1]));
  return [...f['xl/worksheets/sheet1.xml'].toString('utf8').matchAll(/<row[^>]*>([\s\S]*?)<\/row>/g)].map(r => {
    const row = [];
    for (const c of r[1].matchAll(/<c r="([A-Z]+)\d+"([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
      const col = [...c[1]].reduce((n, ch) => n * 26 + ch.charCodeAt(0) - 64, 0) - 1, t = /t="(\w+)"/.exec(c[2])?.[1], body = c[3] || '', v = /<v>([^<]*)<\/v>/.exec(body)?.[1];
      row[col] = t === 's' ? sst[+v] : t === 'inlineStr' ? runs(body) : v != null ? xmlText(v) : '';
    }
    return row;
  });
}

// Normalised text for de-duplication and the overlap audit.
const norm = s => String(s || '').toLowerCase().normalize('NFKC').replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const script = (text, url) => {
  if (!text && url) return 'url-only';
  const bn = (text.match(/[\u0980-\u09FF]/g) || []).length, latin = (text.match(/[A-Za-z]/g) || []).length;
  return bn && latin > bn * 0.2 ? 'mixed' : bn ? 'bengali' : 'latin';
};
// Ordinary institutional notifications (OTP codes, bank alerts, parcels, bills): the false alarms that hurt users most.
const GENUINE = new Set(['bank-otp', 'bank-alert', 'mobile-money-notice', 'delivery', 'appointments-and-bills', 'banka', 'kargo', 'devlet', 'otp_kod', 'fatura', 'operator_abonelik']);

// bulwark-bench-tr is mostly Turkish (often typed without diacritics) with some English rows: compare common-word hits.
const TR_WORDS = /\b(ve|bir|bu|için|icin|ile|de|da|olarak|tarafiniza|tarihinde|adiniza|hesabiniz|hesabınız|lutfen|lütfen|kodunuz|tutarinda|sayin|sayın|sn|gonderiniz|siparisiniz|kargo|odeme|ödeme|numarali|kazan|kazandin|tebrikler|uygulamasinda|verileriniz|tl|degerli|tutarindaki|islemine|edebilirsin)\b/gi;
const EN_WORDS = /\b(the|and|your|you|to|of|is|has|been|was|we|for|please|this|if|our|account|due|with|have)\b/gi;
const trOrEn = t => /[çğıöşüİ]/i.test(t) || (t.match(TR_WORDS) || []).length >= (t.match(EN_WORDS) || []).length ? 'tr' : 'en';
const item = (source, i, o) => ({ id: `${source}:${o.idKey ?? i}`, source, text: o.text || '', url: o.url || '', label: o.label, category: o.category, lang: o.lang,
  script: script(o.text || '', o.url || ''), split: splitOf(o.text || '', o.url || ''), ...(!o.label && GENUINE.has(o.category) ? { genuine: true } : {}), ...(o.public ? { public: true } : {}) });

function invented() {
  const scams = require('./corpus/scams.js'), benign = require('./corpus/benign.js');
  const out = [];
  for (const g of scams) g.items.forEach(([lang, text, url], i) => out.push(item('invented', 0, { idKey: `${g.category}-${lang}-${i}`, text, url, label: 1, category: g.category, lang })));
  for (const g of benign) g.items.forEach(([lang, text, url], i) => out.push(item('invented', 0, { idKey: `benign-${g.category}-${lang}-${i}`, text, url, label: 0, category: g.category, lang })));
  // The older invented corpora in test/fixtures (rule regression sets) are folded in as extra coverage, minus texts already above.
  const have = new Set(out.map(x => norm(x.text))), fresh = t => !have.has(norm(t));
  const lang = t => BN.test(t) ? 'bn' : /\b(apnar|apni|vai|bhai|taka|koren|bolen)\b/i.test(t) ? 'banglish' : /[a-z]/i.test(t) && !/[àâçéèêëîïôûùüÿñæœáíóúãõ¿¡]|[\u0600-\u06FF\u0900-\u097F]/i.test(t) ? 'en' : 'other';
  require('../fixtures/scam-corpus.js').forEach((text, i) => fresh(text) && out.push(item('invented', 0, { idKey: `fixture-scam-${i}`, text, label: 1, category: 'fixtures', lang: lang(text) })));
  require('../fixtures/benign-corpus.js').forEach((text, i) => fresh(text) && out.push(item('invented', 0, { idKey: `fixture-benign-${i}`, text, label: 0, category: 'fixtures', lang: lang(text) })));
  return out;
}

const HF = 'https://huggingface.co/datasets';
const MENDELEY_BD_S3 = 'https://prod-dcd-datasets-public-files-eu-west-1.s3.eu-west-1.amazonaws.com/726aab7c-a3ec-4602-aec3-abd2b4f026fb';
const MENDELEY_BD = 'https://data.mendeley.com/public-files/datasets/mc9n3gpw38/files/1c9fa8cd-1cb1-4a7e-9a81-2812b518f68d/file_downloaded';

// Each loader returns { items, excluded?: { reason: count } }. SHA-256 pins: see DATASETS.md.
const PUBLIC = {
  'uci-sms': {
    title: 'UCI SMS Spam Collection',
    async load(opts) {
      const files = unzip(await download('https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip', 'uci-sms.zip', { ...opts, sha: '1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3' }));
      return { items: files.SMSSpamCollection.toString('utf8').split(/\r?\n/).filter(Boolean).map((l, i) => {
        const [tag, ...rest] = l.split('\t');
        return item('uci-sms', i, { text: rest.join('\t'), label: tag === 'spam' ? 1 : 0, category: tag === 'spam' ? 'sms-spam' : 'sms-ham', lang: 'en', public: true });
      }) };
    },
  },
  'mishra-soni': {
    title: 'SMS Phishing Dataset (Mishra & Soni 2022), de-duplicated against UCI SMS',
    async load(opts, loaded) {
      const outer = unzip(await download('https://data.mendeley.com/public-api/zip/f45bkkt8pr/download/1', 'mishra-soni.zip', { ...opts, sha: 'c2b5a89dd682ce4cd83d11c5f193d9f5f9d59a467f6e63d860fd38848396fb75' }));
      const inner = unzip(Object.entries(outer).find(([n]) => n.endsWith('Dataset_5971.zip'))[1]);
      const rows = parseCsv(Object.entries(inner).find(([n]) => n.endsWith('.csv'))[1].toString('utf8').replace(/^\uFEFF/, '')).slice(1).filter(r => r.length >= 2 && r[1]);
      const uci = loaded['uci-sms'] || (await PUBLIC['uci-sms'].load(opts)).items, seen = new Set(uci.map(x => norm(x.text)));
      const items = [], excluded = { 'duplicate of a UCI SMS row': 0 };
      rows.forEach(([tag, text], i) => {
        if (seen.has(norm(text))) return void excluded['duplicate of a UCI SMS row']++;
        const t = tag.trim().toLowerCase();
        items.push(item('mishra-soni', i, { text, label: t === 'ham' ? 0 : 1, category: t === 'ham' ? 'sms-ham' : t === 'smishing' ? 'smishing' : 'sms-spam', lang: 'en', public: true }));
      });
      return { items, excluded };
    },
  },
  'bn-smishing': {
    title: 'Bengali SMS Smishing Dataset (test split)',
    sha: '18a4cc185c6d3b31ad762212ed53f53f45535756cec96b3c18ddea9ea4492490',
    async load(opts) {
      try { return await this.fetchRows(opts); }
      // Pages cached under an older pin fail the aggregate check: drop them and fetch fresh once.
      catch (e) { if (!/SHA-256 mismatch/.test(e.message) || opts.offline) throw e; fs.rmSync(path.join(CACHE, 'bn-smishing'), { recursive: true, force: true }); return this.fetchRows(opts); }
    },
    async fetchRows(opts) {
      const rows = [];
      for (let offset = 0; ; offset += 100) {
        const url = `https://datasets-server.huggingface.co/rows?dataset=shariul-islam/bengali-sms-smishing-dataset&config=default&split=test&offset=${offset}&length=100`;
        const page = JSON.parse((await download(url, `bn-smishing/test-${offset}.json`, opts)).toString('utf8'));
        rows.push(...page.rows.map(r => r.row));
        if (rows.length >= page.num_rows_total || !page.rows.length) break;
      }
      // The rows API returns JSON pages, so the pin is over the normalised row content rather than a file.
      verify(Buffer.from(JSON.stringify(rows.map(r => [r.label, r.text, r.source]))), this.sha, 'bn-smishing test rows');
      const LANG = { Bengali: 'bn', English: 'en', Banglish: 'banglish', CodeMix: 'codemix' };
      return { items: rows.map((r, i) => item('bn-smishing', i, { text: r.text, label: r.label === 'smish' ? 1 : 0, category: r.label, lang: LANG[r.source] || 'other', public: true })) };
    },
  },
  'bd-fakedetect-scam': {
    title: 'BD-FakeDetect v2, Scam rows (fact-checker write-ups of scams; positives only, recall only)',
    async load(opts) {
      const rows = readXlsx(await downloadZipEntry(MENDELEY_BD, 'BD-FakeDetect/Dataset.xlsx', 'bd-fakedetect.xlsx', { ...opts, sha: '2309652bb695d7ca828dca9e4ed8f3f9c95f6df7594a84aa8c04e66094e4e529', fallback: MENDELEY_BD_S3 }));
      const h = rows[0].map(x => (x || '').trim()), L = h.indexOf('label'), T = h.indexOf('content/text'), TI = h.indexOf('title');
      const items = rows.slice(1).map((r, i) => [r, i]).filter(([r]) => /^scam$/i.test((r[L] || '').trim()))
        .map(([r, i]) => item('bd-fakedetect-scam', i, { text: [r[TI], r[T]].filter(Boolean).join('\n'), label: 1, category: 'bd-scam', lang: 'bn', public: true }));
      return { items };
    },
  },
  'bulwark-tr': {
    title: 'bulwark-bench-tr (real Turkish inbox + hard contrast pairs); genuine-notification false alarms',
    async load(opts) {
      const FILES = { real_sms: 'dbe4882e1f592f0139accdaddec9ce6732da83022b1eb196993ad5982c27425d', real_email: 'c47e60dc1b9248a12f98bbd220ce83a0e48bf9501652576c3c1069a1fe34b82b',
        hard_synthetic_v1: 'cccba55d95835d0607fddaa81bc30d83a1282744426bd22c012633dbf8e0c1cc', hard_synthetic_v2: '8f7a9ad8ecefb129cc04e9118d853211be6a52a7f067acc5e7c4bcc74aac392d' };
      const items = [], excluded = { 'ambiguous (card: exclude from headline metrics)': 0, 'spam (ad from a real business; neither scam nor benign here)': 0 };
      for (const [f, sha] of Object.entries(FILES)) {
        const rows = (await download(`${HF}/SavienWalker/bulwark-bench-tr/resolve/main/data/${f}.jsonl`, `bulwark/${f}.jsonl`, { ...opts, sha })).toString('utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
        for (const r of rows) {
          if (r.ambiguous) { excluded['ambiguous (card: exclude from headline metrics)']++; continue; }
          if (r.label === 'spam') { excluded['spam (ad from a real business; neither scam nor benign here)']++; continue; }
          items.push(item('bulwark-tr', `${f}:${r.id}`, { idKey: `${f}:${r.id}`, text: r.text, label: r.label === 'fraud' ? 1 : 0, category: r.category, lang: trOrEn(r.text), public: true }));
        }
      }
      return { items, excluded };
    },
  },
  'phiusiil-urls': {
    title: 'PhiUSIIL Phishing URL Dataset (deterministic sample, 1,500 per class)',
    async load(opts) {
      const files = unzip(await download('https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip', 'phiusiil.zip', { ...opts, sha: '0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a' }));
      const csv = Object.entries(files).find(([n]) => n.endsWith('.csv'))[1].toString('utf8').replace(/^\uFEFF/, '');
      const nl = csv.indexOf('\n'), head = csv.slice(0, nl).trim().split(','), ui = head.indexOf('URL'), li = head.indexOf('label');
      const all = [];
      // Plain split is fast on 235k rows; the few lines with quoted fields (e.g. titles with commas) go through the CSV parser.
      csv.slice(nl + 1).split(/\r?\n/).forEach((l, i) => {
        if (!l) return; const f = csvLine(l); if (f.length !== head.length) return;
        const phishing = f[li] === '0'; // PhiUSIIL: label 1 = legitimate, 0 = phishing
        all.push(item('phiusiil-urls', i, { url: f[ui], label: phishing ? 1 : 0, category: phishing ? 'phishing-url' : 'legit-url', lang: 'url', public: true }));
      });
      const n = opts.urlSample || 1500;
      return { items: [...sample(all.filter(x => x.label), n), ...sample(all.filter(x => !x.label), n)] };
    },
  },
};

// Exact (normalised-text) overlap within and between corpora, and duplicates whose labels disagree.
function overlapAudit(corpora) {
  const where = new Map();
  for (const [name, items] of Object.entries(corpora)) for (const it of items) {
    const k = norm(it.text) + '|' + it.url; if (k === '|') continue;
    (where.get(k) || where.set(k, []).get(k)).push([name, it.label]);
  }
  const within = {}, between = {}; let conflicts = 0;
  for (const occ of where.values()) {
    if (occ.length < 2) continue;
    if (new Set(occ.map(o => o[1])).size > 1) conflicts++;
    const names = [...new Set(occ.map(o => o[0]))];
    for (const n of names) { const c = occ.filter(o => o[0] === n).length; if (c > 1) within[n] = (within[n] || 0) + c - 1; }
    for (let a = 0; a < names.length; a++) for (let b = a + 1; b < names.length; b++) { const k = [names[a], names[b]].sort().join(' ∩ '); between[k] = (between[k] || 0) + 1; }
  }
  return { withinDuplicates: within, between, labelConflicts: conflicts };
}

// Returns { corpora: { name: items[] }, skipped: { name: reason }, meta: { name: { title, committed, excluded } }, audit }.
async function loadCorpora({ offline = false, only = null, log = () => {}, urlSample } = {}) {
  const corpora = {}, skipped = {}, meta = {};
  if (!only || only.includes('invented')) { corpora.invented = invented(); meta.invented = { title: 'Invented corpora (committed: test/bench/corpus + test/fixtures)', committed: true }; }
  for (const [k, d] of Object.entries(PUBLIC)) {
    if (only && !only.includes(k)) continue;
    if (offline) { skipped[k] = 'offline'; continue; }
    try { const r = await d.load({ log, urlSample }, corpora); corpora[k] = r.items; meta[k] = { title: d.title, committed: false, ...(r.excluded ? { excluded: r.excluded } : {}) }; }
    catch (e) { skipped[k] = e.cause?.code ? `${e.message} (${e.cause.code})` : e.message; }
  }
  return { corpora, skipped, meta, audit: overlapAudit(corpora) };
}

module.exports = { checkHop, get, download, csvLine, trOrEn, _setRequest: fn => { request = fn || guardedRequest; }, _request: () => request, loadCorpora, invented, unzip, parseCsv, readXlsx, overlapAudit, norm, script, hash, splitOf, sample, sha256, PUBLIC, CACHE, GENUINE };
