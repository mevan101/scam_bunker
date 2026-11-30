// Measures the on-device AI classifier (public/ai-local.js) alone and combined with the rules (public/scam.js).
// Not part of `npm test`: it downloads the ~343 MB model. The repo stays zero-dependency, so transformers.js is
// installed outside it, at the same version the browser loads from jsDelivr:
//   mkdir -p ~/aibench && cd ~/aibench && npm i @huggingface/transformers@4.3.2
//   TRANSFORMERS=~/aibench/node_modules/@huggingface/transformers node test/bench/ai-local-bench.js [--fit]
// Sets (label 1 = fraud attempt, 0 = genuine):
//   dev      test/fixtures/scam-corpus.js + benign-corpus.js, plus bulwark-bench-tr real_sms eval_split=dev.
//            Used to fit the strength bands (--fit prints them) and nothing else.
//   heldout  test/fixtures/ai-heldout.js (invented, en/bn/Banglish)
//   genuine  test/fixtures/genuine-notifications.js (invented bank / OTP / parcel / mobile-money notices, all 0)
//   bulwark  SavienWalker/bulwark-bench-tr real_sms eval_split=test (real Turkish inbox, PII masked, CC BY 4.0),
//            fraud vs legitimate only (ads labelled `spam` are excluded). Downloaded to test/bench/.cache/, SHA-256 checked.
// Combined result (what public/ai.js may do; the AI can never create a flag on its own):
//   flagged = rules flagged (Suspicious or worse)  OR  (AI band >= COMBINE_BAND  AND  the rules found at least one signal)
const fs = require('fs'), path = require('path'), vm = require('vm'), os = require('os'), crypto = require('crypto');
const root = path.join(__dirname, '..', '..');
const ctx = { console }; ctx.globalThis = ctx; ctx.window = ctx; vm.createContext(ctx);
for (const f of ['public/scam.js', 'public/ai-local.js']) vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx);
const L = ctx.ScamBunkerAILocal, H = ctx.DeduceHeuristics;
const COMBINE_BAND = 'moderate';
const RANK = { none: 0, weak: 1, moderate: 2, strong: 3 };

const BULWARK = { url: 'https://huggingface.co/datasets/SavienWalker/bulwark-bench-tr/resolve/main/data/real_sms.jsonl', sha256: 'dbe4882e1f592f0139accdaddec9ce6732da83022b1eb196993ad5982c27425d' };
async function bulwark(split) {
  const file = path.join(__dirname, '.cache', 'bulwark-real_sms.jsonl');
  if (!fs.existsSync(file)) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    try { const r = await fetch(BULWARK.url); if (!r.ok) throw new Error(r.status); fs.writeFileSync(file, Buffer.from(await r.arrayBuffer())); }
    catch (e) { console.log(`(bulwark-bench-tr not downloaded: ${e.message}; skipping)`); return []; }
  }
  const buf = fs.readFileSync(file);
  if (crypto.createHash('sha256').update(buf).digest('hex') !== BULWARK.sha256) { console.log('(bulwark-bench-tr checksum mismatch; skipping)'); return []; }
  return buf.toString('utf8').split('\n').filter(Boolean).map(l => JSON.parse(l))
    .filter(r => r.eval_split === split && (r.label === 'fraud' || r.label === 'legitimate')).map(r => [r.label === 'fraud' ? 1 : 0, r.text]);
}
const lang = t => /[\u0980-\u09FF]/.test(t) ? 'Bangla' : /\b(ami|apni|apnar|bhai|apu|taka|kore|theke|bolchi|pathan|diben|hobe)\b/i.test(t) ? 'Banglish' : 'Other';

function metrics(rows, pred) {
  const tp = rows.filter(r => r.y && pred(r)).length, fp = rows.filter(r => !r.y && pred(r)).length;
  const pos = rows.filter(r => r.y).length, neg = rows.length - pos;
  return { tp, fp, pos, neg, precision: tp / Math.max(1, tp + fp), recall: tp / Math.max(1, pos), fpr: fp / Math.max(1, neg) };
}
const pc = x => (x * 100).toFixed(1) + '%';
const fmt = m => (m.pos ? `P ${pc(m.precision)}  R ${pc(m.recall)} (${m.tp}/${m.pos})  ` : '') + (m.neg ? `FPR ${pc(m.fpr)} (${m.fp}/${m.neg})` : '');
const rulesFlag = r => !['No strong red flags', 'Insufficient evidence'].includes(r.rules.verdict);
const aiAt = b => r => RANK[L.band(r.s)] >= RANK[b];
const combined = r => rulesFlag(r) || (aiAt(COMBINE_BAND)(r) && (r.rules.hits || []).length > 0);

(async () => {
  const dir = process.env.TRANSFORMERS;
  if (!dir) { console.error('Set TRANSFORMERS to an installed @huggingface/transformers@4.3.2 (see header).'); process.exit(2); }
  const { pipeline, env } = await import(require.resolve(path.resolve(dir.replace(/^~/, os.homedir()))));
  env.cacheDir = process.env.MODEL_CACHE || path.join(os.homedir(), '.cache', 'scambunker-ai');
  const clf = await pipeline('text-classification', L.CLASSIFIER.repo, { dtype: L.CLASSIFIER.dtype });
  const score = async set => { const out = []; for (const [y, t] of set) out.push({ y, t, lang: lang(t), s: L.scoreFrom(await clf(t.slice(0, 4000), { top_k: null })).scam, rules: H.analyze({ text: t }) }); return out; };

  const dev = await score([...require('../fixtures/scam-corpus.js').map(t => [1, t]), ...require('../fixtures/benign-corpus.js').map(t => [0, t]), ...await bulwark('dev')]);
  if (process.argv.includes('--fit')) {
    // Smallest threshold whose false-alarm rate on dev genuine messages stays under the band's budget.
    const neg = dev.filter(r => !r.y).map(r => r.s).sort((a, b) => b - a);
    const at = budget => { const k = Math.floor(budget * neg.length); return Math.min(0.99, Math.ceil(((neg[k] ?? 0) + 1e-9) * 100) / 100); };
    console.log('fitted on dev:', JSON.stringify({ strong: at(0.02), moderate: at(0.08), weak: at(0.2) }), `(${neg.length} genuine dev messages)`);
  }
  console.log(`bands in public/ai-local.js: ${JSON.stringify(L.BANDS)}; combined rule: AI band >= ${COMBINE_BAND} AND at least one rule signal`);
  const sets = { dev, heldout: await score(require('../fixtures/ai-heldout.js')), genuine: await score(require('../fixtures/genuine-notifications.js').map(t => [0, t])), bulwark: await score(await bulwark('test')) };
  for (const [name, rows] of Object.entries(sets)) {
    if (!rows.length) continue;
    console.log(`\n${name} (${rows.length})`);
    console.log(`  rules alone          ${fmt(metrics(rows, rulesFlag))}`);
    for (const b of ['weak', 'moderate', 'strong']) console.log(`  AI alone >= ${b.padEnd(8)} ${fmt(metrics(rows, aiAt(b)))}`);
    console.log(`  rules + AI combined  ${fmt(metrics(rows, combined))}`);
    for (const lg of ['Bangla', 'Banglish']) { const r = rows.filter(x => x.lang === lg); if (r.length) console.log(`    ${lg.padEnd(8)} AI>=moderate ${fmt(metrics(r, aiAt('moderate')))} | combined ${fmt(metrics(r, combined))}`); }
    if (process.env.VERBOSE) for (const r of rows.filter(r => combined(r) !== !!r.y || aiAt('moderate')(r) !== !!r.y)) console.log(`     y=${r.y} ai=${r.s.toFixed(2)} rules=${r.rules.verdict} | ${r.t.replace(/\s+/g, " ").slice(0, 70)}`);
  }
})();
