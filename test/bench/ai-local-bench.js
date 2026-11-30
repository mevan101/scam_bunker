// Measures the on-device AI classifier (public/ai-local.js) on labelled invented messages.
// Not part of `npm test`: it downloads the ~343 MB model. The repo stays zero-dependency, so transformers.js is
// installed outside it, at the same version the browser loads from jsDelivr:
//   mkdir -p ~/aibench && cd ~/aibench && npm i @huggingface/transformers@4.3.2
//   TRANSFORMERS=~/aibench/node_modules/@huggingface/transformers node test/bench/ai-local-bench.js [dev|heldout|all]
// dev     = test/fixtures/scam-corpus.js + benign-corpus.js (used to choose the labels mapping and thresholds)
// heldout = test/fixtures/ai-heldout.js (never used for tuning; these are the numbers to report)
const fs = require('fs'), path = require('path'), vm = require('vm'), os = require('os');
const root = path.join(__dirname, '..', '..');
const ctx = { console }; ctx.globalThis = ctx; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(root, 'public/ai-local.js'), 'utf8'), ctx);
const L = ctx.ScamBunkerAILocal;

const sets = {
  dev: () => [...require('../fixtures/scam-corpus.js').map(t => [1, t]), ...require('../fixtures/benign-corpus.js').map(t => [0, t])],
  heldout: () => require('../fixtures/ai-heldout.js')
};
const lang = t => /[\u0980-\u09FF]/.test(t) ? 'Bangla' : /\b(ami|apni|apnar|bhai|apu|taka|kore|theke|bolchi|pathan)\b/i.test(t) ? 'Banglish' : 'English';

function metrics(rows, th) {
  const tp = rows.filter(r => r.y && r.s >= th).length, fp = rows.filter(r => !r.y && r.s >= th).length;
  const pos = rows.filter(r => r.y).length, neg = rows.length - pos;
  return { n: rows.length, pos, neg, tp, fp, precision: tp / Math.max(1, tp + fp), recall: tp / Math.max(1, pos), fpr: fp / Math.max(1, neg) };
}
const fmt = m => `P ${(m.precision * 100).toFixed(1)}%  R ${(m.recall * 100).toFixed(1)}%  FPR ${(m.fpr * 100).toFixed(1)}%  (${m.tp}/${m.pos} scams, ${m.fp}/${m.neg} benign flagged)`;

(async () => {
  const dir = process.env.TRANSFORMERS;
  if (!dir) { console.error('Set TRANSFORMERS to an installed @huggingface/transformers@4.3.2 (see header).'); process.exit(2); }
  const { pipeline, env } = await import(require.resolve(path.resolve(dir.replace(/^~/, os.homedir()))));
  env.cacheDir = process.env.MODEL_CACHE || path.join(os.homedir(), '.cache', 'scambunker-ai');
  const clf = await pipeline('text-classification', L.CLASSIFIER.repo, { dtype: L.CLASSIFIER.dtype });
  const which = process.argv[2] || 'heldout';
  for (const name of which === 'all' ? ['dev', 'heldout'] : [which]) {
    const rows = [];
    const t0 = Date.now();
    for (const [y, t] of sets[name]()) rows.push({ y, t, s: L.scoreFrom(await clf(t.slice(0, 4000), { top_k: null })).scam, lang: lang(t) });
    console.log(`\n${name}: ${rows.length} messages, ${((Date.now() - t0) / rows.length).toFixed(0)} ms/message (Node, CPU)`);
    for (const th of [L.UNSURE, L.FLAG, 0.7, 0.9]) console.log(`  score >= ${th}: ${fmt(metrics(rows, th))}${th === L.FLAG ? '   <- FLAG' : ''}`);
    for (const lg of ['English', 'Bangla', 'Banglish']) { const r = rows.filter(x => x.lang === lg); if (r.length) console.log(`  ${lg.padEnd(8)} @${L.FLAG}: ${fmt(metrics(r, L.FLAG))}`); }
    if (process.env.VERBOSE) for (const r of rows.filter(r => (r.s >= L.FLAG) !== !!r.y)) console.log(`   miss y=${r.y} ${r.s.toFixed(2)} ${r.t.slice(0, 80)}`);
  }
})();
