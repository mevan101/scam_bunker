// Trains the tiny wording model (public/shared/wording-model.js) and writes public/shared/wording-model.data.js.
//   node test/bench/train-wording-model.js            train and write
//   node test/bench/train-wording-model.js --check    train again and fail if the committed weights differ
//   node test/bench/train-wording-model.js --export F  write the exact train / validation / test rows as JSON (Colab notebook)
// Deterministic, CPU only, a few seconds. Data is downloaded at run time (never committed):
//   train       Bengali SMS Smishing Dataset, train split (MIT) + the DEV halves of UCI SMS and bulwark-bench-tr (CC BY 4.0)
//   validation  Bengali SMS Smishing Dataset, validation split: picks the threshold (above every harmless message)
//   test        never used here: the Bengali test split, the TEST halves, and every invented corpus in this repo
const fs = require('fs'), path = require('path');
const ds = require('./datasets.js'), W = require('../../public/shared/wording-model.js');
const OUT = path.join(__dirname, '../../public/shared/wording-model.data.js');
const SIZE = 1 << 16, EPOCHS = 12, RATE = 0.5, L2 = 2e-6;
const SPLITS = { train: { n: 4903, sha: 'fdb9b5133d837f644c28801bd19b24af1f398cfe570595f1922942c786becee8' }, validation: { n: 701, sha: 'ca00aef8614d9a0455090f5631ba471fb3b05117d8edcd6408f6d02a7055cdc8' } };

async function rows(split) {
  const { n, sha } = SPLITS[split], pages = [], todo = Array.from({ length: Math.ceil(n / 100) }, (_, i) => i);
  await Promise.all([0, 1, 2].map(async () => { while (todo.length) { const i = todo.shift();
    pages[i] = JSON.parse((await ds.download(`https://datasets-server.huggingface.co/rows?dataset=shariul-islam/bengali-sms-smishing-dataset&config=default&split=${split}&offset=${i * 100}&length=100`, `bn-smishing/${split}-${i * 100}.json`)).toString('utf8')).rows; } }));
  const all = pages.flat().map(r => r.row), got = ds.sha256(Buffer.from(JSON.stringify(all.map(r => [r.label, r.text, r.source]))));
  if (got !== sha) throw new Error(`SHA-256 mismatch for bn-smishing ${split}: expected ${sha}, got ${got}`);
  return all.map(r => ({ label: r.label === 'smish' ? 1 : 0, text: r.text }));
}

async function data() {
  const { corpora: c } = await ds.loadCorpora({ offline: false, only: ['bn-smishing', 'uci-sms', 'bulwark-tr'], log: () => { } });
  for (const k of ['bn-smishing', 'uci-sms', 'bulwark-tr']) if (!c[k]?.length) throw new Error(`${k} could not be loaded`);
  const pick = (k, s) => c[k].filter(x => x.split === s && x.text).map(x => ({ label: x.label, text: x.text }));
  const test = { 'bn-smishing': pick('bn-smishing', 'test'), 'uci-sms': pick('uci-sms', 'test'), 'bulwark-tr': pick('bulwark-tr', 'test') };
  const validation = await rows('validation');
  const held = new Set([...c['bn-smishing'], ...Object.values(test).flat(), ...validation].map(x => ds.norm(x.text)));
  const train = [...await rows('train'), ...pick('uci-sms', 'dev'), ...pick('bulwark-tr', 'dev')].filter(x => !held.has(ds.norm(x.text)));
  return { train, validation, test };
}

// Logistic regression with AdaGrad on binary features scaled by 1/sqrt(count); seeded shuffle, so runs repeat exactly.
function fit(train) {
  const w = new Float32Array(SIZE), g = new Float32Array(SIZE).fill(1e-6), X = train.map(r => W.features(r.text, SIZE)), idx = train.map((_, i) => i);
  let bias = 0, gb = 1e-6, seed = 7;
  const next = () => { seed = (seed + 0x6d2b79f5) >>> 0; let t = seed; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return (t ^ (t >>> 14)) >>> 0; };
  for (let e = 0; e < EPOCHS; e++) {
    for (let i = idx.length - 1; i > 0; i--) { const j = next() % (i + 1); [idx[i], idx[j]] = [idx[j], idx[i]]; }
    for (const i of idx) {
      const x = X[i]; if (!x.length) continue; const n = 1 / Math.sqrt(x.length); let z = bias; for (const k of x) z += w[k] * n;
      const d = W.sigmoid(z) - train[i].label; gb += d * d; bias -= RATE * d / Math.sqrt(gb);
      for (const k of x) { const q = d * n + L2 * w[k]; g[k] += q * q; w[k] -= RATE * 0.4 * q / Math.sqrt(g[k]); }
    }
  }
  // 8-bit weights: clip the rare extreme values so ordinary ones keep their precision.
  const mags = [...w].map(Math.abs).sort((a, b) => a - b), top = mags[Math.floor(mags.length * 0.9995)], scale = top / 127;
  return { weights: Int8Array.from(w, v => Math.max(-127, Math.min(127, Math.round(v / scale)))), scale: +scale.toPrecision(8), bias: +bias.toPrecision(8) };
}

module.exports = { data, fit };
if (require.main === module) (async () => {
  const d = await data(), ex = process.argv.indexOf('--export');
  if (ex > 0) {
    // Held-out rows also carry what the shipped engine says, so the notebook can compare like with like:
    // rules = the rules alone warn, now = the rules plus this tiny model warn, sign = a rule sign another model may back up.
    const { loadRules } = require('./detectors.js'), QUIET = ['No strong red flags', 'Insufficient evidence'];
    const now = loadRules(); process.env.WORDING = '0'; const rules = loadRules(), context = new Set(rules.RULES.filter(r => r.context).map(r => r.id));
    const warns = v => !QUIET.includes(v.verdict);
    const mark = r => { const a = rules.analyze({ text: r.text, url: r.url }); return { ...r, rules: warns(a), now: warns(now.analyze({ text: r.text, url: r.url })), sign: a.hits.some(h => !context.has(h.id)) || a.links.some(l => l.risk >= 10) }; };
    const blind = require('./corpus/blind.js'); // scored only, never trained on
    const test = { ...d.test, blind: [...blind.scams.map(text => ({ label: 1, text })), ...blind.genuine.map(text => ({ label: 0, text }))], genuine: require('../fixtures/genuine-notifications.js').map(text => ({ label: 0, text })), invented: ds.invented().filter(x => x.text).map(x => ({ label: x.label, text: x.text, url: x.url })) };
    fs.writeFileSync(process.argv[ex + 1], JSON.stringify({ train: d.train, validation: d.validation, test: Object.fromEntries(Object.entries(test).map(([k, v]) => [k, v.map(mark)])) }));
    return console.log(`wrote ${process.argv[ex + 1]}`);
  }
  const m = fit(d.train), worst = Math.max(...d.validation.filter(r => !r.label).map(r => W.score(m, r.text)));
  m.threshold = Math.ceil(Math.max(0.5, worst) * 1000 + 1e-6) / 1000;
  const js = `// Generated by test/bench/train-wording-model.js. Do not edit. Data sources, licences and results: docs/WORDING_MODEL.md.\n(typeof window !== 'undefined' ? window : globalThis).ScamBunkerWording.load(${JSON.stringify({ version: 1, threshold: m.threshold, bias: m.bias, scale: m.scale, weights: Buffer.from(m.weights).toString('base64') })});\n`;
  console.log(`trained on ${d.train.length} messages, threshold ${m.threshold}, ${Math.round(js.length / 1024)} KB`);
  if (process.argv.includes('--check')) { if (fs.readFileSync(OUT, 'utf8') !== js) { console.error('✗ committed weights differ from a fresh training run'); process.exit(1); } return console.log('✓ committed weights reproduce'); }
  fs.writeFileSync(OUT, js);
})().catch(e => { console.error(e.message); process.exit(1); });
