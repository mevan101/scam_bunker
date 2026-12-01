#!/usr/bin/env node
// Writes public/shared/ensemble-weights.json: logistic-regression weights combining the rule score (and the rule engine's own flag) with a classifier probability.
//   node test/bench/fit-ensemble.js                                 no classifier yet: stub weights (rules only, same decision boundary as the rule engine)
//   node test/bench/fit-ensemble.js --classifier path/provider.js   fit on half of every corpus (deterministic split by message content), evaluate on the other half
//   --offline  invented corpus only   --out path  output file   --rules path/to/scam.js
// PRODUCT.md: the ensemble ships only if it beats the best single layer on held-out data; the output records that as "ship".
const fs = require('fs'), path = require('path');
const { loadCorpora, splitOf } = require('./datasets.js');
const { rules, resolve, sigmoid, featureValue } = require('./detectors.js');
const { confusion } = require('./metrics.js');

const FEATURES = ['rules', 'rules.flagged', 'classifier'];

// Batch gradient descent with L2; features are already in 0..1. Deterministic (zero init, fixed steps).
function fitLogistic(X, y, { l2 = 1e-3, lr = 0.5, epochs = 3000, balance = true } = {}) {
  const d = X[0].length, w = new Array(d).fill(0); let b = 0;
  const pos = y.filter(Boolean).length, neg = y.length - pos;
  const cw = y.map(v => balance ? (v ? y.length / (2 * pos) : y.length / (2 * neg)) : 1);
  for (let e = 0; e < epochs; e++) {
    const gw = new Array(d).fill(0); let gb = 0;
    for (let i = 0; i < X.length; i++) { let z = b; for (let j = 0; j < d; j++) z += w[j] * X[i][j]; const g = (sigmoid(z) - y[i]) * cw[i]; for (let j = 0; j < d; j++) gw[j] += g * X[i][j]; gb += g; }
    for (let j = 0; j < d; j++) w[j] -= lr * (gw[j] / X.length + l2 * w[j]); b -= lr * gb / X.length;
  }
  return { w, b };
}

const f1At = (scores, y, t) => confusion(scores.map((s, i) => ({ label: y[i], flagged: s >= t })));

function stub() {
  // Reproduces the rule engine's own decisions exactly: flagged -> sigmoid(5) = 0.993, strong -> sigmoid(7) = 0.999, otherwise 0.007.
  return { version: 1, stub: true, generatedBy: 'test/bench/fit-ensemble.js', note: 'No classifier yet: rules only. Re-run with --classifier once public/ai-local.js exists.',
    features: { 'rules.flagged': 10, 'rules.strong': 2 }, bias: -5, threshold: 0.5, strongThreshold: 0.995, ship: false };
}

// Same DEV / TEST split as the benchmark report (DATASETS.md): the ensemble is fitted on DEV and judged on TEST.
const isTrain = it => splitOf(it.text, it.url) === 'dev';

async function fit({ classifier, offline, rulesFile }) {
  const { corpora } = await loadCorpora({ offline });
  const r = rules(rulesFile), c = await resolve(classifier);
  const rows = [];
  for (const items of Object.values(corpora)) for (const it of items) {
    const parts = { rules: await r.predict(it), classifier: await c.predict(it) };
    // Split on message content, not row id, so repeated messages (UCI has hundreds) never straddle train and held-out.
    rows.push({ train: isTrain(it), y: it.label, x: FEATURES.map(k => featureValue(parts, k)), rulesFlagged: parts.rules.flagged });
  }
  const tr = rows.filter(x => x.train), te = rows.filter(x => !x.train);
  const m = fitLogistic(tr.map(x => x.x), tr.map(x => x.y));
  const yt = te.map(x => x.y), ens = te.map(x => sigmoid(x.x.reduce((z, v, j) => z + m.w[j] * v, m.b)));
  const evalRules = f1At(te.map(x => +x.rulesFlagged), yt, 0.5), evalClf = f1At(te.map(x => x.x[2]), yt, 0.5), evalEns = f1At(ens, yt, 0.5);
  return { version: 1, stub: false, generatedBy: 'test/bench/fit-ensemble.js', classifier: c.label,
    features: Object.fromEntries(FEATURES.map((k, j) => [k, +m.w[j].toFixed(4)])), bias: +m.b.toFixed(4), threshold: 0.5, strongThreshold: 0.8,
    heldOut: { n: te.length, f1: { rules: evalRules.f1, classifier: evalClf.f1, ensemble: evalEns.f1 }, fpr: { rules: evalRules.fpr, classifier: evalClf.fpr, ensemble: evalEns.fpr } },
    ship: evalEns.f1 > Math.max(evalRules.f1, evalClf.f1) };
}

async function main() {
  const a = process.argv.slice(2), opt = k => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : null; };
  const out = path.resolve(opt('--out') || path.join(__dirname, '../../public/shared/ensemble-weights.json'));
  const w = opt('--classifier') ? await fit({ classifier: opt('--classifier'), offline: a.includes('--offline'), rulesFile: opt('--rules') || undefined }) : stub();
  fs.writeFileSync(out, JSON.stringify(w, null, 2) + '\n');
  console.log(`wrote ${path.relative(process.cwd(), out)}${w.stub ? ' (stub: rules only)' : `; held-out F1 rules ${w.heldOut.f1.rules?.toFixed(3)}, classifier ${w.heldOut.f1.classifier?.toFixed(3)}, ensemble ${w.heldOut.f1.ensemble?.toFixed(3)}; ship=${w.ship}`}`);
}

if (require.main === module) main().catch(e => { console.error(e); process.exit(2); });
module.exports = { fitLogistic, stub, FEATURES, isTrain };
