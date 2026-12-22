// Detector adapters for the benchmark. A detector is { id, label, predict(item) -> { score 0..1, flagged, strong?, category?, reasons? } }.
// Any provider that follows the ScamBunker.ai contract in docs/PRODUCT.md (classify(text, { lang }) -> { scam: 0..1, labels, model })
// can be wrapped with fromProvider(); an ensemble combines detectors with public/shared/ensemble-weights.json.
const fs = require('fs'), path = require('path'), vm = require('vm');

const NOT_FLAGGED = ['No strong red flags', 'Insufficient evidence'], STRONG = ['Likely scam', 'Scam'];

function loadRules(file) {
  file ||= path.join(__dirname, '../../public/scam.js');
  const ctx = { window: {}, URL, Buffer }; vm.createContext(ctx);
  // The wording model ships with the rules in the browser and the bot, so the benchmark scores them together (WORDING=0: rules only).
  if (process.env.WORDING !== '0') for (const f of ['wording-model.js', 'wording-model.data.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '../../public/shared', f), 'utf8'), ctx, { filename: f });
  vm.runInContext(fs.readFileSync(file, 'utf8'), ctx, { filename: file });
  return ctx.window.DeduceHeuristics;
}

function rules(file) {
  const H = loadRules(file);
  return { id: 'rules', label: `Rule engine (${path.relative(process.cwd(), file || path.join(__dirname, '../../public/scam.js'))})`,
    predict(item) {
      const v = H.analyze({ text: item.text, url: item.url });
      return { score: v.score / 100, flagged: !NOT_FLAGGED.includes(v.verdict), strong: STRONG.includes(v.verdict), category: v.category, verdict: v.verdict,
        reasons: [...v.hits.map(h => h.id), ...v.links.filter(l => l.risk).map(l => `link:${l.risk}`), ...v.coordination.map(() => 'coordination')] };
    } };
}

function fromProvider(provider, { threshold = 0.5, strongThreshold = 0.8 } = {}) {
  return { id: provider.id, label: provider.label || provider.id, async predict(item) {
    const r = await provider.classify([item.text, item.url].filter(Boolean).join('\n'), { lang: item.lang });
    const top = Object.entries(r.labels || {}).sort((a, b) => b[1] - a[1])[0];
    return { score: r.scam, flagged: r.scam >= threshold, strong: r.scam >= strongThreshold, category: top?.[0], model: r.model };
  } };
}

const sigmoid = z => 1 / (1 + Math.exp(-z));
const featureValue = (parts, k) => { const [id, kind] = k.split('.'), p = parts[id]; return !p ? 0 : kind ? +!!p[kind] : p.score; };
// weights: { bias, threshold, strongThreshold, features: { <feature>: weight } }. Features per member detector:
// '<id>' = its score (0..1), '<id>.flagged' / '<id>.strong' = its own decisions (0 / 1).
function ensemble(members, weights) {
  return { id: 'ensemble', label: `Ensemble (${Object.keys(weights.features).join(' + ')})`, async predict(item) {
    const parts = {}; for (const m of members) parts[m.id] = await m.predict(item);
    let z = weights.bias; for (const [k, w] of Object.entries(weights.features)) z += w * featureValue(parts, k);
    const p = sigmoid(z), base = parts.rules || Object.values(parts)[0];
    return { score: p, flagged: p >= weights.threshold, strong: p >= (weights.strongThreshold ?? 0.8), category: base.category, reasons: base.reasons };
  } };
}

// Resolves --detector: 'rules', 'ensemble', or a path to a module exporting a detector ({ predict }) or a provider ({ classify }).
async function resolve(spec, { rulesFile, classifier, weightsFile } = {}) {
  if (!spec || spec === 'rules') return rules(rulesFile);
  const fromModule = async file => {
    let m = require(path.resolve(file)); if (typeof m === 'function') m = await m(); if (m.default) m = m.default;
    if (m.predict) return m;
    if (m.classify) return fromProvider(m);
    throw new Error(`${file} exports neither predict() nor classify()`);
  };
  if (spec === 'ensemble') {
    const w = JSON.parse(fs.readFileSync(weightsFile || path.join(__dirname, '../../public/shared/ensemble-weights.json'), 'utf8'));
    const members = [rules(rulesFile)]; if (classifier) members.push({ ...(await fromModule(classifier)), id: 'classifier' });
    return ensemble(members, w);
  }
  return fromModule(spec);
}

module.exports = { rules, fromProvider, ensemble, resolve, loadRules, sigmoid, featureValue };
