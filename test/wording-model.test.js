// The tiny wording model (public/shared/wording-model.js): it may only back up a sign the rules found, and never call something a scam.
const assert = require('assert'), fs = require('fs'), path = require('path'), vm = require('vm');
const read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const load = files => { const ctx = { window: {}, URL, Buffer }; vm.createContext(ctx); files.forEach(f => vm.runInContext(read(f), ctx)); return ctx.window; };
const MODEL = ['public/shared/wording-model.js', 'public/shared/wording-model.data.js'];
const withModel = load([...MODEL, 'public/scam.js']), without = load(['public/scam.js']), W = withModel.ScamBunkerWording;

assert.strictEqual(W.model.weights.length, 65536);
assert.ok(W.model.weights.some(v => v < 0) && W.model.weights.some(v => v > 0), 'weights decode as signed bytes');
assert.ok(W.model.threshold >= 0.8, 'high threshold');
assert.strictEqual(W.score(W.model, ''), 0);
assert.strictEqual(W.prep('Pay ৫০০ at https://a.example/x NOW'), 'pay 000 at <u> now');

const all = [...require('./fixtures/genuine-notifications.js'), ...require('./fixtures/benign-corpus.js'), ...require('./fixtures/scam-corpus.js')];
const inv = require('./bench/datasets.js').invented().map(x => x.text).filter(Boolean);
const QUIET = ['No strong red flags', 'Insufficient evidence']; let lifted = 0;
for (const text of new Set([...all, ...inv])) {
  const a = without.DeduceHeuristics.analyze({ text }), b = withModel.DeduceHeuristics.analyze({ text });
  if (a.verdict === b.verdict) { assert.strictEqual(a.score, b.score, text); continue; }
  lifted++;
  assert.ok(QUIET.includes(a.verdict) && b.verdict === 'Suspicious', `only lifts a quiet result to Suspicious: ${text}`);
  assert.ok(a.hits.length || a.links.some(l => l.risk >= 10), `needs a sign from the rules: ${text}`);
  const h = b.hits.find(x => x.id === 'wording-model');
  assert.ok(h && h.weight < 14 && h.match && text.includes(h.match), `weak sign that quotes the message: ${text}`);
  assert.ok(h.plain && /[\u0980-\u09FF]/.test(h.plainBn));
}
assert.ok(lifted > 0, 'the model does something');
for (const text of require('./fixtures/genuine-notifications.js')) assert.ok(QUIET.includes(withModel.DeduceHeuristics.analyze({ text }).verdict), `genuine notice stays quiet: ${text}`);
// Wording alone, with no rule sign, changes nothing; and the engine works when the model is missing.
withModel.ScamBunkerWording = { check: () => ({ score: 1, match: 'x' }) };
assert.strictEqual(withModel.DeduceHeuristics.analyze({ text: 'See you at the library after class, bring the blue notebook please' }).verdict, 'No strong red flags');
console.log(`✓ wording model: ${lifted} quiet results lifted to Suspicious, none further`);
