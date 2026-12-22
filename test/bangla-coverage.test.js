// Bangla readers get the same detail as English readers: a specific reason for every rule, and every "already paid" step.
const assert = require('assert'), fs = require('fs'), path = require('path'), vm = require('vm');
const read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const ctx = { window: {}, URL }; vm.createContext(ctx);
for (const f of ['public/i18n.js', 'public/scam.js', 'public/shared/plain-words.js']) vm.runInContext(read(f), ctx);
const I = ctx.window.ScamBunkerI18n, P = ctx.window.ScamBunkerPlain, en = JSON.parse(read('public/locales/en.json')), bn = JSON.parse(read('public/locales/bn.json'));
I.add('en', en); I.add('bn', bn); I.use('bn');
const general = new Set(Object.entries(bn).filter(([k]) => k.startsWith('why.')).map(([, v]) => v));
const vague = [...ctx.window.DeduceHeuristics.RULES].filter(r => { const s = P.plainFor(r); return !/[\u0980-\u09FF]/.test(s) || (general.has(s) && !I.has(`plain.${r.id.replace(/^bn-/, '')}`)); }).map(r => r.id);
assert.deepStrictEqual(vague, [], 'rules without a specific Bangla reason (add plainBn or plain.<id> in bn.json)');

const R = require('../public/shared/report-routes.js');
for (const country of [...Object.keys(R.ROUTES.countries), R.NONE]) for (const rail of R.RAILS) {
  const p = R.paidSteps(country, rail, null);
  for (const key of [p.warningKey, ...p.steps.map(s => s.key), ...p.steps.flatMap(s => (s.links || []).map(l => l.labelKey).filter(Boolean))]) assert.ok(en[key] && bn[key], `${country}/${rail}: ${key} is missing from the locale files`);
  for (const s of p.steps) for (const v of [...en[s.key].matchAll(/\{(\w+)\}/g)].map(m => m[1])) assert.ok(v === 'list' ? s.providers || s.names : s.vars && v in s.vars, `${s.key}: {${v}} has a value`);
}
console.log(`✓ Bangla: a specific reason for all ${ctx.window.DeduceHeuristics.RULES.length} rules, and every "already paid" step`);
