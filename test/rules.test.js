// Per-rule unit tests: every rule needs >= 2 should-match and >= 2 should-not-match phrases. Run: npm test
const fs = require('fs'), path = require('path'), vm = require('vm');
const ctx = { window: {}, URL }; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../public/scam.js'), 'utf8'), ctx);
const { RULES } = ctx.window.DeduceHeuristics;
const CASES = require('./fixtures/rule-cases.js');
let fail = 0; const bad = msg => { fail++; console.log('✗ ' + msg); };
const ids = new Set();
for (const r of RULES) {
  if (!r.id) { bad(`rule without id: ${r.label}`); continue; }
  if (ids.has(r.id)) bad(`duplicate rule id ${r.id}`); ids.add(r.id);
  const c = CASES[r.id];
  if (!c || (c.pos || []).length < 2 || (c.neg || []).length < 2) { bad(`${r.id}: needs >= 2 should-match and >= 2 should-not-match phrases`); continue; }
  for (const s of c.pos) if (!r.test(s)) bad(`${r.id} should match: ${s}`);
  for (const s of c.neg) if (r.test(s)) bad(`${r.id} should NOT match: ${s}`);
}
for (const id of Object.keys(CASES)) if (!ids.has(id)) bad(`test cases for unknown rule id ${id}`);
// Platform (for "report it on <platform>") comes from link hosts, the given URL first.
const { analyze } = ctx.window.DeduceHeuristics;
for (const [input, want] of [
  [{ text: 'see https://youtube.com/watch?v=1', url: 'https://t.me/fake_support' }, 'Telegram'],
  [{ text: 'watch https://youtube.com/watch?v=1 then https://t.me/fake_support', url: 'https://t.me/fake_support' }, 'Telegram'],
  [{ text: '', url: 'https://paypal-login-verify.top/x?ref=facebook.com' }, null],
  [{ text: 'hi https://youtube.com/watch?v=1' }, 'YouTube'],
  [{ text: 'join https://t.me/fake_support', url: 'https://youtube.com.watch-now.top/x' }, 'Telegram'],
  [{ text: '', url: 'https://youtube.com.watch-now.top/x' }, null],
  [{ text: '', url: 'https://m.youtube.com/watch?v=1' }, 'YouTube'],
  [{ text: '', url: 'https://web.telegram.org/k/' }, 'Telegram'],
]) { const got = analyze(input).platform; if (got !== want) bad(`platform for ${JSON.stringify(input)}: ${got}, want ${want}`); }
// Brand named in the text but the link goes somewhere else (invented domains).
const brand = t => analyze({ text: t }).hits.some(h => h.id === 'brand-link');
for (const [t, want] of [
  ['Sonali Bank: your account is locked. Verify at sonali-update.org today', true],
  ['HSBC alert: reset your login at https://hsbcbd-reset.com/x', true],
  ['Banglalink offer! Claim 50GB at bl-offerverify24.org', true],
  ['Grameenphone: your bill is ready at https://www.grameenphone.com/bill', false],
  ['Robi: recharge at https://www.robi.com.bd/offers', false],
  ['সতর্কতা: sonali-update.org একটি ভুয়া সাইট, Sonali Bank এমন লিঙ্ক পাঠায় না', false],
  ['My friend Robi said robinhood.com is down again', false],
]) if (brand(t) !== want) bad(`brand-link for "${t}": got ${!want}, want ${want}`);
console.log(`${fail ? '✗' : '✓'} ${RULES.length} rules, ${Object.values(CASES).reduce((a, c) => a + c.pos.length + c.neg.length, 0)} phrases`);
process.exit(fail ? 1 : 0);
