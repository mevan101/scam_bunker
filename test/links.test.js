// The link checker (scam.js analyzeUrl): real organisations are never called fake, throwaway tricks are caught, every reason
// has plain words in both languages, and a clean address is never presented as low risk.
const assert = require('assert'), fs = require('fs'), path = require('path'), vm = require('vm');
const read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const ctx = { window: {}, URL }; vm.createContext(ctx);
for (const f of ['public/i18n.js', 'public/scam.js', 'public/shared/plain-words.js']) vm.runInContext(read(f), ctx);
const H = ctx.window.DeduceHeuristics, P = ctx.window.ScamBunkerPlain, I = ctx.window.ScamBunkerI18n;
I.add('en', JSON.parse(read('public/locales/en.json'))); I.add('bn', JSON.parse(read('public/locales/bn.json')));
const quiet = v => ['No strong red flags', 'Insufficient evidence'].includes(v.verdict);
const judge = u => H.analyze({ text: '', url: u });

const genuine = require('./fixtures/genuine-links.js');
for (const u of genuine) {
  const v = judge(u), flags = [...v.links[0].flags];
  assert.ok(quiet(v), `${u} is genuine but got "${v.verdict}" (${flags.join('; ')})`);
  assert.ok(!flags.some(f => /Uses brand name|Look-alike|One letter|used as the start|Random-looking|Deep subdomain/.test(f)), `${u} is genuine but got: ${flags.join('; ')}`);
}

// Invented addresses, one per trick, and what the first (strongest) reason is about.
const fakes = {
  'https://dutchbanglabank.top/login': /brand|look-alike/i, 'https://paypal.xyz/signin': /brand|look-alike/i, 'https://irs-refund.example-claims.com/verify': /brand|look-alike/i,
  'https://applesupport-login.com/': /brand|look-alike/i, 'https://firstbank.com.secure-check.top/login': null,
  'https://cuenta-cliente.web.app/': /free hosting/, 'https://s.id/bank-verification': /short link/i,
  'https://garden-club.example.org/wp-includes/js/pay/index.php': /system folders/, 'https://garden-club.example.org/wp-content/themes/old/step1.php': /system folders/,
  'https://paypal.com.account-check.top/login': /brand|look-alike|used as the start/i,
};
for (const [u, re] of Object.entries(fakes)) {
  const v = judge(u); assert.ok(!quiet(v), `${u} should raise a warning (risk ${v.links[0].risk}: ${v.links[0].flags.join('; ')})`);
  if (re) assert.match(v.links[0].flags[0], re, u);
}

// Every reason the checker can give has its own sentence, so no technical English reaches a reader.
const all = [...read('public/scam.js').match(/function analyzeUrl[\s\S]*?\n  }\n/)[0].matchAll(/(?:add\([^\n]*?, |flags\.push\()(['`])(.+?)\1\)/g)].map(m => m[2].replace(/\$\{[^}]*\}/g, 'x'));
assert.ok(all.length >= 25, `found ${all.length} reasons`);
for (const lang of ['en', 'bn']) { I.use(lang); for (const f of all) assert.notStrictEqual(P.plainLinkFlag(f), `${f}.`, `${lang}: no plain sentence for "${f}"`); }
I.use('en');

// A clean address on its own: "can't tell", risk not known, and no reassuring badge.
const asCase = (text, url) => ({ text, url: url || '', heuristics: H.analyze({ text, url: url || '' }) });
for (const c of [asCase('', 'https://www.example.org/'), asCase('https://www.example.org/news')]) {
  const copy = P.verdictCopy(c.heuristics, c);
  assert.strictEqual(copy.tone, 'info'); assert.strictEqual(copy.riskWord, 'Unknown'); assert.match(copy.title, /address alone/);
  assert.ok(!P.plainReasons(c).some(r => r.weight === 'ok'), 'no reassuring badge for a page nobody opened');
}
const msg = asCase('See you at the library after class, the reading list is at https://www.example.org/list');
assert.doesNotMatch(P.verdictCopy(msg.heuristics, msg).title, /address alone/);
console.log(`✓ links: ${genuine.length} genuine addresses pass, ${Object.keys(fakes).length} tricks caught, ${all.length} reasons in plain words, clean links are not "low risk"`);
