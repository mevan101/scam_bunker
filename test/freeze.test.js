// A pasted message must never freeze the page. 5,000 digits in a row once took 14 seconds and 20,000 never finished, because
// many rules looked for an open-ended run of digits from every starting point.
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const ctx = { window: {}, URL }; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../public/scam.js'), 'utf8'), ctx);
const { analyze } = ctx.window.DeduceHeuristics;
const LIMIT = 5000, N = 12000; // well under a second on a laptop; the limit leaves room for a busy test machine
const seeds = ['1', '1,', '৳1', '১', '$1,', '1 ', 'a.', 'a-', '@a', 'verify ', 'bkash ', 'account ', 'won ', 'টাকা ', 'https://a.', '\n', '\u200b'];
let worst = [0];
for (const s of seeds) {
  const t0 = Date.now(); analyze({ text: s.repeat(Math.ceil(N / s.length)), url: '' }); const ms = Date.now() - t0;
  assert(ms < LIMIT, `${N} characters of ${JSON.stringify(s)} took ${ms} ms`); if (ms > worst[0]) worst = [ms, s];
}
const t0 = Date.now(), long = analyze({ text: `see https://${'a-'.repeat(4000)}.com/pay`, url: `https://${'a.'.repeat(1500)}com/` });
assert(Date.now() - t0 < LIMIT, 'over-long addresses are refused, not analysed');
assert(long.links.length && long.links.every(l => l.flags.includes('Malformed URL')), 'and are reported as malformed');
// "ফি" (fee) is a word of its own, not the middle of "অফিসে" (at the office) or the start of "ফিরে" (back).
for (const text of ['সরকারি অনুদানের তালিকা উপজেলা অফিসে টানানো হয়েছে', 'ভিসার কাগজ অফিসে জমা দিয়েছি, ফিরে এসে কথা বলব']) assert.equal(analyze({ text, url: '' }).hits.length, 0, text);
console.log(`✓ no freeze: ${seeds.length} repeated patterns of ${N} characters, slowest ${worst[0]} ms (${JSON.stringify(worst[1])})`);
