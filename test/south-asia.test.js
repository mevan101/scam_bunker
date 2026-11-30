// South Asia research phrases (docs/THREATS_SOUTH_ASIA.md appendix) end to end through analyze():
// every should-match phrase of a non-context rule is flagged, no should-not-match or genuine notice is.
const fs = require('fs'), path = require('path'), vm = require('vm');
const ctx = { window: {}, URL }; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../public/scam.js'), 'utf8'), ctx);
const H = ctx.window.DeduceHeuristics, SA = require('./fixtures/south-asia-research.js');
const NOT_FLAGGED = ['No strong red flags', 'Insufficient evidence'];
let fails = 0, flagged = 0, total = 0;
const bad = m => { fails++; console.error('✗ ' + m); };
for (const c of SA) {
  const rule = H.RULES.find(r => r.id === c.id);
  if (!rule) { bad(`missing rule ${c.id}`); continue; }
  if (!rule.plain || !rule.plainBn || !H.ADVICE[rule.advice]) bad(`${c.id}: needs plain, plainBn and a known advice key`);
  for (const s of c.pos) {
    total++; const v = H.analyze({ text: s });
    if (!NOT_FLAGGED.includes(v.verdict)) flagged++;
    else if (!rule.context) bad(`${c.id} should flag: ${s} (${v.verdict})`);
  }
  for (const s of [...c.neg, ...(c.genuine || [])]) { const v = H.analyze({ text: s }); if (!NOT_FLAGGED.includes(v.verdict)) bad(`${c.id} false alarm: ${s} → ${v.verdict} [${v.hits.map(h => h.id)}]`); }
}
const h = H.analyze({ text: SA[0].pos[0] }).hits.find(x => x.id === SA[0].id);
if (!h || !h.plainBn) bad('hits carry plainBn');
console.log(`${fails ? '✗' : '✓'} South Asia research: ${flagged}/${total} should-match phrases flagged, 0 false alarms required`);
process.exit(fails ? 1 : 0);
