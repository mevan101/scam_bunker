// South Asia research phrases (docs/THREATS_SOUTH_ASIA.md appendix) and the Bangla / Banglish parity pack end to end through analyze():
// every should-match phrase of a non-context rule is flagged, no should-not-match or genuine notice is.
const fs = require('fs'), path = require('path'), vm = require('vm');
const ctx = { window: {}, URL }; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../public/scam.js'), 'utf8'), ctx);
const H = ctx.window.DeduceHeuristics, SA = [...require('./fixtures/south-asia-research.js'), ...require('./fixtures/bangla-parity.js')];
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
console.log(`${fails ? '✗' : '✓'} South Asia + Bangla parity: ${flagged}/${total} should-match phrases flagged, 0 false alarms required`);
// English text is left to the English rules, so one message does not score both wrong-number-invest and its Bangla twin.
if (H.RULES.find(r => r.id === 'bn-wrong-number-invest').test('Wrong number? I work in crypto.')) bad('bn-wrong-number-invest fires on English text');
for (const t of ['Sorry wrong number. আমি লাভলী, আপনি কেমন আছেন?']) if (H.RULES.find(r => r.id === 'bn-wrong-number-invest').test(t)) bad(`bn-wrong-number-invest reads a name as profit: ${t}`);
{ const hits = H.analyze({ text: 'Hello, is this Anna? Sorry wrong number. I trade crypto with my uncle, 3% daily. Apni ki crypto trading koren?' }).hits.map(h => h.id);
  if (hits.includes('wrong-number-invest') && hits.includes('bn-wrong-number-invest')) bad('wrong-number pitch counted by both the English and the Bangla rule'); }
// Comment-ring testimonials in Bangla / Banglish count as a coordination signal, like the English one.
for (const t of ['আমি ২০ হাজার টাকা লাভ পেয়েছি করিম স্যারের মাধ্যমে', 'Ami 3 din e 20k profit korsi, thanks @karim.trader']) if (!H.analyze({ text: t }).coordination.length) bad(`testimonial signal: ${t}`);
for (const t of ['Ami 500 taka tulechi ATM theke', 'ধন্যবাদ ভাই, পার্সেল পেয়েছি']) if (H.analyze({ text: t }).coordination.length) bad(`no testimonial signal: ${t}`);
process.exit(fails ? 1 : 0);
