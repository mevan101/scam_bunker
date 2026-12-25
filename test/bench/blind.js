// Scores the blind sets (corpus/blind.js, corpus/blind-visa.js) and prints totals only, so that nobody tunes a rule from the misses.
const { loadRules } = require('./detectors.js');
const NOT_FLAGGED = ['No strong red flags', 'Insufficient evidence'];
const H = loadRules(), flagged = list => list.filter(text => !NOT_FLAGGED.includes(H.analyze({ text, url: '' }).verdict)).length;
const V = require('../../public/shared/visa-core.js');
for (const [name, file] of [['Blind set', 'blind.js'], ['Blind visa / job abroad / admission set', 'blind-visa.js']]) {
  const { scams, genuine, written } = require('./corpus/' + file);
  console.log(`${name} (${written}): ${flagged(scams)} of ${scams.length} scams get a warning, ${flagged(genuine)} of ${genuine.length} genuine messages wrongly flagged`);
  if (file === 'blind-visa.js') console.log(`  "Check this first" card with official sources: shown on ${scams.filter(t => V.topic(t)).length} of ${scams.length} scams, ${genuine.filter(t => V.topic(t)).length} of ${genuine.length} genuine messages (it is not a warning)`);
}
const O = require('../../public/shared/offer-core.js'), L = require('./corpus/blind-letters.js');
const n = (list, f) => list.filter(f).length, is = o => t => O.analyze({ text: t }).outcome === o;
console.log(`Blind offer letters (${L.written}), letter checks alone: ${n(L.fake, is('stop'))} of ${L.fake.length} fake letters say stop, ${n(L.fake, is('check'))} more get a point to check; genuine: ${n(L.genuine, is('stop'))} of ${L.genuine.length} say stop, ${n(L.genuine, is('check'))} get a point to check`);
const warned = t => is('stop')(t) || flagged([t]) > 0;
console.log(`  With the message rules: ${n(L.fake, warned)} of ${L.fake.length} fake letters get a clear warning, ${n(L.genuine, warned)} of ${L.genuine.length} genuine letters do`);
