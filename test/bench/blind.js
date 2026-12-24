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
