// Scores the blind set (corpus/blind.js) and prints totals only, so that nobody tunes a rule from the misses.
const { loadRules } = require('./detectors.js'), { scams, genuine, written } = require('./corpus/blind.js');
const NOT_FLAGGED = ['No strong red flags', 'Insufficient evidence'];
const H = loadRules(), flagged = list => list.filter(text => !NOT_FLAGGED.includes(H.analyze({ text, url: '' }).verdict)).length;
console.log(`Blind set (${written}): ${flagged(scams)} of ${scams.length} scams get a warning, ${flagged(genuine)} of ${genuine.length} genuine messages wrongly flagged`);
