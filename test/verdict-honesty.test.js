// Verdict honesty (docs/COMPETITORS.md §4 items 1 and 2): the Simple headline never contradicts the reasons,
// and too little input gets "We couldn't tell from this alone". Invented examples only. Run: npm test
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const ROOT = path.join(__dirname, '..');
const ctx = { window: {}, URL }; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'public/i18n.js'), 'utf8'), ctx);
ctx.window.ScamBunkerI18n.add('en', JSON.parse(fs.readFileSync(path.join(ROOT, 'public/locales/en.json'), 'utf8')));
for (const f of ['public/scam.js', 'public/shared/plain-words.js', 'public/simple.js']) vm.runInContext(fs.readFileSync(path.join(ROOT, f), 'utf8'), ctx);
const H = ctx.window.DeduceHeuristics, S = ctx.window.ScamBunkerSimple;
const app = fs.readFileSync(path.join(ROOT, 'public/app.js'), 'utf8');
const at = app.indexOf('const SAMPLES = {');
const SAMPLES = vm.runInNewContext('(' + app.slice(at + 16, app.indexOf('\n  };', at) + 4) + ')');
const check = (text, url = '') => {
  const h = H.analyze({ text, url }), c = { text, url, heuristics: h, platform: h.platform }, v = { verdict: h.verdict, category: h.category, risk: h.score };
  return { h, c, v, vc: S.verdictCopy(v, c), reasons: S.plainReasons(c), acts: S.plainActions(c, v), checks: S.selfChecks(c, v) };
};
const FACTCHECK = /existing fact-checks/;
const REASSURING = 'We didn’t find known scam patterns';

// ---- Item 1 ----
// A single moderate rule (parcel-lure) with no fee demand: the engine stays calm, Simple mode must still warn.
const parcel = check('Your package could not be delivered. The address is incomplete, please update it.');
assert.strictEqual(parcel.v.verdict, 'No strong red flags', 'parcel: engine verdict unchanged');
const parcelFee = check('Your parcel is on hold. Scan the QR code to pay the 1.99 redelivery fee.');
assert.strictEqual(parcelFee.v.verdict, 'Suspicious', 'a held parcel plus a fee is judged suspicious by the engine itself');
assert(parcel.reasons.some(r => r.weight === 'moderate'), 'parcel: has a moderate reason');
assert.strictEqual(parcel.vc.title, 'We found a warning sign, but not enough to call it a scam', 'parcel: warning title');
assert.strictEqual(parcel.vc.sub, 'Check it through a channel you trust before you pay, click or reply.', 'parcel: warning sub-line');
assert.strictEqual(parcel.vc.tone, 'warn'); assert.strictEqual(parcel.vc.toneWord, 'Warning');
assert(['Medium', 'High', 'Very high'].includes(parcel.vc.riskWord), `parcel: risk at least Medium (${parcel.vc.riskWord})`);
console.log('✓ item 1: undelivered-parcel text → warning title, risk', parcel.vc.riskWord);

const weakOnly = check('Type AMEN if you believe, and share this with everyone you love today.');
assert.strictEqual(weakOnly.v.verdict, 'No strong red flags', 'weak-only: engine verdict unchanged');
assert(weakOnly.reasons.length && weakOnly.reasons.every(r => r.weight === 'weak'), `weak-only: only weak reasons (${weakOnly.reasons.map(r => r.weight)})`);
assert.strictEqual(weakOnly.vc.title, 'We found a warning sign, but not enough to call it a scam', 'weak-only: a weak rule match is still a warning sign');
console.log('✓ item 1: a weak-only rule match → warning title');

const benign = check('Hey, are we still on for lunch on Thursday at the usual place?');
assert.strictEqual(benign.vc.title, REASSURING, 'reassuring title kept when every reason is ok/info');
assert(benign.reasons.every(r => ['ok', 'info'].includes(r.weight)));
console.log('✓ item 1: all-ok reasons keep the no-pattern title');

// No match never implies safety: neutral tone, honest sub-line, no green 'ok' tone anywhere.
assert.strictEqual(benign.vc.tone, 'none', 'no-match tone is neutral');
assert.strictEqual(benign.vc.toneWord, 'No known pattern');
assert.strictEqual(benign.vc.sub, 'That doesn’t mean it’s safe. Scams change fast — if it asks for money, a code, or urgency, verify through a channel you trust.');
for (const verdict of ['No strong red flags', 'Likely legitimate']) assert.strictEqual(S.verdictCopy({ verdict, risk: 0 }, benign.c).tone, 'none', verdict);
assert(!/Looks OK|No warning signs found/.test(fs.readFileSync(path.join(ROOT, 'public/locales/en.json'), 'utf8')), 'no reassuring wording left in en.json');
assert.strictEqual(benign.vc.riskWord, 'Unknown', 'no match is not a measured low risk');
assert(!benign.reasons.some(r => r.weight === 'ok'), 'and its reason is not filed under Reassuring');
console.log('✓ no-match result: risk not known, neutral tone, “doesn’t mean it’s safe” sub-line');

// verdictCopy + plainReasons together never pair the reassuring title with a moderate/strong/proof reason.
const ALARM = ['moderate', 'strong', 'proof', 'weak'];
const pairs = [];
const corpus = [...Object.values(SAMPLES).map(s => [s.text || '', s.url || '']), ...[
  'Your parcel is on hold. Scan the QR code to pay the 1.99 redelivery fee.',
  'ফ্রি ভিসা! মালয়েশিয়ায় চাকরি, বেতন ৮০,০০০ টাকা। আজই যোগাযোগ করুন।',
  'Hey, are we still on for lunch on Thursday at the usual place?', 'hello', 'Hi Mum, this is my new number',
  'Congratulations, you have won a prize. Reply to claim it.', 'Your account will be closed today.',
].map(t => [t, ''])];
for (const [text, url] of corpus) {
  const h = H.analyze({ text, url }), c = { text, url, heuristics: h };
  for (const verdict of ['No strong red flags', 'Likely legitimate', h.verdict]) pairs.push([c, { verdict, category: h.category, risk: h.score }]);
}
// Synthetic reasons of each weight, including module-supplied ones.
for (const w of ['moderate', 'strong', 'proof', 'weak', 'ok', 'info']) pairs.push([{ text: 'x', heuristics: { hits: [], links: [], entities: {}, coordination: [] }, simpleReasons: [{ weight: w, text: 'invented reason' }] }, { verdict: 'No strong red flags', risk: 0 }]);
let alarmed = 0;
for (const [c, v] of pairs) {
  const title = S.verdictCopy(v, c).title, rs = S.plainReasons(c);
  if (rs.some(r => ALARM.includes(r.weight))) { alarmed++; assert.notStrictEqual(title, REASSURING, `"${REASSURING}" shown beside a ${rs.map(r => r.weight)} reason (${String(c.text).slice(0, 40)})`); }
  if (title === REASSURING) assert(rs.every(r => ['ok', 'info'].includes(r.weight)));
}
assert(alarmed >= 5, 'property test covered alarming reasons');
console.log(`✓ item 1: ${pairs.length} verdict/reason pairs, never reassuring beside a weak or stronger reason`);

const EXPECTED = { crypto: 'Scam', job: 'Likely scam', phish: 'Scam', viral: 'Misleading / manipulated', bots: 'Coordinated / inauthentic' };
assert.deepStrictEqual(Object.keys(SAMPLES).sort(), Object.keys(EXPECTED).sort(), 'five sample chips');
for (const [k, s] of Object.entries(SAMPLES)) {
  const r = check(s.text || '', s.url || '');
  assert.strictEqual(r.v.verdict, EXPECTED[k], `sample ${k} verdict`);
  assert.strictEqual(r.vc.title, S.VERDICTS[EXPECTED[k]].title, `sample ${k} title`);
}
console.log('✓ item 1: the five sample chips keep their verdicts');

// ---- Item 2 ----
assert.strictEqual(H.SHORT_INPUT_WORDS, 6, 'threshold is a named constant (6 words)');
assert.strictEqual(H.wordCount('one two three four five'), 5);
assert.strictEqual(H.wordCount('  Hi Mum, this is my new number '), 7);
assert.strictEqual(H.wordCount('— ! ok'), 1, 'punctuation is not a word');
for (const text of ['hello', 'ok', 'call me', 'one two three four five', 'হ্যালো']) {
  const r = check(text);
  assert.strictEqual(r.v.verdict, 'Insufficient evidence', `"${text}" → Insufficient evidence (${r.v.verdict})`);
  assert.strictEqual(r.vc.title, 'We couldn’t tell from this alone', `"${text}" title`);
  assert(r.acts.some(a => a.text === 'Paste the whole message, or add a screenshot of it.'), `"${text}" action`);
  assert(!r.checks.some(x => FACTCHECK.test(x.label)), `"${text}": no fact-check button`);
}
console.log('✓ item 2: hello / ok / call me → "We couldn’t tell from this alone" + paste-more action, no fact-check');

// Exactly at the threshold the old behaviour returns.
const six = check('one two three four five six');
assert.strictEqual(six.v.verdict, 'No strong red flags', 'six words is enough to judge');
// A link, number, email, wallet or handle is something to judge even in few words.
for (const text of ['call me +44 7700 900123', 'see https://example.invalid/x', 'mail me: someone@example.invalid', 'ask @invented_user', 'pay TWUGxtCdXappHp3EUbtXik8woeG2V2grWC']) {
  assert.notStrictEqual(check(text).v.verdict, 'Insufficient evidence', `"${text}" has an identifier, so it is judged`);
}
// Short but rule-matched scams are still caught.
const mum = check('Hi Mum, this is my new number');
assert(['Scam', 'Likely scam', 'Suspicious'].includes(mum.v.verdict), `Hi Mum → ${mum.v.verdict}`);
assert(mum.reasons.some(r => r.weight === 'strong'), 'Hi Mum: strong reason');
const mum2 = check('Hi Mum new number');
assert.notStrictEqual(mum2.v.verdict, 'Insufficient evidence', 'short family-impersonation opener still judged');
// No fact-check for claims under six words, even when the input is longer.
const shortClaim = check('ok. ok. ok. ok. ok. ok. ok.');
assert(!shortClaim.checks.some(x => FACTCHECK.test(x.label)), 'short sentences: no fact-check');
assert(benign.checks.some(x => FACTCHECK.test(x.label)), 'longer claims still get a fact-check');
const mixed = check('Unquestionably extraordinary electromagnetic interconnectedness phenomena. The town will shut all its parks next week.');
assert(mixed.checks.some(x => FACTCHECK.test(x.label) && /town%20will%20shut/.test(x.href)), 'a six-word sentence still gets the fact-check when a longer-by-characters short one is beside it');
console.log('✓ item 2: threshold constant, identifiers and rule matches still judged');
