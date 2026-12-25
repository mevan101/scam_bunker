// Agency check (public/shared/agency-core.js, agency-list.js, scripts/fetch-agencies.js). Run: npm test
// The checks use an invented list, so no real company is named here next to a warning.
const fs = require('fs'), path = require('path'), assert = require('assert');
const A = require('../public/shared/agency-core.js'), read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
require('../public/shared/agency-list.js'); const REAL = globalThis.ScamBunkerAgencyList;
const FAKE = { date: '2026-12-25', rows: '9001AEXAMPLE BLUEBIRD OVERSEAS LTD.\n9002SM/S. Placeholder Trade International\n9003AAl Specimen Overseas\n9004EAl-Specimen Overseas\n9005LTestlake Recruiting Agency' }, NOW = Date.parse('2026-12-30');
globalThis.ScamBunkerAgencyList = FAKE;
const results = [], t = (name, fn) => { try { fn(); results.push(['✓', name]); } catch (e) { results.push(['✗', name, e]); } };
const st = s => A.inText(s, NOW).map(r => r.state).join();
t('a number is found however it is written', () => { for (const q of ['9002', 'RL-9002', 'rl 9002', 'R.L. 9002', '৯০০২', 'আরএল-৯০০২']) assert.strictEqual(A.search(q, NOW).exact[0].name, 'M/S. Placeholder Trade International', q); assert.deepStrictEqual(A.search('9999', NOW), { number: true, exact: [], similar: [] }); });
t('a name is found; a slip gives a similar name, never a match', () => {
  assert.strictEqual(A.search('bluebird', NOW).exact[0].no, 'RL-9001'); assert.strictEqual(A.search('m/s placeholder trade int', NOW).exact.length, 1);
  const r = A.search('Placeholdar', NOW); assert.strictEqual(r.exact.length, 0); assert.strictEqual(r.similar.length, 1); assert.strictEqual(A.search('al specimen', NOW).exact.length, 2); assert.strictEqual(A.search('', NOW).exact.length, 0);
});
t('a licence number in a message', () => {
  assert.strictEqual(st('Example Bluebird Overseas, RL-9001, jobs in Qatar'), 'same'); assert.strictEqual(st('Example Bluebrid RL No: 9001'), 'same'); assert.strictEqual(st('Contact us, RL-9001'), 'listed');
  assert.strictEqual(st('Redkite Travels RL-9001 work visa'), 'other'); assert.strictEqual(st('রিক্রুটিং লাইসেন্স নং ৯৯৯৯'), 'missing'); assert.strictEqual(st('Placeholder Trade RL 9002'), 'inactive'); assert.strictEqual(st('Redkite Travels RL 9002'), 'inactive'); assert.strictEqual(A.inText('Redkite Travels RL 9002', NOW)[0].said, 'Redkite Travels');
  for (const s of ['URL 9001', 'world 9001', 'call 01712 9001', 'RL-90011', 'GRL-9001', 'Saudi Arabia International RL']) assert.strictEqual(st(s), '', s);
});
t('an old copy shows no status, so it cannot call anyone suspended', () => { const late = NOW + 90 * 864e5; assert.strictEqual(A.byNumber('9002', late).status, ''); assert.strictEqual(A.inText('Placeholder Trade RL 9002', late)[0].state, 'same'); });
t('long input is quick', () => { const n = Date.now(); A.inText('RL-9001 '.repeat(9000), NOW); A.inText('Aa '.repeat(30000), NOW); A.inText('R L '.repeat(20000), NOW); A.search('ab '.repeat(3000), NOW); assert.ok(Date.now() - n < 1000); });
t('the government page is read, and broken rows are left out', () => {
  assert.deepStrictEqual(A.parse('<table><tr><th>No</th></tr><tr><td>1</td><td>RL9002</td><td> M/S. A &amp; B\n Overseas </td><td>Dhaka</td><td>x</td><td><span>Suspended</span></td></tr><tr><td>RL9001</td><td>C</td><td>Newword</td></tr><tr><td>RL1</td></tr></table>'), ['9001-C', '9002SM/S. A & B Overseas']);
});
t('the list we ship: complete, names and numbers only, and every agency matches itself', () => {
  globalThis.ScamBunkerAgencyList = REAL; const rows = REAL.rows.split('\n'); assert.ok(rows.length > 2500); assert.strictEqual(new Set(rows.map(r => r.slice(0, 4))).size, rows.length);
  for (const r of rows) { assert.match(r, /^\d{4}[AECSL-][^<>\n]{2,120}$/); assert.doesNotMatch(r, /\+?88\d{9}|\b01\d{9}\b|@/); }
  const now = Date.parse(REAL.date); for (const r of A.rows()) assert.ok(['same', 'inactive'].includes(A.inText(`${r.name} RL-${r.no}`, now)[0].state), r.no);
  assert.ok(Date.now() - Date.parse(REAL.date) < 180 * 864e5, 'The list is over six months old. Run: node scripts/fetch-agencies.js');
});
t('every text exists in English and Bangla', () => { const en = JSON.parse(read('public/locales/en.json')), bn = JSON.parse(read('public/locales/bn.json')), STR = eval('(' + read('public/agency-check.js').match(/const STR = (\{[\s\S]*?\n  \});/)[1] + ')'); for (const k in STR) { assert.strictEqual(en['agency.' + k], STR[k], k); assert.ok(bn['agency.' + k], k); } });
for (const [m, n, e] of results) console.log(m, n, e ? '\n  ' + String(e.stack || e).slice(0, 500) : '');
if (results.some(r => r[0] === '✗')) process.exit(1);
