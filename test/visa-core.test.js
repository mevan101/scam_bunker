// "Visa, job abroad or admission?" facts and logic (public/shared/visa-core.js, public/visa-check.js). Run: npm test
const fs = require('fs'), path = require('path'), assert = require('assert');
const V = require('../public/shared/visa-core.js');
const read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
const en = JSON.parse(read('public/locales/en.json')), bn = JSON.parse(read('public/locales/bn.json'));
const { loadRules } = require('./bench/detectors.js'), H = loadRules();
const results = [], t = (name, fn) => { try { fn(); results.push(['✓', name]); } catch (e) { results.push(['✗', name, e]); } };

t('every fact, lookup and helpline was read on its source within 12 months', () => {
  const limit = new Date(); limit.setMonth(limit.getMonth() - 12);
  for (const x of [...V.FACTS, ...V.LOOKUPS, V.HOTLINE]) {
    assert.match(x.checked, /^\d{4}-\d{2}-\d{2}$/); assert.match(x.url, /^https?:\/\//);
    const d = new Date(x.checked + 'T00:00:00Z');
    assert.ok(d >= limit, `${x.id || 'hotline'}: read ${x.checked}. Open ${x.url} again, fix the wording if it changed, then update the date`);
    assert.ok(d <= Date.now() + 2 * 864e5, 'date in the future');
  }
});
t('facts name their source; a news report is marked as one', () => {
  for (const f of V.FACTS) { assert.ok(f.source); assert.strictEqual(!!f.news, /tbsnews|dailystar|prothomalo/.test(f.url), f.id); }
});
t('facts point at detectors that exist, and places that are in the list', () => {
  const vm = require('vm'), c = { window: {}, URL }; vm.createContext(c); vm.runInContext(read('public/scam.js'), c);
  const ids = new Set([...c.window.DeduceHeuristics.RULES].map(r => r.id));
  for (const f of V.FACTS) for (const r of f.rules) assert.ok(ids.has(r), r);
  for (const x of [...V.FACTS, ...V.LOOKUPS]) assert.ok(x.place === null || x.place in V.PLACES, x.id);
});
t('every line shown has English that matches the code, and Bangla', () => {
  const want = { 'visa.type': V.TYPE_IT };
  for (const f of V.FACTS) { want['visa.fact.' + f.id] = f.text; want['visa.src.' + f.id] = f.source; }
  for (const l of V.LOOKUPS) { want['visa.look.' + l.id] = l.label; want[`visa.look.${l.id}.how`] = l.how; }
  for (const s of V.SIGNS) want['visa.sign.' + s.id] = s.text;
  for (const [k, n] of Object.entries(V.PLACES)) want['visa.place.' + k] = n;
  for (const [k, o] of Object.entries(V.OUTCOME)) { want[`visa.out.${k}.title`] = o.title; want[`visa.out.${k}.text`] = o.text; }
  for (const m of read('public/visa-check.js').matchAll(/\bL\('(\w+)'/g)) assert.ok(en['visa.ui.' + m[1]], m[1]);
  for (const [k, s] of Object.entries(want)) { assert.strictEqual(en[k], s, k); assert.match(bn[k] || '', /[\u0980-\u09FF]/, k + ' in Bangla'); }
});
t('the outcome is never "safe", and one serious sign is enough to say stop', () => {
  assert.strictEqual(V.outcome([], 'job'), 'none'); assert.strictEqual(V.outcome(['hurry'], 'visa'), 'check'); assert.strictEqual(V.outcome(['hurry', 'wallet'], 'study'), 'stop');
  assert.strictEqual(V.outcome(['nolicence'], 'study'), 'none', 'a sign that is not shown for this kind does not count');
  assert.match(V.OUTCOME.none.title, /does not prove it is safe/);
  assert.doesNotMatch(JSON.stringify(V.OUTCOME).replace('that does not prove it is safe', ''), /\b(safe|genuine|legitimate)\b/);
});
t('every kind and country gets somewhere official to check, or the helpline', () => {
  for (const k of V.KINDS) { assert.ok(V.signsFor(k).length >= 6); for (const p of Object.keys(V.PLACES)) for (const l of V.lookupsFor(k, p)) assert.ok(l.place === null || l.place === p); }
  assert.ok(V.lookupsFor('job', 'RU').some(l => l.id === 'oep')); assert.strictEqual(V.lookupsFor('job', 'GB')[0].id, 'gb-worker', 'the country page comes first');
});
t('topic: reads the kind and country, and leaves everyday messages alone', () => {
  for (const [s, k, p] of [
    ['কানাডা ওয়ার্ক পারমিট, আইইএলটিএস লাগবে না', 'job', 'CA'], ['আমেরিকার ডিভি লটারি ২০২৭ আবেদন চলছে', 'visa', 'US'], ['Offer letter from a UK university in 3 days', 'study', 'GB'],
    ['Computer operator job in Cambodia, free ticket', 'job', 'SEA'], ['মালয়েশিয়া কলিং ভিসা, ৫ লাখ টাকা', 'job', 'MY'], ['রাশিয়ায় কনস্ট্রাকশন কাজ, ১৫ দিনে ফ্লাইট', 'job', 'RU'],
  ]) assert.deepStrictEqual(V.topic(s), { kind: k, place: p }, s);
  for (const s of ['Your VISA card ending 4411 was charged', 'Pay with your Visa debit card', 'Apnar bKash account block', 'job in Dhaka, salary 30000', 'ঢাকায় চাকরি, বেতন ৩০ হাজার', 'The university library closes at 8', 'আপনার ভিসা কার্ড ব্লক হয়েছে', '']) assert.strictEqual(V.topic(s), null, s);
});
t('a lottery lure leads to the embassy fact; a detector for another country does not', () => {
  const hits = H.analyze({ text: 'আমেরিকার ডিভি লটারি ২০২৭ আবেদন চলছে! ফরম পূরণ করতে ইনবক্স করুন' }).hits.map(h => h.id);
  assert.strictEqual(V.factsFor('visa', 'US', hits)[0].id, 'us-dv');
  assert.ok(!V.factsFor('visa', 'CA', ['bn-visa-guarantee']).some(f => f.place === 'AU'));
});
t('pushy wording does not switch a rule off, a real warning does', () => {
  const ids = s => H.analyze({ text: s }).hits.map(h => h.id);
  assert.ok(ids('কানাডা ভিসা ১০০% গ্যারান্টি, দেরি করবেন না').includes('bn-visa-guarantee'));
  assert.ok(ids("DV lottery 2027, apply now from Bangladesh, don't miss it").includes('mig-dv-lottery'));
  assert.strictEqual(ids('বাংলাদেশ ডিভি লটারির জন্য যোগ্য নয়, কেউ আবেদন করতে বললে টাকা দেবেন না').length, 0);
});
t('the page code makes no network call and stores nothing', () => assert.doesNotMatch(read('public/visa-check.js') + read('public/shared/visa-core.js'), /\bfetch\(|XMLHttpRequest|localStorage|sendBeacon/));

for (const [m, n, e] of results) { console.log(m, n); if (e) console.error('   ', e.message); }
process.exit(results.some(r => r[0] === '✗') ? 1 : 0);
