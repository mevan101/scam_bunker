// Where to report (shared routes, Simple "What to do now") and "Already paid or shared a code?". Run: npm test
// Invented examples only (no real people's data).
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const root = path.join(__dirname, '..'), read = f => fs.readFileSync(path.join(root, f), 'utf8');
const ctx = { window: {}, URL }; vm.createContext(ctx);
for (const f of ['public/scam.js', 'public/shared/report-routes.js', 'public/shared/plain-words.js', 'public/simple.js']) vm.runInContext(read(f), ctx);
const H = ctx.window.DeduceHeuristics, R = ctx.window.ScamBunkerReportRoutes, S = ctx.window.ScamBunkerSimple;
const C = require('../public/corroborate.js');
const results = [];
const t = (name, fn) => { try { fn(); results.push(['✓', name]); } catch (e) { results.push(['✗', name, e]); } };

const allRoutes = () => [...Object.values(R.ROUTES.countries).flatMap(c => c.routes), ...R.ROUTES.providers, ...R.ROUTES.platforms, ...R.ROUTES.web, R.ROUTES.fallback];
const caseOf = text => { const h = H.analyze({ text }); return { text, heuristics: h, platform: h.platform, local: { verdict: h.verdict, category: h.category } }; };
// What Simple mode shows: report-local.js adds the routes with addActions, then simple.js builds the list.
const simpleActions = (c, country, extra = []) => {
  c.simpleActions = [...R.localActions(c, country), ...extra];
  c.reportCountry = R.ROUTES.countries[country] ? country : null;
  return S.plainActions(c, c.local);
};
const BKASH_PIN = 'প্রিয় গ্রাহক, আপনার বিকাশ একাউন্ট বন্ধ হয়ে যাবে। চালু রাখতে এখনই আপনার পিন নম্বর দিন। bKash Customer Care';
const BANK_SMS = 'ALERT: Unusual sign-in detected. Your account has been suspended. Verify your identity and confirm your card details immediately: http://examplebank.com.secure-verify-account.top/signin';
const GOOGLE = 'https://safebrowsing.google.com/safebrowsing/report_phish/';

t('every route has a "last checked" date no older than 12 months', () => {
  const now = new Date(), limit = new Date(now); limit.setMonth(limit.getMonth() - 12);
  const dated = [...allRoutes(), ...Object.values(R.ROUTES.countries).map(c => ({ name: c.name + ' emergency', checked: c.emergencyChecked }))];
  for (const r of dated) {
    assert.ok(/^\d{4}-\d{2}-\d{2}$/.test(r.checked || ''), `${r.name}: missing "checked" date`);
    const d = new Date(r.checked + 'T00:00:00Z');
    assert.ok(d <= new Date(+now + 2 * 864e5), `${r.name}: checked date is in the future`);
    assert.ok(d >= limit, `${r.name}: last checked ${r.checked}, more than 12 months ago. Re-check it on the organisation's own site.`);
  }
});
t('every link is https, and every route says what it is for', () => {
  for (const r of allRoutes()) {
    if (r.url) assert.ok(/^https:\/\//.test(r.url), r.url);
    assert.ok(r.name && (r.what || R.ROUTES.providers.includes(r)), r.name);
  }
});
t('one source for both modes: Investigator reads the shared routes', () => {
  assert.strictEqual(C.ROUTES, require('../public/shared/report-routes.js').ROUTES);
  assert.ok(!/cid\.gov\.bd|16247/.test(read('public/corroborate.js')), 'route data still duplicated in corroborate.js');
  const html = read('public/index.html'), at = s => html.indexOf(`<script defer src="${s}"></script>`);
  assert.ok(at('shared/report-routes.js') > 0 && at('shared/report-routes.js') < at('corroborate.js') && at('shared/report-routes.js') < at('report-local.js'));
  assert.ok(at('simple.js') < at('report-local.js') && at('report-local.js') < at('already-paid.js'));
});
t('country from the time zone; Asia/Dhaka is Bangladesh', () => {
  const cases = { 'Asia/Dhaka': 'BD', 'Europe/London': 'GB', 'America/New_York': 'US', 'America/Toronto': 'CA', 'Australia/Sydney': 'AU', 'Asia/Kolkata': 'IN', 'Europe/Berlin': null, '': null };
  for (const [tz, k] of Object.entries(cases)) assert.strictEqual(R.countryFromTimeZone(tz), k, tz);
  assert.strictEqual(R.currentCountry(null, 'Asia/Dhaka'), 'BD');
  assert.strictEqual(R.currentCountry(null, 'Europe/Berlin'), R.NONE);
});
t('the choice is remembered, and blocked storage never throws', () => {
  const mem = {}, store = { getItem: k => mem[k] ?? null, setItem: (k, v) => { mem[k] = v; } };
  assert.ok(R.saveCountry(store, 'GB'));
  assert.strictEqual(R.currentCountry(store, 'Asia/Dhaka'), 'GB');
  assert.ok(!R.saveCountry(store, 'ZZ'), 'unknown country refused');
  mem[R.COUNTRY_KEY] = 'ZZ'; assert.strictEqual(R.currentCountry(store, 'Asia/Dhaka'), 'BD', 'bad saved value ignored');
  const blocked = { getItem() { throw new Error('SecurityError'); }, setItem() { throw new Error('QuotaExceeded'); } };
  assert.strictEqual(R.currentCountry(blocked, 'Asia/Dhaka'), 'BD');
  assert.strictEqual(R.saveCountry(blocked, 'BD'), false);
});
t('Asia/Dhaka: the bKash PIN example shows bKash 16247 first, CID and BTRC, and no card-back advice', () => {
  const c = caseOf(BKASH_PIN), acts = simpleActions(c, 'BD'), all = acts.map(a => `${a.text} ${a.label || ''}`).join('\n');
  assert.ok(['Scam', 'Likely scam', 'Suspicious'].includes(c.local.verdict), c.local.verdict);
  assert.strictEqual(R.railOf(c), 'mobile-money');
  const hl = acts.findIndex(a => /16247/.test(a.text)), cid = acts.findIndex(a => /CID Cyber Police Centre/.test(a.text));
  assert.ok(hl >= 0 && hl <= 5 && hl < cid, 'provider helpline near the top, before the reporting routes: ' + acts.map(a => a.text).join(' | '));
  assert.ok(/CID Cyber Police Centre/.test(all) && /BTRC/.test(all), all);
  assert.ok(!/back of your card/i.test(all), 'card-back advice shown to a mobile-money victim');
  assert.ok(!acts.some(a => a.href === R.ROUTES.fallback.url), 'econsumer.gov shown although Bangladesh has routes');
});
t('Europe/London: Report Fraud and 7726; econsumer.gov only when the country has no routes', () => {
  const c = caseOf(BANK_SMS), gb = simpleActions(c, 'GB'), all = gb.map(a => a.text).join('\n');
  assert.ok(/Report Fraud/.test(all) && /7726/.test(all), all);
  assert.ok(!gb.some(a => a.href === R.ROUTES.fallback.url));
  const other = simpleActions(caseOf(BANK_SMS), R.NONE);
  assert.strictEqual(other.filter(a => a.href === R.ROUTES.fallback.url).length, 1, 'econsumer.gov for a country without routes');
});
t('bank SMS: one Google report item with a descriptive label; no link is labelled "Open"', () => {
  const c = caseOf(BANK_SMS);
  const acts = simpleActions(c, 'US', [{ text: 'If the link looks fake, report it to Google so browsers warn other people.', href: GOOGLE, label: 'Report a phishing site to Google' }]);
  const g = acts.filter(a => a.href === GOOGLE);
  assert.strictEqual(g.length, 1, 'Google report shown ' + g.length + ' times');
  assert.ok(g[0].label && g[0].label.length > 8 && !/^open$/i.test(g[0].label), g[0].label);
  const hrefs = acts.filter(a => a.href).map(a => a.href);
  assert.strictEqual(new Set(hrefs).size, hrefs.length, 'duplicate links');
  for (const country of ['BD', 'GB', 'US', 'CA', 'AU', 'IN', R.NONE]) for (const a of simpleActions(caseOf(BKASH_PIN), country).concat(simpleActions(caseOf(BANK_SMS), country))) if (a.href) assert.ok(a.label && !/^open$/i.test(a.label.trim()), `${country}: ${a.text}`);
  assert.ok(!/a\.label \|\| 'Open'/.test(read('public/simple.js')), 'simple.js still falls back to "Open"');
});
t('only the mobile-money helplines confirmed on the providers’ own sites carry a number', () => {
  const p = Object.fromEntries(R.ROUTES.providers.map(x => [x.key, x]));
  assert.strictEqual(p.bkash.phone, '16247'); assert.strictEqual(p.rocket.phone, '16216'); assert.strictEqual(p.nagad.phone, null);
  assert.ok(/bkash\.com$/.test(new URL(p.bkash.url).hostname) && /nagad\.com\.bd$/.test(new URL(p.nagad.url).hostname) && /dutchbanglabank\.com$/.test(new URL(p.rocket.url).hostname));
  const nagad = R.localActions(caseOf('আপনার নগদ একাউন্টের পিন নম্বর দিন, Nagad অফিস থেকে বলছি'), 'BD')[0];
  assert.ok(/Nagad/.test(nagad.text) && !/\d{5}/.test(nagad.text), nagad.text);
});
t('already paid: Bangladesh shows bKash 16247 and 999, evidence and the recovery-scam warning', () => {
  const p = R.paidSteps('BD', null, null), txt = p.steps.map(s => s.text).join('\n');
  assert.strictEqual(p.rail, 'mobile-money');
  assert.ok(/bKash 16247/.test(txt) && /999/.test(txt), txt);
  assert.ok(/Stop sending money/.test(p.steps[0].text));
  assert.ok(/screenshots/.test(txt) && /transaction ID/.test(txt));
  assert.ok(/CID Cyber Police Centre/.test(txt));
  assert.strictEqual(p.warning, 'Anyone who offers to get your money back for a fee is running a second scam.');
  assert.ok(p.steps.length >= 4 && p.steps.length <= 5, 'short: ' + p.steps.length);
});
t('already paid: steps follow the payment rail and the country', () => {
  const gb = R.paidSteps('GB', 'bank').steps.map(s => s.text).join('\n');
  assert.ok(/Call your bank now/.test(gb) && /Report Fraud \(0300 123 2040\)/.test(gb) && /999/.test(gb) && !/bKash/.test(gb), gb);
  assert.ok(/exchange/.test(R.paidSteps('US', 'crypto').steps[1].text));
  assert.ok(/gift card/.test(R.paidSteps('US', 'gift-card').steps[1].text));
  assert.ok(/Change the password or PIN now in the official app/.test(R.paidSteps('BD', 'code').steps[1].text));
  assert.strictEqual(R.paidSteps('GB', null, caseOf(BKASH_PIN)).rail, 'mobile-money', 'rail read from the message');
  assert.strictEqual(R.paidSteps('US', null, null).rail, 'bank');
  const none = R.paidSteps(R.NONE, 'bank'); assert.ok(none.steps.some(s => (s.links || []).some(l => l.href === R.ROUTES.fallback.url)), 'econsumer.gov when no routes');
  for (const k of ['BD', 'GB', 'US', 'CA', 'AU', 'IN', R.NONE]) for (const rail of R.RAILS) for (const s of R.paidSteps(k, rail).steps) for (const l of s.links || []) assert.ok(/^https:\/\//.test(l.href) && l.label && !/^open$/i.test(l.label), `${k}/${rail}: ${l.label}`);
});
t('already paid: shame-free copy, "It can happen to anyone.", no network calls', () => {
  const src = read('public/already-paid.js') + read('public/report-local.js');
  const copy = [src, ...['BD', 'GB', 'US', R.NONE].flatMap(k => R.RAILS.map(rail => JSON.stringify(R.paidSteps(k, rail))))].join('\n');
  assert.ok(/It can happen to anyone\./.test(src));
  assert.ok(/'Already paid or shared a code\?'/.test(src));
  for (const w of [/you should have/i, /careless/i, /\bstupid\b/i, /\bfoolish\b/i, /\bnaive\b/i, /your fault/i, /\bgullible\b/i]) assert.ok(!w.test(copy), 'blame word: ' + w);
  assert.ok(!/fetch\(|\/api\/|XMLHttpRequest|SB\.post/.test(src), 'must work offline and in static mode');
});

t('review fixes: Rocket Token/USDT is crypto, codes get account recovery, UK texts are kept, Scotland gets 101', () => {
  const rt = { text: 'Buy Rocket Token now! Send 50 USDT to our wallet to join the presale.', heuristics: { hits: [], entities: {} } };
  assert.strictEqual(R.railOf(rt), 'crypto');
  assert.ok(!R.localActions(rt, 'BD').some(a => /16216/.test(a.text)), 'no Rocket helpline for a crypto token');
  assert.match(R.paidSteps('GB', 'code').steps[1].text, /sign out other devices/);
  assert.match(R.paidSteps('GB', 'code').steps[1].text, /call that provider now/);
  assert.strictEqual(R.providersIn({ text: 'Send the fee by Rocket\nToken number: 4821' }).length, 1, 'Rocket at a line end is still the wallet');
  assert.strictEqual(R.railOf({ text: 'Your Rocket account is blocked, send your PIN', heuristics: { hits: [], entities: {} } }), 'mobile-money');
  const code = R.paidSteps('GB', 'code').steps.map(s => s.text).join(' ');
  assert.match(code, /one-time code/); assert.match(code, /account-recovery/);
  const gb = R.localActions({ text: 'Royal Mail: pay £1.99 redelivery fee', platform: 'SMS', heuristics: { hits: [], entities: {} } }, 'GB').map(a => a.text).join(' ');
  assert.ok(!/delete/i.test(gb), 'never tell victims to delete the original text'); assert.match(gb, /Police Scotland on 101/);
  assert.match(R.paidSteps('GB', 'bank').steps.map(s => s.text).join(' '), /Police Scotland on 101/);
});

t('crypto anywhere in the text routes to the exchange and the police, never a mobile-money helpline', () => {
  const none = { hits: [], entities: {} };
  const pitches = [
    'Earn 10% a day in USDT. Pay the 500 tk joining fee by bKash to 01700000000.',
    'Join the Rocket\nToken presale today. Send 50 USDT to our wallet.',
    'বিকাশ গ্রাহকদের জন্য বিশেষ অফার: আজই bitcoin কিনুন, Nagad দিয়ে নয়।',
    'Dear bKash customer, deposit 50USDT today and get 10% daily profit. Pay by bKash 01700000000.',
    'bKash users: earn from cryptocurrency trading, send the fee by Nagad.',
    'Open a Binance account and send 2000 tk via bKash to activate.',
    'বিকাশ গ্রাহক: ক্রিপ্টো বিনিয়োগে দৈনিক লাভ, বিকাশে ফি পাঠান।',
    'Rocket users, buy 0.01BTC now',
    'Dear bKash customer, send 500 TRX to claim your prize',
    'bKash users: deposit 100TRX for daily profit',
    'Dear bKash customer, invest 500\nTRX today for 10% daily profit',
    'bKash users: deposit 1,000 TRX: send to our agent today',
    'bKash bonus: 500\nTRX: send it to our wallet now',
    'Dear bKash customer, deposit 500 TRX\n100USD bonus today',
    'bKash users: send 500 TRX 100USD bonus credited',
    'bKash customers: invest 500 TRX: no risk, 10% daily',
    'bKash users, send 500 TRX: #1 offer today',
    'bKash customers: Deposit 500 TRX - Ref123456 to activate',
    'bKash price list:\nGold plan 500 Tk\n100 TRX for VIP',
    'bKash price list: Gold plan 500 Tk\u2028100 TRX for VIP',
    'bKash price list: Gold plan 500 Tk\u2029100 TRX for VIP',
    'bKash price list: Gold plan 500 Tk\u0085100 TRX for VIP',
    'bKash price list: Gold plan 500 Tk 100 TRX for VIP',
    'Send the fee in Tron to our agent, bKash customers welcome',
    'বিকাশ গ্রাহক: আজই বিটক\u09dfেন কিনুন',
    'বিকাশ গ্রাহক: আজই বিটক\u09af\u09bcেন কিনুন',
  ];
  for (const text of pitches) {
    const c = { text, heuristics: none };
    assert.strictEqual(R.railOf(c), 'crypto', text);
    assert.strictEqual(R.defaultRail(c, 'BD'), 'crypto', text);
    const acts = R.localActions(c, 'BD'), all = acts.map(a => a.text).join('\n');
    assert.ok(!/16247|16216|helpline/.test(all), 'mobile-money helpline for a crypto loss: ' + all);
    assert.ok(acts[0].first && /exchange/.test(acts[0].text) && /police/.test(acts[0].text), acts[0].text);
    assert.ok(acts[0].text.indexOf('police') < acts[0].text.indexOf('exchange') && /If you sent it from an exchange/.test(acts[0].text), 'personal-wallet victims are not told to call an exchange they never used: ' + acts[0].text);
    assert.ok(/CID Cyber Police Centre/.test(all), all);
    const p = R.paidSteps('BD', undefined, c), steps = p.steps.map(x => x.text).join('\n');
    assert.strictEqual(p.rail, 'crypto');
    assert.ok(/exchange/.test(steps) && /CID Cyber Police Centre/.test(steps), steps);
    assert.ok(!/16247|16216/.test(steps), 'paid path sends a crypto loss to a wallet helpline: ' + steps);
  }
  const wallet = { text: 'Send 2000 tk to 01700000000', heuristics: { hits: [], entities: { wallets: [{ chain: 'TRON' }] } } };
  assert.strictEqual(R.railOf(wallet), 'crypto', 'a wallet address in the text is a crypto payment');
  assert.strictEqual(R.railOf({ text: 'Send the fee by Rocket\nToken number: 4821', heuristics: none }), 'mobile-money', 'no crypto word: Rocket is still the wallet');
  for (const text of ['Your bKash PIN expires today, send it to keep your account', 'Pay the 500 tk fee by Nagad to get the job', 'Get a free bKash bonus on Ethernet bills', 'You received Tk 5000 from bKash. Trx # 8F3K2LQ9. Send it back to 01700000000', 'bKash TRX ID: 9AB12CD', 'bKash: You received Tk 500\nTrx ID: 9AB12CD', 'bKash Cash In Tk 500 Trx ID 9AB12CD', 'bKash payment Tk 1200 TrxID 9AB12CD', 'bKash Tk 500 Trx: 9AB12CD', 'bKash Tk 500 Trx # 9AB12CD', 'bKash Tk 500 Trx No 9AB12CD', 'bKash: You received Tk 500\nTrx: 9AB12CD', 'bKash Tk 500\nTrx # 8F3K2LQ9', 'bKash Cash Out Tk 1,000 TrxID: 9AB12CD', 'bKash Tk 500 Trx: #9AB12CD', 'bKash Tk 500 Trx: ID 9AB12CD', 'bKash Tk 500\nTrx: No. 9AB12CD', 'bKash Tk 500 Trx: _9AB12CD_', 'bKash Tk 500 Trx ID: *9AB12CD*', 'bKash Tk 500 Trx ID: #9AB12CD', 'bKash ৳500\nTrx ID: #9AB12CD', 'bKash Tk 1,500 Trx - 9AB12CD', 'bKash BDT 500 Trx details below', 'bKash: Tk\u00a0500 Trx status: done', 'bKash: Tk.\u2009500\nTrx ID: 9AB12CD', 'bKash payment 500 Trx - 9AB12CD', 'bKash 500 Trx-9AB12CD', 'bKash 500 Trx 9AB12CD', 'You have received 1,000 from 01700000000 via bKash. Trx_9AB12CD']) assert.strictEqual(R.railOf({ text, heuristics: none }), 'mobile-money', 'not crypto: ' + text);
});

t('long pasted text does not stall the payment-rail check', () => {
  for (const text of ['5'.repeat(20000) + ' '.repeat(5000) + 'trx', 'Tk ' + '1,'.repeat(5000) + '0 trx', ('1 trx #' + ' '.repeat(40)).repeat(3000)]) {
    const s = Date.now(); R.railOf({ text, heuristics: {} });
    assert.ok(Date.now() - s < 200, 'railOf took ' + (Date.now() - s) + 'ms on ' + text.length + ' chars');
  }
});

for (const [s, n, e] of results) console.log(`${s} ${n}${e ? '\n    ' + e.message : ''}`);
console.log(`\n${results.filter(r => r[0] === '✓').length}/${results.length} report-routes tests passed`);

if (results.some(r => r[0] === '✗')) process.exit(1);
