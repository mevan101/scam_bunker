// "Was this right?" feedback (public/feedback.js pure helpers): PII stripping, local storage, the
// "safe" down-weight and the exports. Run: npm test. Every name, number, address and wallet here is invented.
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const ctx = { window: {}, URL, URLSearchParams }; vm.createContext(ctx);
for (const f of ['public/scam.js', 'public/feedback.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), ctx);
const H = ctx.window.DeduceHeuristics, F = ctx.window.ScamBunkerFeedback;
assert(F, 'feedback.js exports window.ScamBunkerFeedback');
const J = x => JSON.parse(JSON.stringify(x)); // cross-realm objects → plain
let n = 0; const ok = (name, fn) => { fn(); n++; console.log(`✓ ${name}`); };
const strip = t => F.stripPii(t).text;

// ---------- 1. PII stripping: each kind must be replaced, everywhere it appears ----------
const PII = {
  phone: ['07700 900417', '07700900123', '+44 7700 900982', '+880 1300-000000', '+8801300000001', '01300000002', '০১৩০০০০০০০৩', '(0161) 496 0000', '+1 (555) 010-0199', '0044 7700 900555', '8801300000004'],
  email: ['nadia.karim@example.com', 'j.doe+bank@mail.example.org', 'FAKE_USER@EXAMPLE.NET', 'mailto:support.desk@example.co.uk'],
  account: ['account no. 1234 5678 9012', 'card 4111 1111 1111 1111', 'A/C 0012345678901', 'IBAN GB29 NWBK 6016 1331 9268 19', 'acct 98765432'],
  wallet: ['0x52908400098527886E0F7030069857D2E4169EE7', 'TLVKmCi9zZ5MMLmM3xzN3MhNLhscYPMZUm', 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh', '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', '7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV'],
};
const raw = s => s.replace(/^(account no\.|card|A\/C|IBAN|acct|mailto:)\s*/i, '');
for (const [kind, list] of Object.entries(PII)) ok(`strips every invented ${kind}`, () => {
  for (const v of list) {
    for (const tpl of [x => x, x => `Contact ${x} now.`, x => `URGENT!! ${x}\nreply today`, x => `(${x})`]) {
      const out = strip(tpl(v));
      const core = raw(v).replace(/^mailto:/, '');
      assert(!out.includes(core), `${kind} "${v}" leaked in "${out}"`);
      assert(!/\d{7,}/.test(out.replace(/\s|-/g, '')) || kind === 'email', `digits left in "${out}"`);
      assert(out.includes(`[${kind.toUpperCase()}]`), `${kind} "${v}" → [${kind.toUpperCase()}] in "${out}"`);
    }
  }
});
ok('phone numbers become [PHONE], accounts [ACCOUNT], emails [EMAIL], wallets [WALLET]', () => {
  assert.strictEqual(strip('Call 07700 900417 today'), 'Call [PHONE] today');
  assert.strictEqual(strip('WhatsApp me on +44 7700 900982.'), 'WhatsApp me on [PHONE].');
  assert.strictEqual(strip('Send to account 1234 5678 9012'), 'Send to account [ACCOUNT]');
  assert.strictEqual(strip('Email nadia.karim@example.com.'), 'Email [EMAIL].');
  assert.strictEqual(strip('Deposit USDT to TLVKmCi9zZ5MMLmM3xzN3MhNLhscYPMZUm now'), 'Deposit USDT to [WALLET] now');
});

const NAMES = [
  ['Hi Nadia, your parcel is waiting', 'Hi [NAME], your parcel is waiting'],
  ['Dear Mr. Jonathan Pryce, we owe you a refund', 'Dear Mr. [NAME], we owe you a refund'],
  ['Hello Farhana Akter! Claim your prize', 'Hello [NAME]! Claim your prize'],
  ['My name is Tanvir Rahman and I work for the bank', 'My name is [NAME] and I work for the bank'],
  ["Hi Mum, it's Sarah, this is my new number", "Hi Mum, it's [NAME], this is my new number"],
  ['Call Mrs Okafor before 5pm', 'Call Mrs [NAME] before 5pm'],
  ['Md. Karim Uddin sent you money', '[NAME] sent you money'],
  ['Kind regards,\nEleanor Whitfield', 'Kind regards,\n[NAME]'],
  ['Thanks, Daniel', 'Thanks, [NAME]'],
  ['Send it now\n— Priya', 'Send it now\n— [NAME]'],
  ['Assalamualaikum Rafiq bhai, urgent', 'Assalamualaikum [NAME] bhai, urgent'],
  ['ami Rahim bolchi, taka pathan', 'ami [NAME] bolchi, taka pathan'],
  ['আমার নাম রহিম উদ্দিন। টাকা পাঠান', 'আমার নাম [NAME]। টাকা পাঠান'],
  ['আমি করিম বলছি, জরুরি', 'আমি [NAME] বলছি, জরুরি'],
  ['জনাব সালাম, আপনার পুরস্কার', 'জনাব [NAME], আপনার পুরস্কার'],
];
ok('strips invented names after greetings, titles, introductions and sign-offs (en / banglish / bn)', () => {
  for (const [i, o] of NAMES) assert.strictEqual(strip(i), o);
});
ok('keeps roles, family words and impersonated brands (the scam signal)', () => {
  for (const t of ['Dear Customer, your account is locked', 'Hi Mum, I lost my phone', 'Dear Netflix Customer, payment failed', 'Hello PayPal user', 'Dear valued member',
    'Hi there, quick question', 'Best regards,\nThe Acme Bank Team', 'This is Acme Bank Security', 'প্রিয় গ্রাহক, আপনার অ্যাকাউন্ট', 'Hi team, see you Thursday', 'Hello everyone'])
    assert.strictEqual(strip(t), t, `"${t}" should be unchanged, got "${strip(t)}"`);
});
ok('codes, transaction IDs and usernames are replaced', () => {
  assert.strictEqual(strip('Your OTP is 482913. Do not share it.'), 'Your OTP is [CODE]. Do not share it.');
  assert.strictEqual(strip('482913 is your verification code'), '[CODE] is your verification code');
  assert.strictEqual(strip('আপনার ওটিপি ৪৮২৯১৩ কাউকে দেবেন না'), 'আপনার ওটিপি [CODE] কাউকে দেবেন না');
  assert.strictEqual(strip('TrxID 9KX12AB3CD received'), 'TrxID [ID] received');
  assert.strictEqual(strip('Message @crypto_mentor_99 on Telegram'), 'Message [HANDLE] on Telegram');
});
ok('keeps what the benchmark needs: amounts, dates, short codes, scam wording', () => {
  for (const t of ['Pay Tk 5,000 now', 'Earn $350 per day', 'Send 1500000 taka today', 'Offer ends 2026-12-01', 'Call 16247 (official helpline)', 'Win 10000 USD', 'Your account will be suspended in 24 hours. Verify now!'])
    assert.strictEqual(strip(t), t, `"${t}" should be unchanged, got "${strip(t)}"`);
});
ok('links keep the host but lose query strings, user info and personal path parts', () => {
  assert.strictEqual(F.stripUrl('https://pay.example-verify.top/login?token=abc123&email=nadia@example.com#x'), 'https://pay.example-verify.top/login');
  assert.strictEqual(F.stripUrl('https://user:pass@example-verify.top/a'), 'https://example-verify.top/a');
  assert.strictEqual(F.stripUrl('https://example-verify.top/u/nadia.karim@example.com/claim'), 'https://example-verify.top/u/[EMAIL]/claim');
  assert.strictEqual(F.stripUrl('https://wa.me/447700900417'), 'https://wa.me/[PHONE]');
  assert.strictEqual(F.stripUrl('https://t.me/crypto_mentor_99'), 'https://t.me/[HANDLE]');
  assert.strictEqual(F.stripUrl('https://www.facebook.com/nadia.karim.1990'), 'https://www.facebook.com/[HANDLE]');
  assert.strictEqual(F.stripUrl('https://example-shop.top/track/1Z999AA10123456784'), 'https://example-shop.top/track/[ID]');
  assert.strictEqual(F.stripUrl('javascript:alert(1)'), '');
  assert.strictEqual(strip('Join t.me/crypto_mentor_99 today'), 'Join t.me/[HANDLE] today');
  const fb = strip('See https://www.facebook.com/groups/123456789012/posts/998877665544 now');
  assert.strictEqual(fb, 'See https://www.facebook.com/groups/[ID]/posts/[ID] now');
  assert.strictEqual(strip(fb), fb, 'stripping an already-stripped link changes nothing');
});
ok('a realistic invented message is fully stripped and the counts are right', () => {
  const msg = `Hi Nadia, this is Karim from Example Bank. Your account 1234 5678 9012 is blocked. Call 07700 900417 or email help@example-bank.top, or pay 0.1 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh. Code: 552910. https://example-bank.top/verify?u=nadia
Regards,
Karim Hossain`;
  const r = F.stripPii(msg), out = r.text, c = J(r.counts);
  for (const bad of ['Nadia', 'Karim', 'Hossain', '1234 5678 9012', '07700 900417', 'help@example-bank.top', 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh', '552910', '?u=nadia']) assert(!out.includes(bad), `"${bad}" leaked: ${out}`);
  assert(out.includes('Your account [ACCOUNT] is blocked') && out.includes('https://example-bank.top/verify'), out);
  assert.deepStrictEqual([c.name, c.account, c.phone, c.email, c.wallet, c.code], [3, 1, 1, 1, 1, 1]);
  assert(/phone number/.test(F.removedSummary(r.counts)) && /3 names/.test(F.removedSummary(r.counts)));
  assert(/found no/.test(F.removedSummary({})));
  assert.strictEqual(F.removedSummary({ query: 1 }), 'We found no phone numbers, emails, names, account numbers or wallet addresses to replace. We also removed the tracking part of 1 link.');
});
ok('stripping is idempotent and never throws on odd input', () => {
  for (const t of ['', null, undefined, 42, '\u0000\u00001\u0000', '@@@@', 'http://', 'www.', '[PHONE] [NAME]']) { const a = strip(t); assert.strictEqual(strip(a), a); }
  const once = strip(NAMES.map(x => x[0]).join(' ') + ' ' + Object.values(PII).flat().join(' ; '));
  assert.strictEqual(strip(once), once);
});

// ---------- 2. Local storage: verdict, rule IDs and a fingerprint, never the message ----------
const memory = () => { const m = new Map(); return { getItem: k => m.has(k) ? m.get(k) : null, setItem: (k, v) => m.set(k, String(v)), dump: () => [...m.values()].join('') }; };
const SCAMMY = 'URGENT: your parcel is held at customs. Pay the £2.99 redelivery fee within 24 hours or it will be returned: http://royalmail-redelivery.example-parcel.top/pay Call 07700 900417 if you need help.';
const mkCase = (id, text, url = '') => { const h = H.analyze({ text, url }); return { id, text, url, heuristics: h, local: { verdict: h.verdict, category: h.category, risk: h.score } }; };
ok('the stored answer holds the verdict and rule IDs but no message text, number or link', () => {
  const ls = memory(), st = F.makeStore(ls), c = mkCase('a1', SCAMMY);
  assert(F.isFlagged(c.local.verdict), `sample is flagged (${c.local.verdict})`);
  const e = J(st.answer(c, 'safe'));
  assert.strictEqual(e.answer, 'safe'); assert.strictEqual(e.verdict, c.local.verdict);
  assert.deepStrictEqual(e.ruleIds, J(F.ruleIdsOf(c))); assert(e.ruleIds.length > 0);
  assert(/^[0-9a-f]{28}$/.test(e.fp), 'fingerprint is a hash');
  // Rule IDs are stored on purpose (some name the scheme, e.g. customs-fee); everything else must hold no message words.
  const saved = e.ruleIds.reduce((d, id) => d.split(id).join(''), ls.dump());
  for (const bad of ['parcel', 'customs', '07700', '900417', 'royalmail', 'example-parcel', '2.99']) assert(!saved.includes(bad), `"${bad}" stored`);
  st.answer(c, 'right'); assert.strictEqual(st.all().length, 1, 'answering again replaces the answer');
  assert.strictEqual(st.get('a1').answer, 'right');
  st.remove('a1'); assert.strictEqual(st.all().length, 0);
});
ok('a broken or full localStorage never throws', () => {
  const bad = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('full'); } };
  const st = F.makeStore(bad); assert.strictEqual(st.all().length, 0); st.answer(mkCase('x', SCAMMY), 'scam'); st.clear();
  const junk = F.makeStore({ getItem: () => '{not json', setItem() { } }); assert.strictEqual(junk.all().length, 0);
});

// ---------- 3. "No, it was safe" lowers exactly that pattern, on this device only ----------
ok('the same message (even with a different code or amount) is lowered one step next time', () => {
  const st = F.makeStore(memory()), first = mkCase('c1', SCAMMY);
  st.answer(first, 'safe');
  const again = mkCase('c2', SCAMMY.replace('£2.99', '£3.49'));
  const m = F.findSafeMatch(st.all(), again); assert(m && m.id === 'c1', 'matches the earlier answer');
  const d = J(F.demote(again.local)), ladder = J(F.demote({ verdict: 'Scam', risk: 95 }));
  assert(d.verdict !== again.local.verdict || d.risk < again.local.risk, 'lowered one step'); assert(d.risk <= again.local.risk);
  assert.deepStrictEqual([ladder.verdict, ladder.risk], ['Likely scam', 69]);
  assert(/Lowered from “Scam”/.test(ladder.headline), 'the headline explains the change instead of still calling it a scam');
  const sus = J(F.demote({ verdict: 'Suspicious', risk: 40 }));
  assert.deepStrictEqual([sus.verdict, sus.risk], ['Suspicious', 24], 'Suspicious keeps its wording and drops to a Low risk');
  assert.strictEqual(F.demote({ verdict: 'Suspicious', risk: 20 }), null, 'already Low');
  assert.strictEqual(F.demote({ verdict: 'No strong red flags', risk: 10 }), null, 'nothing below the bottom');
  assert.strictEqual(F.stripUrl('https://www.linkedin.com/in/nadia-karim-07/'), 'https://www.linkedin.com/in/[HANDLE]/');
  assert.strictEqual(strip('প্রিয়\u00A0রহিম\u00A0উদ্দিন, আপনার পুরস্কার'), 'প্রিয় [NAME], আপনার পুরস্কার', 'nonbreaking spaces');
  assert.strictEqual(strip('আমার নাম\u202Fরহিম\u00A0উদ্দিন।'), 'আমার নাম [NAME]।');
  assert.strictEqual(strip('Dear\u00A0Nadia Karim, your parcel'), 'Dear [NAME], your parcel');
  assert.strictEqual(F.stripUrl('https://example.com/u/nadia.k@example.org]'), 'https://example.com/u/[EMAIL]]', 'an email before a closing bracket is still removed');
  assert.strictEqual(F.stripUrl('https://nadia:hunter2@example.com]/u/nadia.k@example.org'), 'https://example.com]/u/[EMAIL]', 'an unparseable link still loses credentials and emails');
  assert.strictEqual(strip('[see https://example.com/u/nadia.k@example.org]'), '[see https://example.com/u/[EMAIL]]');
  assert.strictEqual(F.stripUrl('https://www.youtube.com/@nadiakarim/videos'), 'https://www.youtube.com/[HANDLE]/videos');
  assert.strictEqual(F.stripUrl('https://www.facebook.com/groups/123456789012/posts/998877665544'), 'https://www.facebook.com/groups/[ID]/posts/[ID]');
  assert.strictEqual(strip('প্রিয় রহিম উদ্দিন আহমেদ, আপনার পুরস্কার'), 'প্রিয় [NAME], আপনার পুরস্কার');
  assert.strictEqual(strip('জনাব সালাম আহমেদ আপনার টাকা'), 'জনাব [NAME] আপনার টাকা');
  assert.strictEqual(strip('জনাব করিম\nবিশেষ অফার পেয়েছেন'), 'জনাব [NAME]\nবিশেষ অফার পেয়েছেন', 'a name never runs onto the next line');
  assert.notStrictEqual(F.fingerprint('প্রিয় রহিম\nবিশেষ অফার'), F.fingerprint('প্রিয় রহিম\nনতুন চাকরি'), 'different Bangla bodies differ');
  const short = 'Your parcel is held. Pay the fee at https://bit.ly/3xAbCdE today.';
  assert.notStrictEqual(F.fingerprint(short), F.fingerprint(short.replace('3xAbCdE', '9zQrStU')), 'a new short link is a different pattern');
  assert.strictEqual(F.findSafeMatch(st.all(), first), null, 'a case never matches itself');
  assert(F.findSafeMatch(st.all(), first, { rerun: true }), 'an identical re-run keeps its case id and still gets the earlier answer');
});
ok('a different scammer number, link or wording is NOT lowered', () => {
  const st = F.makeStore(memory()); st.answer(mkCase('c1', SCAMMY), 'safe');
  for (const [why, t] of [
    ['other number', SCAMMY.replace('07700 900417', '07700 900999')],
    ['other link', SCAMMY.replace('example-parcel.top', 'example-parcels.top')],
    ['other wording', SCAMMY.replace('customs', 'the depot')],
    ['unrelated scam', 'Your Microsoft 365 password expires today. Verify your account details at http://microsoft365.account-verify-login.top/owa'],
  ]) assert.strictEqual(F.findSafeMatch(st.all(), mkCase('z', t)), null, why);
  assert.strictEqual(F.findSafeMatch(st.all(), { ...mkCase('img', SCAMMY), forensics: {} }), null, 'images are never lowered');
  assert.notStrictEqual(F.fingerprint(SCAMMY), F.fingerprint(SCAMMY, 'https://other-host.example/x'), 'the checked link is part of the pattern');
  const same = (a, b) => F.fingerprint(a) === F.fingerprint(b);
  for (const [why, a2, b2] of [
    ['bare domain, one digit changed', 'Verify at paypa1-secure.com/login now', 'Verify at paypa2-secure.com/login now'],
    ['bare domain, other host', 'Pay at royalmail-fee.top today', 'Pay at royalmail-fees.top today'],
    ['defanged domain', 'Verify at secure-verify1[.]top now', 'Verify at secure-verify2[.]top now'],
    ['other query', 'Verify at https://a.example.top/r?id=1 now', 'Verify at https://a.example.top/r?id=2 now'],
    ['other port', 'Verify at https://a.example.top/r now', 'Verify at https://a.example.top:8443/r now'],
    ['other scheme', 'Verify at https://a.example.top/r now', 'Verify at http://a.example.top/r now'],
    ['other bare path', 'Pay at royalmail-fee.top/a1 today', 'Pay at royalmail-fee.top/b2 today'],
  ]) assert(!same(a2, b2), `a different destination is a different pattern: ${why}`);
  for (const t of ['Verify at paypa1-secure.com/login now.', 'Verify at https://a.example.top/r?id=1 now', 'Pay at royalmail-fee.top, today']) assert(same(t, t + ' '), `the same destination still matches: ${t}`);
  assert.deepStrictEqual(J(F.contactPoints('Pay at royalmail-fee[.]top/pay.')), ['h:https://royalmail-fee.top/pay'], 'a defanged domain is read as the domain');
  assert.deepStrictEqual(J(F.contactPoints('Mail a.b@example.com or see https://a.example.top/r?id=1')), ['e:a.b@example.com', 'h:https://a.example.top/r?id=1'], 'emails and full links are not read twice as bare domains');
  // The checked URL is taken as typed: brackets and "(.)" in its path are part of the destination.
  const cp = (t, u) => J(F.contactPoints(t, u));
  assert.notDeepStrictEqual(cp('', 'https://ex.top/a(.)b'), cp('', 'https://ex.top/a.b'), 'a literal "(.)" in a path is kept');
  assert.notDeepStrictEqual(cp('', 'https://ex.top/wiki/X_(y)'), cp('', 'https://ex.top/wiki/X_(y'), 'a closing bracket in a checked URL is kept');
  assert.deepStrictEqual(cp('See https://ex.top/wiki/X_(y).'), ['h:https://ex.top/wiki/X_(y)'], 'a balanced bracket in a text link is kept');
  assert.deepStrictEqual(cp('(see https://ex.top/a)'), ['h:https://ex.top/a'], 'an unbalanced closing bracket after a text link is dropped');
  // A link without a scheme is the https destination the URL check uses.
  assert.deepStrictEqual(cp('Go to www.example.top/r now'), cp('Go to https://www.example.top/r now'), 'www.… is https://www.…');
  assert.deepStrictEqual(cp('', 'example.top/r'), cp('', 'https://example.top/r'), 'a checked URL without a scheme is https');
  // Codes followed by a word are not domains, so a new code does not break the match.
  assert.deepStrictEqual(cp('Your code is 123456.Please do not share it'), [], 'a code is not a domain');
  assert(same('Your code is 123456.Please do not share it', 'Your code is 654321.Please do not share it'), 'a new code still matches');
assert(same('Your code is 123456.If you did not ask, ignore this', 'Your code is 654321.If you did not ask, ignore this'), 'a new code before "If" still matches');
  for (const [a2, b2] of [['Visit 1337.top now', 'Visit 1338.top now'], ['Visit 1337[.]top now', 'Visit 1338[.]top now'], ['Visit 1337.Top/pay now', 'Visit 1338.Top/pay now'], ['Visit 1337.Top now', 'Visit 1338.Top now'], ['Visit 1337.COM now', 'Visit 1338.COM now'], ['Visit 1337.Bd now', 'Visit 1338.Bd now'], ['Visit 203.0.113.5/login now', 'Visit 203.0.113.9/login now']])
    assert(!same(a2, b2), `a numeric domain is part of the pattern: ${a2}`);
});
ok('"Yes" and "No, it was a scam" never lower anything; a fresh device has no adjustment', () => {
  const st = F.makeStore(memory()); st.answer(mkCase('c1', SCAMMY), 'right'); st.answer(mkCase('c3', SCAMMY + ' '), 'scam');
  assert.strictEqual(F.findSafeMatch(st.all(), mkCase('c2', SCAMMY)), null);
  assert.strictEqual(F.findSafeMatch(F.makeStore(memory()).all(), mkCase('c2', SCAMMY)), null);
});

// ---------- 4. Exports ----------
const INVENTED = [
  'Hi Nadia, call 07700 900417 or email nadia.karim@example.com about account 1234 5678 9012',
  'Dear Mr. Jonathan Pryce, send USDT to TLVKmCi9zZ5MMLmM3xzN3MhNLhscYPMZUm today. Regards, Eleanor',
  SCAMMY,
  'ami Rahim bolchi, apnar bKash account e 5000 taka pathan 01300000002 ekhoni',
];
const LEAKS = ['Nadia', 'nadia', '07700', '900417', 'example.com', '1234 5678 9012', 'Jonathan', 'Pryce', 'TLVKmCi9', 'Eleanor', 'Rahim', '01300000002', 'royalmail', 'example-parcel', 'http', 'customs', 'parcel', '.jpg', '.png', 'screenshot'];
ok('the pre-filled GitHub issue holds only answer, verdict, rule IDs and app version', () => {
  for (const [i, t] of INVENTED.entries()) for (const a of ['scam', 'safe']) {
    const c = { ...mkCase('i' + i, t, i === 2 ? 'http://royalmail-redelivery.example-parcel.top/pay' : ''), imageName: 'screenshot_nadia.png' };
    const u = new URL(F.issueUrl(a, c)), body = decodeURIComponent(u.search);
    assert.strictEqual(u.origin + u.pathname, 'https://github.com/mevan101/scam_bunker/issues/new');
    assert.deepStrictEqual([...u.searchParams.keys()].sort(), ['answer', 'app_version', 'rule_ids', 'template', 'title', 'verdict']);
    assert.strictEqual(u.searchParams.get('template'), 'feedback-case.yml');
    assert.strictEqual(u.searchParams.get('app_version'), F.APP_VERSION);
    const rest = F.ruleIdsOf(c).reduce((d, id) => d.split(id).join(''), body); // rule IDs are meant to be sent
    for (const bad of LEAKS) assert(!rest.includes(bad), `issue leaks "${bad}": ${body}`);
    assert(!/\d{5,}/.test(body.replace(/0\.1\.0/, '')), 'no long numbers in the issue');
  }
});
ok('the case export is stripped, labelled and ready for test/bench', () => {
  const c = mkCase('e1', INVENTED[0] + '. Verify at https://example-verify.top/login?id=nadia', 'https://example-verify.top/x?ref=nadia.karim@example.com');
  const x = J(F.buildCaseExport(c, 'safe', { date: '2026-12-01' })), s = JSON.stringify(x);
  for (const bad of LEAKS.filter(b => b !== 'http')) assert(!s.includes(bad), `export leaks "${bad}"`);
  assert.strictEqual(x.format, 'scam-bunker-feedback/1'); assert.strictEqual(x.truth, 'safe'); assert.strictEqual(x.benchmark.corpus, 'test/bench/corpus/benign.js');
  assert.deepStrictEqual(x.benchmark.item, ['en', x.text, 'https://example-verify.top/x']);
  assert(x.text.includes('[NAME]') && x.text.includes('[PHONE]') && x.text.includes('[EMAIL]') && x.text.includes('[ACCOUNT]'));
  assert.strictEqual(J(F.buildCaseExport(c, 'scam')).benchmark.corpus, 'test/bench/corpus/scams.js');
  const edited = J(F.buildCaseExport(c, 'safe', { text: 'My own words. Ring 07700 900123.' }));
  assert.strictEqual(edited.text, 'My own words. Ring [PHONE].', "the user's edits are stripped again");
  assert.strictEqual(F.langOf('আপনার বিকাশ'), 'bn'); assert.strictEqual(F.langOf('apnar account block hobe'), 'banglish'); assert.strictEqual(F.langOf('Your account'), 'en');
});
ok('the investigator log export counts wrong answers per rule ID and strips any included text', () => {
  const ls = memory(), st = F.makeStore(ls), cases = INVENTED.map((t, i) => mkCase('L' + i, t));
  st.answer(cases[0], 'scam'); st.answer(cases[2], 'safe'); st.answer(cases[1], 'right');
  const plain = J(F.buildLogExport(st.all(), { cases, date: '2026-12-01' }));
  assert.strictEqual(plain.format, 'scam-bunker-feedback-log/1'); assert.deepStrictEqual(plain.counts, { right: 1, scam: 1, safe: 1 });
  assert(plain.entries.every(e => !('text' in e)), 'no text unless asked');
  for (const id of F.ruleIdsOf(cases[2])) assert(plain.marked_wrong_by_rule[id] >= 1, `rule ${id} counted`);
  const full = J(F.buildLogExport(st.all(), { cases, includeText: true })), s = JSON.stringify(full);
  assert(full.entries.some(e => e.text), 'text included when asked');
  for (const bad of LEAKS.filter(b => !['http', 'customs', 'parcel', 'royalmail', 'example-parcel'].includes(b))) assert(!s.includes(bad), `log export leaks "${bad}"`);
  const missed = J(F.wrongByRule([{ answer: 'scam', verdict: 'No strong red flags', ruleIds: [] }]));
  assert.deepStrictEqual(missed, { '(no rule fired)': 1 });
});
ok('an unknown verdict (e.g. an AI model echoing the message) never reaches the issue URL', () => {
  const c = { ...mkCase('iv', SCAMMY), final: { verdict: 'Pay Nadia Rahman at 07700 900417', risk: 90 } };
  const u = new URL(F.issueUrl('safe', c));
  assert.strictEqual(u.searchParams.get('verdict'), 'other');
  assert(!/Nadia|07700|900417/.test(decodeURIComponent(u.search)), u.search);
  assert.strictEqual(new URL(F.issueUrl('safe', { ...c, final: { verdict: 'Likely legitimate', risk: 5 } })).searchParams.get('verdict'), 'Likely legitimate');
});
ok('APP_VERSION matches package.json', () => assert.strictEqual(F.APP_VERSION, require('../package.json').version));
console.log(`\n${n} feedback checks passed`);
