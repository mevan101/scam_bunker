// Investigator-mode QA regressions (pure functions). Invented data only. Run: npm test
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const ROOT = path.join(__dirname, '..'), read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
let failed = 0;
const t = (name, fn) => { try { fn(); console.log('✓', name); } catch (e) { failed++; console.error('✗', name, '\n ', e.message); } };
const J = x => JSON.parse(JSON.stringify(x));

const V = require('../public/verdict-combine.js');
const C = require('../public/shared/claims.js');
const L = require('../public/link-view.js');
const E = require('../public/events-core.js');
const C2 = require('../public/c2pa.js');
const ctx = { window: {}, URL, console }; vm.createContext(ctx);
for (const f of ['public/scam.js', 'public/shared/prompt.js', 'public/handoff.js', 'public/similar.js']) vm.runInContext(read(f), ctx);
const H = ctx.window.DeduceHeuristics, X = ctx.window.ScamBunkerHandoff, S = ctx.window.ScamBunkerSimilar;

// ---------- I-1 one verdict for both modes ----------
const calm = () => ({ verdict: 'No strong red flags', category: 'None', risk: 20, headline: 'calm', advice: 'No action is needed based on these signals, but verify independently before you pay or share anything.', deduction: 'I see nothing that matches a known deception pattern. The absence of evidence is not evidence of absence, though. Verify the sender through a channel you already trust.', observations: [] });
const text = { headlineFor: v => 'H:' + v, adviceFor: v => 'A:' + v };
t('I-1: a moderate recycled-image signal makes a calm verdict "Misleading / manipulated", never "No action is needed"', () => {
  const v = calm(), base = { ...v };
  const sigs = [{ weight: 'moderate', text: 'Recycled image: online since 2019, before the claimed event', quote: '', media: true, source: 'timeline', module: true }];
  assert(V.combine({}, v, base, sigs, text));
  assert.strictEqual(v.verdict, 'Misleading / manipulated'); assert(v.risk >= 35);
  assert(!/no action is needed/i.test(v.advice + v.deduction)); assert(!/I see nothing/.test(v.deduction));
  assert(v.observations.some(o => /Recycled image/.test(o.inference) && o.weight === 'moderate'));
});
t('I-1: a moderate sender-check or link signal is a "Warning sign" (risk 35), a strong one "Suspicious"', () => {
  const v = calm(); V.combine({}, v, { ...v }, [{ weight: 'moderate', text: 'Ordinary number, not the bank', source: 'sender check', module: true }], text);
  assert.strictEqual(v.verdict, 'Warning sign'); assert(v.risk >= 35); assert(!/no action is needed/i.test(v.advice + v.deduction));
  const s = calm(); V.combine({}, s, { ...s }, [{ weight: 'strong', text: 'Asks for the PIN', source: 'sender check', module: true }], text);
  assert.strictEqual(s.verdict, 'Suspicious'); assert(s.risk >= 50);
  const w = calm(); V.combine({}, w, { ...w }, [{ weight: 'weak', text: 'Slightly odd', source: 'sender check', module: true }], text);
  assert.strictEqual(w.verdict, 'Warning sign'); assert(w.risk >= 25 && w.risk < 35);
});
t('I-1: upgrade-only and idempotent: a scam verdict is never lowered, re-applying changes nothing', () => {
  const v = { ...calm(), verdict: 'Scam', category: 'Phishing', risk: 90 }, base = { ...v };
  V.combine({}, v, base, [{ weight: 'weak', text: 'x', module: true }], text);
  assert.strictEqual(v.verdict, 'Scam'); assert.strictEqual(v.risk, 90);
  const w = calm(), b = { ...w }, sigs = [{ weight: 'moderate', text: 'y', module: true }];
  V.combine({}, w, b, sigs, text); assert.strictEqual(V.combine({}, w, b, sigs, text), false);
  assert.strictEqual(w.observations.filter(o => o.combined).length, 1);
});
t('I-1: risky-link structure below the old 25-point cut-off still counts', () => {
  const s = V.signals({ heuristics: { links: [{ url: 'http://invented.top/x', host: 'invented.top', risk: 20, flags: ['High-abuse top-level domain (.top)'] }] } }, null);
  assert(s.some(x => x.link && x.weight === 'moderate'));
});

// ---------- I-3 identical re-run ----------
t('I-3: identical content has one fingerprint; a re-run is never "similar" to itself', () => {
  const body = 'URGENT: your invented account will be closed today. Verify your details now at the link below or lose access forever, final notice from the team.';
  const a = { id: 'a', at: '2026-01-01T00:00:00Z', text: body }, b = { id: 'b', at: '2026-01-02T00:00:00Z', text: '  ' + body.toUpperCase() + ' ' };
  assert.strictEqual(S.fingerprint(a), S.fingerprint(b)); assert(S.sameContent(a, b));
  assert.strictEqual(S.findSimilar(b, [a]).length, 0);
  const c = { id: 'c', at: '2026-01-03T00:00:00Z', text: body + ' Reply STOP to opt out.' };
  assert.strictEqual(S.findSimilar(c, [a, b]).length, 2, 'a different message with the same script still matches');
  assert(!S.sameContent({ text: body, forensics: { sha256: 'aa' } }, { text: body, forensics: { sha256: 'bb' } }), 'different attachments are different cases');
  assert(!S.sameContent({ url: 'https://example.test/Pay?ID=A' }, { url: 'https://example.test/pay?id=a' }), 'path and query keep their case');
  assert(S.sameContent({ url: 'HTTPS://Example.TEST/pay' }, { url: 'https://example.test/pay' }), 'scheme and host do not');
  assert(!S.sameContent({ url: 'https://example.test/post/1/' }, { url: 'https://example.test/post/1' }), 'a trailing slash can be a different post');
  const long = 'x'.repeat(4000);
  assert(!S.sameContent({ text: long + ' first ending' }, { text: long + ' other ending' }), 'text after 4,000 characters still counts');
});

// ---------- I-4 Bangla / Banglish claims, I-13 not-claims ----------
t('I-4: a Bangla claim sentence is extracted with a Bangla query', () => {
  const cl = C.extractClaims('ভাইরাল: পদ্মা সেতুতে মানুষের মাথা লাগবে বলে গুজব — সরকার নিশ্চিত করেছে');
  assert.strictEqual(cl.length, 1); assert(/সেতুতে/.test(cl[0].query), cl[0].query); assert(cl[0].explorerUrl.startsWith('https://toolbox.google.com/factcheck/explorer/search/'));
  assert.strictEqual(C.extractClaims('সরকার নিশ্চিত করেছে যে ঢাকায় ২০২৪ সালে বন্যা হয়েছে। আমি জানি না।').length, 1, 'split on the danda, personal sentence dropped');
});
t('I-4: a Banglish claim sentence is extracted', () => {
  assert.strictEqual(C.extractClaims('Viral: Padma setu te manusher matha lagbe bole gujob, sorkar nishchit korse').length, 1);
});
t('I-13: email header lines and everyday arrangements are not fact-check searches', () => {
  assert.deepStrictEqual(C.extractClaims('Received: from mail.example.test by mx.example.test; Tue, 3 Mar 2026 10:00:00 +0000\nDate: Tue, 3 Mar 2026 10:00:00 +0000\nFrom: Desk <desk@example.test>'), []);
  assert.deepStrictEqual(C.extractClaims('the team meeting is moved to Thursday 3pm'), []);
  assert.deepStrictEqual(C.extractClaims('Hi Mum, I will be home around 7. The team meeting is moved to Thursday 3pm.'), []);
  assert.strictEqual(C.extractClaims('Subject: The ministry confirmed on 3 May 2026 that the invented bridge is closed').length, 1, 'a claim in Subject: still counts');
  assert.strictEqual(C.extractClaims('The WHO confirmed in 2020 that garlic cures the virus.').length, 1);
});

// ---------- I-7 handoff lists only what is sent ----------
t('I-7: a failed page fetch is not listed as "Text from the web page"', () => {
  const page = X.COPY['handoff.item.page'];
  assert(!X.whatIsSent({ text: 'x', url: 'https://example.test', page: { error: 'timeout' } }).includes(page));
  assert(!X.whatIsSent({ text: 'x', page: { markdown: '' } }).includes(page));
  assert(X.whatIsSent({ text: 'x', page: { markdown: 'Invented page text' } }).includes(page));
});

// ---------- I-11 C2PA checker unavailable ----------
t('I-11: when the C2PA checker could not load, AI involvement is "unknown", not "none declared"', () => {
  const html = C2.details({ c2pa: true, c2paCheck: { state: 'unavailable', ok: false, actions: [], failures: [], error: 'import failed', line: 'not checked' } });
  assert(/unknown \(couldn.t check\)/.test(html)); assert(!/none declared/.test(html));
});

// ---------- I-12, I-14, punycode ----------
t('I-12: fetch failures explain the real reason per host', () => {
  assert(/link shortener/.test(L.fetchFailHint('https://bit.ly/invented')) && !/Facebook/.test(L.fetchFailHint('https://bit.ly/invented')));
  assert(/link shortener/.test(L.fetchFailHint('https://tinyurl.com/invented')));
  assert(/^Instagram blocks/.test(L.fetchFailHint('https://www.instagram.com/p/invented')));
  assert(!/Facebook|Instagram|LinkedIn/.test(L.fetchFailHint('https://shop.example.test/item')));
});
t('I-14: a link in both the text and the URL field is listed once, and its domain checked once', () => {
  const h = J(L.refine(H.analyze({ text: 'Pay the fee at https://parcel-redeliver-fee.xyz/pay now.', url: 'https://parcel-redeliver-fee.xyz/pay/' })));
  assert.strictEqual(h.links.length, 1, JSON.stringify(h.links.map(l => l.url)));
  assert.strictEqual(L.uniqueHosts([{ host: 'www.example.test' }, { host: 'example.test' }, { host: 'other.test' }]).length, 2);
});
t('punycode: decoded lookalike letters are shown and xn-- does not count as "several hyphens"', () => {
  const h = J(L.refine(H.analyze({ url: 'https://xn--pypal-4ve.com/login' })));
  const l = h.links[0];
  assert.strictEqual(l.decodedHost, 'p\u0430ypal.com'); assert(l.lookalikes[0].includes('U+0430'));
  assert(!l.flags.some(f => /Several hyphens/.test(f)), JSON.stringify(l.flags));
  assert(l.flags.some(f => /Punycode/.test(f)), 'the punycode signal itself stays');
  const many = J(L.refine(H.analyze({ url: 'https://secure-login-bank-verify.com' }))).links[0];
  assert(many.flags.some(f => /Several hyphens/.test(f)), 'real hyphens still count');
});

// ---------- I-16 events: UTC for a Dhaka venue ----------
t('I-16: a UTC listing for a Dhaka venue is flagged as a likely time-zone mistake (weak)', () => {
  const l = E.normalizeListing({ title: 'Invented Tech Meetup', start: '2026-03-14T18:00', tz: 'UTC', venueName: 'Invented Hall', venueAddress: 'Road 1, Dhanmondi, Dhaka' });
  assert(l.tzMistake && l.tzMistake.weight === 'weak'); assert(l.warnings.some(w => /time-zone mistake/.test(w) && /\(weak\)/.test(w)));
  assert(!E.normalizeListing({ title: 'x', start: '2026-03-14T18:00', tz: 'Asia/Dhaka', venueAddress: 'Dhaka' }).tzMistake);
  assert(!E.normalizeListing({ title: 'x', start: '2026-03-14T18:00', tz: 'UTC', venueAddress: 'Invented Street, London' }).tzMistake);
});

if (failed) { console.error(`\n${failed} investigator-qa test(s) failed`); process.exit(1); }
console.log('investigator-qa: all tests passed');
