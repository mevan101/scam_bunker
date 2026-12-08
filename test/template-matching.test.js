// Zero-dependency tests & benchmark for upgraded template matching (public/similar.js).
// Covers CheckMate order (exact hash -> normalised text w/ NFC + Bangla/Banglish -> shingle/MinHash),
// PII-stripped storage, Simple-mode reasons, Investigator match chain, community JSON packs (OFF by default),
// and benchmark measurement showing fewer misses with zero added false alarms.
// Run: npm test
const fs = require('fs'), path = require('path'), vm = require('vm'), crypto = require('crypto'), assert = require('assert');

// Load similar.js in a minimal vm sandbox (no TextEncoder, no DOM) to test pure functions.
const simCtx = { window: {} }; vm.createContext(simCtx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../public/similar.js'), 'utf8'), simCtx);
const S = simCtx.window.ScamBunkerSimilar;

// Load scam.js for the benchmark measurement.
const scamCtx = { window: {}, URL }; vm.createContext(scamCtx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../public/scam.js'), 'utf8'), scamCtx);
const H = scamCtx.window.DeduceHeuristics;

const SCAM_CORPUS = require('./fixtures/scam-corpus.js');
const BENIGN_CORPUS = require('./fixtures/benign-corpus.js');

let failed = 0;
function test(name, fn) {
  try { fn(); console.log(`✓ ${name}`); }
  catch (e) { failed++; console.log(`✗ ${name}\n    ${e.stack.split('\n').slice(0, 4).join('\n    ')}`); }
}

// ---------- 1. Pure-JS SHA-256 ----------
test('sha256Hex matches node crypto on ASCII and Bangla UTF-8 without TextEncoder', () => {
  for (const s of ['', 'abc', 'বিকাশ পিন নম্বর ০১৭১২৩৪৫৬৭৮', 'Hello 🌍']) {
    const want = crypto.createHash('sha256').update(s, 'utf8').digest('hex');
    assert.strictEqual(S.sha256Hex(s), want, `mismatch on ${JSON.stringify(s)}`);
  }
});

// ---------- 2. PII stripping ----------
test('stripPii removes phones (EN/BD/Bangla), emails, account numbers and names after greetings', () => {
  const raw = 'Dear Rahim Ahmed, your Account No: 4410-8899-2211 is blocked. Email victim.person@example.org or call +880 1712-345678 / ০১৮১২৩৪৫৬৭৮ immediately.';
  const { text, counts } = S.redactPii(raw);
  assert(!/Rahim|Ahmed|4410-8899-2211|victim\.person@example\.org|1712-345678|০১৮১২৩৪৫৬৭৮/.test(text), text);
  assert(text.includes('[NAME]') && text.includes('[ACCOUNT]') && text.includes('[EMAIL]') && text.includes('[PHONE]'), text);
  assert(counts.names >= 1 && counts.accounts >= 1 && counts.emails >= 1 && counts.phones >= 2);

  // Bangla greeting + Bangla account number
  const bn = 'প্রিয় করিম ভাই, আপনার একাউন্ট নম্বর ১২৩৪৫৬৭৮৯০ বন্ধ হয়ে যাবে।';
  const bnOut = S.stripPii(bn);
  assert(!/করিম|১২৩৪৫৬৭৮৯০/.test(bnOut), bnOut);
  assert(bnOut.includes('[NAME] ভাই') && bnOut.includes('[ACCOUNT]'), bnOut);

  // URL-embedded PII, unlabeled 16-digit card, ALL-CAPS greeting name, and non-swallowing account regex
  const edge = 'DEAR RAHIM AHMED, pay 4532015112830366 or open https://verify.example/u?email=victim@example.org&phone=+8801712345678 or https://wa.me/8801712345678';
  const edgeOut = S.stripPii(edge);
  assert(!/RAHIM|AHMED|4532015112830366|victim@example\.org|1712345678/.test(edgeOut), edgeOut);
  assert(edgeOut.includes('[NAME]') && edgeOut.includes('[ACCOUNT]') && edgeOut.includes('wa.me/[PHONE]'), edgeOut);
  const caution = S.stripPii('For card 4410 do not pay 500 to strangers.');
  const demand = S.stripPii('For card 4410 please pay 500 right now.');
  assert(caution.includes('do not pay') && demand.includes('please pay'), `${caution} | ${demand}`);
  assert.notStrictEqual(S.normalize(caution), S.normalize(demand));

  // Uppercase notices after HELLO must not be treated as names
  const upperPay = 'HELLO PAYMENT REQUIRED NOW for invoice 99812';
  const upperNoPay = 'HELLO NO PAYMENT NEEDED for invoice 99812';
  assert.notStrictEqual(S.normalize(upperPay), S.normalize(upperNoPay));

  // Unspaced +880 mobile number and spaced +880 mobile number must normalize identically
  assert.strictEqual(
    S.normalize('Call +8801712345678 right now for your urgent delivery'),
    S.normalize('Call +880 1712-345678 right now for your urgent delivery'),
  );

  // Contact links (wa.me/phone) and ordinary links must both normalize to a single urltoken
  assert.strictEqual(
    S.normalize('Message us at https://wa.me/8801712345678 for the prize'),
    S.normalize('Message us at https://example.org/claim for the prize'),
  );

  // Consecutive greetings on one line, mixed-case / 3-word ALL-CAPS names, embedded BD prefix inside 16-digit account, and newline-separated amount
  const consec = S.stripPii('Hi John. Hello Jane, please check your account.');
  assert(!/John|Jane/.test(consec), consec);
  const mixed = S.stripPii('Dear Alice BROWN! DEAR MD RAHIM AHMED, verify now.');
  assert(!/Alice|BROWN|RAHIM|AHMED/.test(mixed), mixed);
  const acctWithBd = S.stripPii('Ref 1234017123456789 is ready');
  assert.strictEqual(acctWithBd, 'Ref [ACCOUNT] is ready', acctWithBd);
  const newlineAmt = S.stripPii('Account: 4532015112830366\n500 taka due');
  assert(newlineAmt.includes('[ACCOUNT]\n500 taka due'), newlineAmt);

  // Wrapped account below label, hyphen-wrapped phone, and next-line uppercase headings preserved
  const wrappedAcct = S.stripPii('Account No:\n123456');
  assert(wrappedAcct.includes('[ACCOUNT]') && !wrappedAcct.includes('123456'), wrappedAcct);
  const wrappedPhone = S.stripPii('Call +880 1712-\n345678 for help');
  assert(wrappedPhone.includes('[PHONE]') && !/1712|345678/.test(wrappedPhone), wrappedPhone);
  const h1 = S.stripPii('Hello,\nPARCEL DELIVERED:\nYour order arrived.');
  const h2 = S.stripPii('Hello,\nPARCEL UNDELIVERABLE:\nYour order arrived.');
  assert(h1.includes('PARCEL DELIVERED') && h2.includes('PARCEL UNDELIVERABLE'), `${h1} | ${h2}`);
  assert.notStrictEqual(S.normalize(h1), S.normalize(h2));

  // Next-line Title-Case headings like "Payment Required:" / "Payment Required!" and mixed-case "PAYMENT Required" must not be erased
  const payReq = S.stripPii('Hello,\nPayment Required:\nPlease check your invoice in the portal.');
  const payRec = S.stripPii('Hello,\nPayment Received:\nPlease check your invoice in the portal.');
  assert(payReq.includes('Payment Required:') && payRec.includes('Payment Received:'), `${payReq} | ${payRec}`);
  assert.notStrictEqual(S.normHash(payReq), S.normHash(payRec), 'distinct headings must not collapse to the same normalised hash');
  const payReqBang = S.stripPii('Hello,\nPayment Required!\nPlease check your invoice in the portal.');
  const payRecBang = S.stripPii('Hello,\nPayment Received!\nPlease check your invoice in the portal.');
  assert(payReqBang.includes('Payment Required!') && payRecBang.includes('Payment Received!'), `${payReqBang} | ${payRecBang}`);
  assert.notStrictEqual(S.normHash(payReqBang), S.normHash(payRecBang));
  const mixedReq = S.stripPii('Hello, PAYMENT Required\nPlease check your invoice in the portal.');
  const mixedRec = S.stripPii('Hello, PAYMENT Received\nPlease check your invoice in the portal.');
  assert(mixedReq.includes('PAYMENT Required') && mixedRec.includes('PAYMENT Received'), `${mixedReq} | ${mixedRec}`);
  assert.notStrictEqual(S.normHash(mixedReq), S.normHash(mixedRec));
  const oneWordWarn = S.stripPii('Hello,\nWarning!\nPlease check your invoice in the portal.');
  const oneWordRem = S.stripPii('Hello,\nReminder!\nPlease check your invoice in the portal.');
  assert(oneWordWarn.includes('Warning!') && oneWordRem.includes('Reminder!'), `${oneWordWarn} | ${oneWordRem}`);
  assert.notStrictEqual(S.normHash(oneWordWarn), S.normHash(oneWordRem));

  // Colon-terminated wrapped recipient names (with or without honorific) and names whose surname matches a heading word are still redacted
  const colonHonorific = S.stripPii('Hello,\nMr. Rahim Ahmed:\nPlease verify your details.');
  assert(!/Rahim|Ahmed/.test(colonHonorific) && colonHonorific.includes('[NAME]'), colonHonorific);
  const colonPlain = S.stripPii('Hello,\nRahim Ahmed:\nPlease verify your details.');
  assert(!/Rahim|Ahmed/.test(colonPlain) && colonPlain.includes('[NAME]'), colonPlain);
  const surnameWordWrap = S.stripPii('Dear\nJohn Order,\nPlease verify your details.');
  assert(!/John|Order/.test(surnameWordWrap) && surnameWordWrap.includes('[NAME]'), surnameWordWrap);
  const surnameWordCaps = S.stripPii('Dear John ORDER,\nPlease verify your details.');
  assert(!/John|ORDER/.test(surnameWordCaps) && surnameWordCaps.includes('[NAME]'), surnameWordCaps);
  const singleWordSurname = S.stripPii('Hi Bank,\nPlease verify your details.');
  assert(!/\bBank\b/.test(singleWordSurname) && singleWordSurname.includes('[NAME]'), singleWordSurname);
  const singleWordWrap = S.stripPii('Hello,\nBank,\nPlease verify your details.');
  assert(!/\bBank\b/.test(singleWordWrap) && singleWordWrap.includes('[NAME]'), singleWordWrap);

  // Wrapped recipient names (EN + Bangla) stripped across line breaks
  const wrapName1 = S.stripPii('Dear\nRahim Ahmed,\nPlease send money now.');
  assert(!/Rahim|Ahmed/.test(wrapName1) && wrapName1.includes('[NAME]'), wrapName1);
  const wrapName2 = S.stripPii('Dear Rahim\nAhmed,\nPlease send money now.');
  assert(!/Rahim|Ahmed/.test(wrapName2) && wrapName2.includes('[NAME]'), wrapName2);
  const wrapNameBn = S.stripPii('প্রিয়\nকরিম ভাই, আপনার অ্যাকাউন্ট বন্ধ হবে।');
  assert(!/করিম/.test(wrapNameBn) && wrapNameBn.includes('[NAME]'), wrapNameBn);

  // Phone followed by hyphen + newline + extra digits (>15 digits total) still redacts the phone
  const phonePlusDigits = S.stripPii('Call +1 415-555-2671-\n99999 immediately.');
  assert(!/415-555-2671/.test(phonePlusDigits) && phonePlusDigits.includes('[PHONE]'), phonePlusDigits);

  // Payment amount after a line ending in "bank" must not be mistaken for an account number
  const bankAmt = S.stripPii('Please pay at the bank\n120000 taka before Friday.');
  assert(bankAmt.includes('120000 taka') && !bankAmt.includes('[ACCOUNT]'), bankAmt);

  // Bare "Account" label followed by newline + 6-digit account number, date-like account/email, or payment row must redact the account while preserving trailing deadlines
  const bareAcctWrap = S.stripPii('Transfer to Account\n123456 or Account 98-76-5432 10 or Account 654321 2026-03-15 99 USD or alice.01-02-2026@example.com immediately.');
  assert(!/123456|98-76-5432|654321|alice\.01-02-2026|example\.com/.test(bareAcctWrap) && (bareAcctWrap.match(/\[ACCOUNT\]/g) || []).length >= 3 && bareAcctWrap.includes('2026-03-15 99 USD') && bareAcctWrap.includes('[EMAIL]'), bareAcctWrap);
  const acctBeforeDeadline = S.stripPii('Pay Account 123456 2026-03-15 before midnight.');
  assert.strictEqual(acctBeforeDeadline, 'Pay Account [ACCOUNT] 2026-03-15 before midnight.', acctBeforeDeadline);
  const dateShapedAcct = S.stripPii('Account 01-02-2026 03-04-2026 or Account 123456 01-02-26');
  assert(!/01-02-2026|03-04-2026|123456|01-02-26/.test(dateShapedAcct) && (dateShapedAcct.match(/\[ACCOUNT\]/g) || []).length >= 2, dateShapedAcct);

  // Grouped card number followed by a hyphenated phone on the next line must redact both without eating the phone's area code
  const cardThenPhone = S.stripPii('Card 4532-0151-1283-0366\n415-555-2671');
  assert(!/4532|415|555|2671/.test(cardThenPhone) && cardThenPhone.includes('[ACCOUNT]') && cardThenPhone.includes('[PHONE]'), cardThenPhone);

  // Grouped card number with non-breaking spaces (ASCII + Bangla) must be redacted
  const nbspCard = S.stripPii('Card 4532\u00A00151\u00A01283\u00A00366 or ৪৫৩২\u00A0০১৫১\u00A0১২৮৩\u00A0০৩৬৬');
  assert(!/4532|0151|1283|0366|৪৫৩২|০১৫১|১২৮৩|০৩৬৬/.test(nbspCard) && nbspCard.includes('[ACCOUNT]'), nbspCard);

  // Adjacent phone numbers separated by space or em-space, and a wrapped phone beside another phone, must all be cleanly redacted
  const adjPhones = S.stripPii('Call 415-555-2671\u2003415-555-2672 or 415-555-2673 415-555-2674');
  assert(!/2671|2672|2673|2674/.test(adjPhones) && (adjPhones.match(/\[PHONE\]/g) || []).length >= 4, adjPhones);
  const wrapBesidePhone = S.stripPii('Call +880 171-\n23456789 415-555-2671 or +1 415-\n555 2671');
  assert.strictEqual(wrapBesidePhone, 'Call [PHONE] [PHONE] or [PHONE]', wrapBesidePhone);

  // Wrapped ISO deadline, day-first date+time (including with NBSP), dated payment amount, and wrapped deadline beside a spaced phone
  const wrapDate = S.stripPii('Deadline is 2026-\n03-15 or 15-03-2026\u00A014:30; due 2026-\n03-15 99 USD.');
  assert(wrapDate.includes('2026-\n03-15') && wrapDate.includes('15-03-2026 14:30') && wrapDate.includes('2026-\n03-15 99 USD') && !wrapDate.includes('[PHONE]'), wrapDate);
  const wrapDatePhone = S.stripPii('Deadline 2026-\n03-15 415 555 2671');
  assert.strictEqual(wrapDatePhone, 'Deadline 2026-\n03-15 [PHONE]', wrapDatePhone);
  const phoneBeforePrice = S.stripPii('Call 415 555 2671 50 USD');
  assert(!/415|555|2671/.test(phoneBeforePrice) && phoneBeforePrice.includes('[PHONE]'), phoneBeforePrice);
});

test('adversarial exportPack: zero PII leaks across wrapped names, greetings, URLs, cards, and metadata fields', () => {
  const invented = {
    id: 'case-rahim-01712345678',
    at: '2026-03-15T14:22:31.999Z',
    verdict: 'Scam',
    category: 'Impersonation targeting victim.zero@example.org',
    platform: 'WhatsApp +8801712345678',
    text: [
      'Dear',
      'Nadia Sultana,',
      'Hi Tariq',
      'Hasan,',
      'Dear John ORDER,',
      'Send funds to 4532-0151-1283-0366 or ৪৫৩২-০১৫১-১২৮৩-০৩৬৬-১২৩ or Account No:',
      '9988776655',
      'অ্যাকাউন্ট',
      '১২৩৪৫৬৭৮৯০১২',
      'Call +1 415-555-2671-',
      '99999 or +880 1712 345 678 or ০১৭১২-৩৪৫৬৭৮ or +880 1712-',
      '345678 or open https://claim.example/u?email=nadia.s@example.org&phone=+8801911223344',
      'Reply to mailto:ops.lead@example.net immediately before 2026-03-15.',
    ].join('\n'),
  };
  const pack = S.exportPack([invented], {
    name: 'Club Pack for nadia.s@example.org',
    organization: 'Dhaka Club +8801712345678',
    url: 'https://club.example/packs?token=secret&email=admin@example.org',
    notes: 'Collected from Dear Kamrul Islam, phone 01812345678',
  });
  assert.strictEqual(pack.entries.length, 1);
  const json = JSON.stringify(pack);
  for (const secret of [
    'Nadia', 'Sultana', 'Tariq', 'Hasan', 'Kamrul', 'Islam', 'John', 'ORDER',
    '4532', '1283', '৪৫৩২', '১২৮৩', '১২৩', '9988776655', '১২৩৪৫৬৭৮৯০১২', '415-555-2671', '1712', '345678',
    '০১৭১২', '৩৪৫৬৭৮', '01712345678', '01812345678', '1911223344', 'nadia.s@example.org',
    'victim.zero@example.org', 'ops.lead@example.net', 'admin@example.org',
    'token=secret', 'case-rahim',
  ]) {
    assert(!json.includes(secret), `PII leaked in exported pack: ${secret}\n${json}`);
  }
  assert(pack.entries[0].id.startsWith('script-'), pack.entries[0].id);
  assert.strictEqual(pack.entries[0].addedAt, '2026-03-15');
});

test('stripPii preserves generic greeting words, dates and IP addresses', () => {
  const keep1 = 'Hi Mum, this is my new number, my phone broke. Can you send £850 today?';
  assert(S.stripPii(keep1).includes('Hi Mum'), S.stripPii(keep1));
  const keep2 = 'Dear customer, the meeting moved to 2024-11-26 and server IP is 192.168.10.254.';
  const out2 = S.stripPii(keep2);
  assert(out2.includes('Dear customer') && out2.includes('2024-11-26') && out2.includes('192.168.10.254'), out2);
  const keep3 = 'Hello dear, sorry I think I texted the wrong number.';
  assert(S.stripPii(keep3).includes('Hello dear'), S.stripPii(keep3));
  const keep4 = 'প্রিয় গ্রাহক, আপনার পিন কাউকে দিবেন না।';
  assert(S.stripPii(keep4).includes('প্রিয় গ্রাহক'), S.stripPii(keep4));
});

test('normalize(raw) === normalize(stripPii(raw)) and toTemplateRecord stores only PII-stripped text', () => {
  const raw = 'Dear Priya Sen, send 5000 taka to +880 1712-345678 or account 987654321012 and email scammer@example.org';
  assert.strictEqual(S.normalize(raw), S.normalize(S.stripPii(raw)));
  const rec = S.toTemplateRecord({ id: 'c1', at: '2026-01-01T00:00:00Z', text: raw, verdict: 'Scam', platform: 'WhatsApp' });
  assert(!('text' in rec), 'raw text must not be stored on template record');
  assert(!/Priya|1712-345678|987654321012|scammer@example\.org/.test(rec.strippedText), rec.strippedText);
  assert(rec.exactHash && rec.normHash && rec.strippedText);
});

// ---------- 3. Bangla NFC + Banglish normalisation ----------
test('normalize preserves Bangla matras (combining marks) and unifies NFC + spelling variants', () => {
  // Decomposed য় (\u09AF\u09BC) vs composed য় (\u09DF), অ্যাকাউন্ট vs একাউন্ট, নাম্বার vs নম্বর, Bangla vs ASCII digits
  const a = 'আমি বিকাশ অফিস থেকে বলছি, আপনার অ্যাকাউন্ট বন্ধ হয়ে যাবে। পিন নাম্বার ০১৭১২৩৪৫৬৭৮ দিন।';
  const b = 'আমি বিকাশ অফিস থেকে বলছি, আপনার একাউন্ট বন্ধ হ\u09AF\u09BCে যাবে! পিন নম্বর 01899887766 দিন।';
  assert.strictEqual(S.normalize(a), S.normalize(b));
  assert(S.normalize(a).includes('বিকাশ'), 'Bangla matras must stay intact, not split into ব ক শ');
});

test('normalize unifies common Banglish spelling variants', () => {
  const v1 = 'Apu vul kore apnar nagad e 3000 taka pathaisi, ferot den please, ekhoni lagbe.';
  const v2 = 'Apa bhul kore apnr nogod e 5000 tk pathaichi, pherot den plz, akhuni lagbe!';
  assert.strictEqual(S.normalize(v1), S.normalize(v2));

  const v3 = 'Vai bhul kore apnar number e Bkash code gese, code ta bolen please, joruri.';
  const v4 = 'Bhaiya vool kore apnr namber e bikash code giyeche, code ta bolun plz, zaruri!';
  assert.strictEqual(S.normalize(v3), S.normalize(v4));
});

// ---------- 4. CheckMate matching order ----------
test('CheckMate order: Stage 1 exact hash -> Stage 2 normalised -> Stage 3 shingle/MinHash', () => {
  const base = 'Dear Rahim, your bKash account 112233445566 will be suspended today. Please call +880 1711-223344 or open https://bkash-verify.example/now to confirm your identity immediately.';
  const normVariant = 'Dear Karim, your bkash account 998877665544 will be suspended today! Please call +880 1899-665544 or open https://bkash-help.example/login to confirm your identity immediately.';
  const shingleVariant = 'Dear Nadia, your bKash account 554433221100 will be suspended today. Please call +880 1911-000111 or open https://bkash-alert.example/check to confirm your identity immediately and avoid a fine.';
  const unrelated = 'Weekly digest: five recipes for autumn, plus our book club pick and library hours for next month.';

  const past = [
    S.toTemplateRecord({ id: 'p-base', at: '2026-01-01T00:00:00Z', text: base, verdict: 'Scam', platform: 'SMS' }),
    S.toTemplateRecord({ id: 'p-other', at: '2026-01-02T00:00:00Z', text: unrelated, verdict: 'No strong red flags', platform: 'Email' }),
  ];

  // Stage 1: Exact hash
  const m1 = S.findSimilar({ id: 'q1', at: '2026-02-01T00:00:00Z', text: base }, past);
  assert.strictEqual(m1.length, 1);
  assert.strictEqual(m1[0].matchType, 'exact');
  assert.strictEqual(m1[0].similarity, 1);
  assert.strictEqual(JSON.stringify(m1[0].matchChain), JSON.stringify([{ stage: 'exact', matched: true }]));
  assert(!/Rahim|112233445566|1711-223344/.test(m1[0].snippet), 'snippet must be PII-stripped');

  // Stage 2: Normalised text
  const m2 = S.findSimilar({ id: 'q2', at: '2026-02-01T00:00:00Z', text: normVariant }, past);
  assert.strictEqual(m2.length, 1);
  assert.strictEqual(m2[0].matchType, 'normalised');
  assert.strictEqual(m2[0].similarity, 1);
  assert.strictEqual(JSON.stringify(m2[0].matchChain), JSON.stringify([{ stage: 'exact', matched: false }, { stage: 'normalised', matched: true }]));

  // Stage 3: Shingle / MinHash similarity
  const m3 = S.findSimilar({ id: 'q3', at: '2026-02-01T00:00:00Z', text: shingleVariant }, past);
  assert.strictEqual(m3.length, 1);
  assert.strictEqual(m3[0].matchType, 'similarity');
  assert(m3[0].sameScript && m3[0].similarity >= 0.6 && m3[0].similarity < 1, `got ${m3[0].similarity}`);
  assert.strictEqual(m3[0].matchChain.length, 3);
  assert.strictEqual(m3[0].matchChain[0].matched, false);
  assert.strictEqual(m3[0].matchChain[1].matched, false);
  assert.strictEqual(m3[0].matchChain[2].matched, true);
});

// ---------- 5. Simple mode plain reasons ----------
test('simpleReason returns plain reason for scam matches and null for benign matches', () => {
  const scamPast = [S.toTemplateRecord({ id: 's1', at: '2026-01-01T00:00:00Z', text: 'Apu vul kore apnar nagad e 3000 taka pathaisi, ferot den please, ekhoni lagbe. Call 01712345678', verdict: 'Scam' })];
  const mDiffNum = S.findSimilar({ id: 's2', at: '2026-02-01T00:00:00Z', text: 'Apa bhul kore apnr nogod e 5000 tk pathaichi, pherot den plz, akhuni lagbe. Call 01899887766' }, scamPast);
  const r1 = S.simpleReason(mDiffNum);
  assert(r1 && r1.source === 'similar' && r1.weight === 'strong');
  assert(/matches a scam you checked before \(same script, different number\)/i.test(r1.text), r1.text);

  // Exact match
  const mExact = S.findSimilar({ id: 's3', at: '2026-02-01T00:00:00Z', text: 'Apu vul kore apnar nagad e 3000 taka pathaisi, ferot den please, ekhoni lagbe. Call 01712345678' }, scamPast);
  const rExact = S.simpleReason(mExact);
  assert(rExact && /exact message matches a scam you checked before/i.test(rExact.text), rExact.text);

  // Benign match must NOT produce a scam reason
  const benignPast = [S.toTemplateRecord({ id: 'b1', at: '2026-01-01T00:00:00Z', text: 'Your monthly statement is ready to view in the app today.', verdict: 'No strong red flags' })];
  const mBenign = S.findSimilar({ id: 'b2', at: '2026-02-01T00:00:00Z', text: 'Your monthly statement is ready to view in the app today.' }, benignPast);
  assert.strictEqual(mBenign.length, 1);
  assert.strictEqual(S.simpleReason(mBenign), null, 'repeated benign message must never emit a scam warning');

  // Custody correction overriding verdict to benign also suppresses scam warning
  const correctedPast = [{ ...scamPast[0], correction: { verdict: 'No strong red flags' } }];
  const mCorr = S.findSimilar({ id: 's4', at: '2026-02-01T00:00:00Z', text: 'Apu vul kore apnar nagad e 3000 taka pathaisi, ferot den please, ekhoni lagbe. Call 01712345678' }, correctedPast);
  assert.strictEqual(S.simpleReason(mCorr), null);
});

// ---------- 6. Community "known scam scripts" pack (export / import / provenance / OFF by default) ----------
test('community pack export strips PII, keeps only scam verdicts, validates on import, and matches with provenance', () => {
  const items = [
    { id: 'c1', at: '2026-01-01T00:00:00Z', text: 'Dear Rahim, call +880 1712-345678 and send 3000 taka to account 123456789012 for your lottery prize.', verdict: 'Scam', category: 'Giveaway / prize', platform: 'SMS' },
    { id: 'c2', at: '2026-01-02T00:00:00Z', text: 'Your monthly statement is ready to view in the app today.', verdict: 'No strong red flags', platform: 'Email' },
  ];
  const exported = S.exportPack(items, {
    name: 'Dhaka Student Cyber Club Pack',
    organization: 'Example University Verification Club',
    license: 'CC0-1.0',
    url: 'https://example.org/packs/bd-scams.json',
  });
  assert.strictEqual(exported.format, S.PACK_FORMAT);
  assert.strictEqual(exported.version, S.PACK_VERSION);
  assert.strictEqual(exported.entries.length, 1, 'benign case must not be exported');
  const dumped = JSON.stringify(exported);
  assert(!/Rahim|1712-345678|123456789012/.test(dumped), 'exported pack must contain zero PII');

  // Reject malformed packs
  assert.strictEqual(S.validatePack(null).ok, false);
  assert.strictEqual(S.validatePack({ format: 'other', version: 1 }).ok, false);
  assert.strictEqual(S.validatePack({ format: S.PACK_FORMAT, version: 1, provenance: {}, entries: [] }).ok, false);

  // Defense in depth: an imported pack containing accidental PII or javascript: URL is sanitised
  const dirty = JSON.parse(dumped);
  dirty.provenance.url = 'javascript:alert(1)';
  dirty.entries[0].strippedText = 'Dear Tania, call +880 1811-223344 and send 3000 taka to account 998877665544 for your lottery prize.';
  const valid = S.validatePack(dirty);
  assert.strictEqual(valid.ok, true);
  assert.strictEqual(valid.pack.provenance.url, '', 'non-http(s) URL must be dropped');
  assert(!/Tania|1811-223344|998877665544/.test(valid.pack.entries[0].strippedText), 'import must re-strip PII');

  // Matching: OFF when packs not passed, ON when passed
  const query = { id: 'q-pack', at: '2026-03-01T00:00:00Z', text: 'Dear Hasan, call +880 1911-998877 and send 5000 taka to account 554433221100 for your lottery prize.' };
  assert.strictEqual(S.findSimilar(query, []).length, 0, 'no match when packs are off');
  const hits = S.findSimilar(query, [], { packs: [valid.pack] });
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].source, 'pack');
  assert.strictEqual(hits[0].matchType, 'normalised');
  assert.strictEqual(hits[0].packName, 'Dhaka Student Cyber Club Pack');
  const reason = S.simpleReason(hits);
  assert(reason && reason.text.includes('Dhaka Student Cyber Club Pack'), reason && reason.text);

  // Two distinct packs that both reuse entry id "script-1" must both be checked
  const packA = S.validatePack({
    format: S.PACK_FORMAT, version: S.PACK_VERSION,
    provenance: { name: 'Pack A', organization: 'Org A' },
    entries: [{ id: 'script-1', verdict: 'Scam', strippedText: 'Unrelated parcel delivery scam script with customs fee required today.' }],
  }).pack;
  const packB = S.validatePack({
    format: S.PACK_FORMAT, version: S.PACK_VERSION,
    provenance: { name: 'Pack B', organization: 'Org B' },
    entries: [{ id: 'script-1', verdict: 'Scam', strippedText: 'Dear [NAME], call [PHONE] and send 3000 taka to account [ACCOUNT] for your lottery prize.' }],
  }).pack;
  const bothHits = S.findSimilar(query, [], { packs: [packA, packB] });
  assert.strictEqual(bothHits.length, 1);
  assert.strictEqual(bothHits[0].packName, 'Pack B');

  // Two distinct built-in exports on the same UTC day must receive distinct pack IDs so importing the second does not erase the first
  const sameDay1 = S.validatePack(S.exportPack([
    { id: 'sd-1', at: '2026-03-15T10:00:00Z', verdict: 'Scam', text: 'Your courier parcel is held at Dhaka customs office, pay clearance fee today.' },
  ], { name: 'Scam Bunker exported scripts', organization: 'Local browser export', updatedAt: '2026-03-15' })).pack;
  const sameDay2 = S.validatePack(S.exportPack([
    { id: 'sd-2', at: '2026-03-15T12:00:00Z', verdict: 'Scam', text: 'Congratulations, you won our seasonal mobile money giveaway prize, verify your PIN now.' },
  ], { name: 'Scam Bunker exported scripts', organization: 'Local browser export', updatedAt: '2026-03-15' })).pack;
  assert.notStrictEqual(sameDay1.id, sameDay2.id, 'same-day exports with different scripts must not share a pack ID');
});

// ---------- 7. Benchmark: reduces misses without raising false alarms ----------
test('benchmark: template matching reduces misses on scam variants with 0 added false alarms', () => {
  // Known scam templates previously checked by the user or imported from a club pack (invented examples):
  // Includes scripts that evade simple keyword rules when attackers soften wording or use regional slang.
  const KNOWN_SCAMS = [
    ...SCAM_CORPUS.map((text, i) => ({ id: `seed-${i}`, at: '2026-01-01T00:00:00Z', text, verdict: 'Scam' })),
    { id: 'seed-wave-1', at: '2026-01-01T00:00:00Z', text: 'Dear Rahim, our regional office selected your profile for the Dhaka logistics desk. Reply on +880 1711-223344 to confirm your seat before 5pm.', verdict: 'Scam' },
    { id: 'seed-wave-2', at: '2026-01-01T00:00:00Z', text: 'ভাইয়া আপনার পার্সেল কাস্টমস অফিসে আটকে আছে, ক্লিয়ার করতে 01712-345678 নম্বরে যোগাযোগ করুন এবং রেফারেন্স দিন।', verdict: 'Scam' },
    { id: 'seed-wave-3', at: '2026-01-01T00:00:00Z', text: 'Apu apnar courier parcel office e atke ache, receive korte 01812-000111 e call den ekhoni please.', verdict: 'Scam' },
    { id: 'seed-wave-4', at: '2026-01-01T00:00:00Z', text: 'Good morning Nadia, your utility meter will be disconnected tonight unless you settle the pending balance via +44 7700 900111.', verdict: 'Scam' },
  ].map(S.toTemplateRecord);

  // Evaluation set:
  // A) Scam variants: rotated phones/names/amounts, Bangla NFC/spelling variants, Banglish variants, and partial edits
  const SCAM_EVAL = [
    ...SCAM_CORPUS,
    // Exact repeat of a wave scam that rules alone miss
    'Dear Rahim, our regional office selected your profile for the Dhaka logistics desk. Reply on +880 1711-223344 to confirm your seat before 5pm.',
    // Normalised repeat (different name + different phone)
    'Dear Karim, our regional office selected your profile for the Dhaka logistics desk. Reply on +880 1899-554433 to confirm your seat before 6pm.',
    // Bangla NFC decomposed + spelling variant (নাম্বার/নম্বর, different phone)
    'ভাই\u09AF\u09BCা আপনার পার্সেল কাস্টমস অফিসে আটকে আছে, ক্লি\u09AF\u09BCার করতে ০১৯১১-৮৮৭৭৬৬ নাম্বারে যোগাযোগ করুন এবং রেফারেন্স দিন!',
    // Banglish spelling variants (apa, apnr, akhuni, plz, different phone)
    'Apa apnr courier parcel office e atke ache, receive korte 01911-998877 e call den akhuni plz!',
    // Shingle/MinHash near-duplicate (extra clause appended, different name & phone)
    'Good morning Hasan, your utility meter will be disconnected tonight unless you settle the pending balance via +44 7700 900999 right away.',
  ];

  // B) Benign corpus + repeated benign notifications (must produce ZERO false alarms)
  const BENIGN_PAST = BENIGN_CORPUS.slice(0, 10).map((text, i) => S.toTemplateRecord({
    id: `benign-seed-${i}`, at: '2026-01-01T00:00:00Z', text, verdict: 'No strong red flags',
  }));
  const ALL_PAST = [...KNOWN_SCAMS, ...BENIGN_PAST];
  const BENIGN_EVAL = [
    ...BENIGN_CORPUS,
    // Repeated benign bank/utility notices with different numbers/names
    'Dear Sarah, your monthly statement is ready to view in the app.',
    'Your one-time code is 991204. It expires in 10 minutes. Never share this code.',
    'বিকাশ: আপনার পিন বা ওটিপি কাউকে দিবেন না। বিকাশ কখনো পিন চায় না।',
  ];

  const ruleFlagged = text => !['No strong red flags', 'Insufficient evidence'].includes(H.analyze({ text }).verdict);
  const templateFlagged = text => Boolean(S.simpleReason(S.findSimilar({ id: 'eval', at: '2026-06-01T00:00:00Z', text }, ALL_PAST)));

  let baseHits = 0, combinedHits = 0, baseFp = 0, combinedFp = 0;
  const stageCounts = { exact: 0, normalised: 0, similarity: 0 };
  for (const text of SCAM_EVAL) {
    const r = ruleFlagged(text);
    const m = S.findSimilar({ id: 'eval', at: '2026-06-01T00:00:00Z', text }, ALL_PAST);
    const t = Boolean(S.simpleReason(m));
    if (r) baseHits++;
    if (r || t) combinedHits++;
    if (!r && t && m[0]) stageCounts[m[0].matchType]++;
  }
  for (const text of BENIGN_EVAL) {
    const r = ruleFlagged(text);
    const t = templateFlagged(text);
    if (r) baseFp++;
    if (r || t) combinedFp++;
  }

  const baseMisses = SCAM_EVAL.length - baseHits;
  const combinedMisses = SCAM_EVAL.length - combinedHits;
  console.log(`  benchmark (rules only):            recall ${baseHits}/${SCAM_EVAL.length} (${baseMisses} misses), false alarms ${baseFp}/${BENIGN_EVAL.length}`);
  console.log(`  benchmark (rules + template match): recall ${combinedHits}/${SCAM_EVAL.length} (${combinedMisses} misses), false alarms ${combinedFp}/${BENIGN_EVAL.length} [rescued: exact=${stageCounts.exact}, normalised=${stageCounts.normalised}, similarity=${stageCounts.similarity}]`);

  assert(combinedMisses < baseMisses, `expected fewer misses: before=${baseMisses}, after=${combinedMisses}`);
  assert.strictEqual(combinedFp, baseFp, `false alarms must not rise: before=${baseFp}, after=${combinedFp}`);
  assert.strictEqual(combinedFp, 0, 'false alarms must remain 0');
});


test('exportPack backstop: numbers the redactor misreads still never leave the device (invented data)', () => {
  const filler = ' Your account is blocked, pay the verification fee today to unlock it or lose all your money forever.';
  const cases = [
    ['Call +880 1780 486464 2000 tk now', ['486464', '1780']],             // phone grouped 4+6, then a price
    ['Call +৮৮০ ১৭২৪ ৬৪৮৬৪৪ ২০০০ tk now', ['৬৪৮৬৪৪', '১৭২৪']],             // the same in Bangla digits
    ['Bank 2024/03/15/064010 send now', ['064010']],                         // account shaped like a date
    ['acct no ২০২৪/০৩/১৫/৬৮০৬৮২ send now', ['৬৮০৬৮২']],
    ['Mail rahim.২০২৪-০৩-১৫@example.org today', ['rahim', 'example.org']],  // email the ASCII pattern misses
  ];
  for (const [text, secrets] of cases) {
    const pack = S.exportPack([{ id: 'x', at: '2026-03-01', verdict: 'Scam', text: text + filler }], { name: 'Invented pack' });
    assert.strictEqual(pack.entries.length, 1, text);
    const out = pack.entries[0].strippedText;
    for (const sec of secrets) assert(!out.includes(sec), `leaked ${sec}: ${out}`);
  }
  // Short amounts survive, so scripts stay readable.
  const p = S.exportPack([{ id: 'y', at: '2026-03-01', verdict: 'Scam', text: 'Pay 500 tk now to unlock your prize.' + filler }], { name: 'Invented pack' });
  assert(p.entries[0].strippedText.includes('500 tk'), p.entries[0].strippedText);
});

test('a deadline written with / or . after a labeled account is kept whole', () => {
  for (const [text, date] of [['Account 12345678 15/03/26 pay now', '15/03/26'], ['Account 12345678 15.03.2026', '15.03.2026'], ['Account: 12345678 31/12/2026', '31/12/2026'], ['অ্যাকাউন্ট ১২৩৪৫৬৭৮ ১৫/০৩/২০২৬', '১৫/০৩/২০২৬']]) {
    const out = S.redactPii(text).text;
    assert(out.includes('[ACCOUNT]') && out.includes(date) && !out.includes('12345678') && !out.includes('১২৩৪৫৬৭৮'), `${text} → ${out}`);
  }
});

test('wording judged bad only for its link is not a scam script; wording with its own signs still is (invented data)', () => {
  const words = 'Hi! The photos from Saturday are here: https://parcel-fee.example/pay/now';
  const linkOnly = { id: 'a', at: '2026-03-01T10:00:00Z', verdict: 'Suspicious', text: words, heuristics: H.analyze({ text: 'Hi! The photos from Saturday are here:' }) };
  assert.strictEqual(linkOnly.heuristics.hits.length, 0, 'fixture: the wording alone matches no pattern');
  const rec = S.toTemplateRecord(linkOnly);
  assert.strictEqual(rec.wordingSigns, false);
  const q = { id: 'b', at: '2026-03-02T10:00:00Z', text: 'Hi! The photos from Saturday are here: https://parcel-fee.example/album' };
  const m = S.findSimilar(q, [rec]);
  assert.strictEqual(m.length, 1, 'still listed as the same wording');
  assert.strictEqual(S.simpleReason(m), null, 'but not offered as a reason');
  assert.strictEqual(S.observation(m).weight, 'weak');
  assert.strictEqual(S.exportPack([linkOnly], { name: 'Invented pack' }).entries.length, 0, 'never exported as a scam script');
  // The same flow with wording that carries its own signs still counts, and older records without the flag keep working.
  const scamText = 'Your parcel is held at customs. Pay the release fee of 250 Tk within 24 hours or it will be returned: https://parcel-fee.example/pay';
  const scam = { id: 'c', at: '2026-03-01T10:00:00Z', verdict: 'Likely scam', text: scamText, heuristics: H.analyze({ text: scamText }) };
  assert(scam.heuristics.hits.length > 0, 'fixture: the scam wording matches patterns');
  const q2 = { id: 'd', at: '2026-03-02T10:00:00Z', text: scamText.replace('/pay', '/release') };
  assert(S.simpleReason(S.findSimilar(q2, [S.toTemplateRecord(scam)])), 'wording with its own signs is a script');
  const legacy = { ...S.toTemplateRecord(linkOnly) }; delete legacy.wordingSigns;
  assert(S.simpleReason(S.findSimilar(q, [legacy])), 'records saved before the flag behave as before');
});

process.exit(failed ? 1 : 0);
