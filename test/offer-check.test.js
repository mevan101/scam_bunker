// Offer letters and saved emails: reading files, checking signatures, and the checks on the letter. Run: npm test
// Fixtures are invented (test/fixtures/letters). The signing key was made for these tests.
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), file = n => new Uint8Array(fs.readFileSync(path.join(__dirname, 'fixtures/letters', n)));
globalThis.window = globalThis; for (const f of ['scam.js', 'intake-contact.js', 'shared/doc-read.js', 'shared/eml-read.js', 'shared/pii.js', 'shared/pdf-sign.js', 'shared/sender-core.js', 'shared/offer-core.js']) vm.runInThisContext(read('public/' + f), { filename: f });
const D = globalThis.ScamBunkerDoc, E = globalThis.ScamBunkerEml, O = globalThis.ScamBunkerOffer, bytes = s => new Uint8Array(Buffer.from(s, 'latin1'));
const tests = [], test = (n, f) => tests.push([n, f]), ids = a => a.signals.map(s => s.id);

test('a PDF and a Word file give their text, dates and author', async () => {
  const p = await D.read(file('fake-job.pdf')), w = await D.read(file('genuine-study.docx'));
  assert.match(p.text, /pay the visa processing fee of £900 within three\ndays\./); assert.match(p.text, /^Northgate Marine Services Ltd/); assert.strictEqual(p.meta.author, 'Example Author'); assert.match(p.meta.producer, /LibreOffice/);
  assert.match(w.text, /tuition fee for the first year is £21,300/); assert.strictEqual(w.meta.created, '2026-04-20T09:00:00.000Z');
});
test('Bangla in a PDF comes out in the right order', async () => assert.match((await D.read(file('bangla-job.pdf'))).text, /ভিসা প্রসেসিং ফি ৮০,০০০ টাকা তিন দিনের মধ্যে বিকাশ নম্বরে পাঠাতে হবে।/));
test('a PDF locked against editing opens; one that needs a password does not', async () => {
  for (const f of ['locked-rc4.pdf', 'locked-aes128.pdf', 'locked-aes256.pdf']) { const r = await D.read(file(f)); assert.ok(!r.encrypted && r.locked, f); assert.match(r.text, /University of Exampleton/, f); assert.match(r.meta.producer, /LibreOffice/, f); }
  const r = await D.read(file('needs-password.pdf')); assert.ok(r.encrypted); assert.strictEqual(r.text, '');
});
test('a scanned PDF gives its picture, an edit counts as a save, a launch action is seen', async () => {
  const jpg = '\xff\xd8\xff\xe0' + 'x'.repeat(50), pdf = `%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R/OpenAction<</S/JavaScript/JS(app.alert)>>>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/Resources<</XObject<</I 5 0 R>>>>/Contents 4 0 R>>endobj\n4 0 obj<</Length 5>>stream\n/I Do\nendstream endobj\n5 0 obj<</Subtype/Image/Width 1200/Height 1600/Filter/DCTDecode/Length ${jpg.length}>>stream\n${jpg}\nendstream endobj\ntrailer<</Root 1 0 R>>\nstartxref\n0\n%%EOF\nstartxref\n9\n%%EOF`;
  const r = await D.read(bytes(pdf)); assert.strictEqual(r.images.length, 1); assert.strictEqual(r.images[0].jpeg.length, jpg.length); assert.strictEqual(r.saves, 2); assert.ok(r.runs);
});
test('damaged and hostile files end quickly, with an error or what could be read', async () => {
  const good = Buffer.from(file('fake-job.pdf')), t0 = Date.now(), zlib = require('zlib');
  for (let i = 1; i < 40; i++) { const b = Buffer.from(good); for (let k = 0; k < 30; k++) b[(i * 7919 + k * 104729) % b.length] = (i * 31 + k) & 255; await D.read(new Uint8Array(b)).catch(() => { }); await D.read(new Uint8Array(good.subarray(0, good.length * i / 40 | 0))).catch(() => { }); }
  const loop = '%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Type/Pages/Kids[2 0 R 2 0 R 3 0 R]>>endobj 3 0 obj<</Type/Page/Contents 4 0 R/Resources 6 0 R>>endobj 4 0 obj<</Length 5>>stream\n/F Do\nendstream endobj 5 0 obj<</Subtype/Form/Resources 6 0 R/Length 11>>stream\n/F Do /F Do\nendstream endobj 6 0 obj<</XObject<</F 5 0 R>>>>endobj 7 0 obj 7 0 R endobj trailer<</Root 1 0 R/Info 7 0 R>>';
  assert.strictEqual((await D.read(bytes(loop))).text, '');
  await assert.rejects(D.read(bytes('%PDF-1.4\n1 0 obj' + '['.repeat(50000))).then(r => { if (!r.text) throw new Error('empty'); }));
  const wide = `%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Kids[3 0 R]>>endobj 3 0 obj<</Type/Page/Contents 4 0 R/Resources<</Font<</F 5 0 R>>>>>>endobj 4 0 obj<</Length 24>>stream\nBT /F 9 Tf <0001> Tj ET \nendstream endobj 5 0 obj<</Subtype/Type0/DescendantFonts[<</W[${'0 65535 500 '.repeat(20000)}]>>]>>endobj trailer<</Root 1 0 R>>`;
  await D.read(bytes(wide));
  const bomb = zlib.deflateSync(Buffer.alloc(40e6)).toString('latin1');
  await assert.rejects(D.read(bytes(`%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Kids[3 0 R]>>endobj 3 0 obj<</Type/Page/Contents 4 0 R>>endobj 4 0 obj<</Filter/FlateDecode/Length ${bomb.length}>>stream\n${bomb}\nendstream endobj trailer<</Root 1 0 R>>`)), e => e.code === 'too-big');
  assert.ok(Date.now() - t0 < 15000, `${Date.now() - t0} ms`);
});
test('files we cannot read are named', async () => {
  for (const [b, n, c] of [['\xd0\xcf\x11\xe0zz', 'a.doc', 'doc'], ['\xd0\xcf\x11\xe0zz', 'a.msg', 'msg'], ['hello', 'a.pdf', 'unsupported'], ['PK\x03\x04zz', 'a.docx', 'not-zip']]) await assert.rejects(D.read(bytes(b), n), e => e.code === c || !!assert.strictEqual(e.code, c));
});

const eml = Buffer.from(file('job-email.eml')).toString('latin1'), key = JSON.parse(read('test/fixtures/letters/job-email.key.json')), look = async n => n === key.name ? key.txt : '';
const result = async (s, l = look) => (await E.verify(E.parse(bytes(s)), l)).result;
test('an email gives its text, links and attachment', async () => {
  const m = E.parse(bytes(eml)); assert.strictEqual(m.text, 'Dear Rahim,\nYour offer letter is attached. www.northgate-marine.example'); assert.strictEqual(m.links[0].href, 'https://pay.example.net/x');
  assert.strictEqual(m.files[0].name, 'Offer letter.pdf'); assert.match((await D.read(m.files[0].bytes)).text, /Warehouse Assistant/);
});
test('a valid signature passes, with either line ending', async () => { assert.strictEqual(await result(eml), 'pass'); assert.strictEqual(await result(eml.replace(/\r\n/g, '\n')), 'pass'); });
test('any change to the sender, subject or text fails the signature', async () => {
  assert.strictEqual(await result(eml.replace('northgate.hr@gmail', 'boss.hr@gmail')), 'fail'); assert.strictEqual(await result(eml.replace('Subject: Your', 'Subject: My')), 'fail');
  assert.strictEqual(await result(eml.replace('your offer letter is attached', 'your offer letter is cancelled')), 'fail'); assert.strictEqual(await result('From: hr@northgate-marine.example\r\n' + eml), 'fail', 'a second From line');
  assert.strictEqual(await result(eml.replace(/\bbh=/, 'l=5; bh=')), 'unsupported', 'only part of the text is signed');
});
test('no key, no signature and a failed lookup are told apart', async () => {
  assert.strictEqual(await result(eml, async () => ''), 'nokey'); assert.strictEqual(await result(eml.slice(eml.indexOf('From:'))), 'none');
  await assert.rejects(result(eml, async () => { throw Object.assign(new Error('x'), { code: 'lookup' }); }));
});
test('a signature by another domain is not a pass', async () => {
  const c = require('crypto'), { privateKey, publicKey } = c.generateKeyPairSync('rsa', { modulusLength: 2048 }), body = 'Hello\r\n', bh = c.createHash('sha256').update(body).digest('base64');
  const h = `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mailer.example; s=k; h=from; bh=${bh}; b=`, b = c.sign('sha256', Buffer.from(`from:hr@northgate.example\r\n${h.replace('DKIM-Signature: ', 'dkim-signature:')}`), privateKey).toString('base64');
  assert.strictEqual(await result(`${h}${b}\r\nFrom: hr@northgate.example\r\n\r\n${body}`, async () => 'p=' + publicKey.export({ type: 'spki', format: 'der' }).toString('base64')), 'other');
});

test('an agent’s free address, a wrong weekday, a late file and a blank are found', () => {
  const text = 'Offer of employment\nMonday, 14 April 2026\nDear [Candidate Name],\nWe are pleased to offer you the position of driver. Your basic salary is 900. Write to hr@northgate.example or see www.northgate.example for more about us and the job.\nYours sincerely, HR';
  const a = O.analyze({ text, doc: { kind: 'pdf', meta: { created: '2026-07-01T00:00:00Z', modified: '2026-07-09T00:00:00Z', producer: 'iLovePDF' } }, email: { from: 'x@gmail.com' } });
  assert.deepStrictEqual(ids(a).sort(), ['changed', 'editor', 'late', 'placeholder', 'senderFree', 'weekday']); assert.strictEqual(a.outcome, 'check');
});
test('dates that can be read two ways are shown, not compared', () => { const a = O.analyze({ text: 'Appointment letter\n03/04/2026\nDear Rahim, we are pleased to appoint you as a clerk with a monthly salary of 30,000 taka. Please bring your certificates when you join us next month. Regards, HR' }); assert.strictEqual(a.facts.date, ''); assert.strictEqual(a.facts.dateText, '03/04/2026'); });
test('passport, ID and birth date are hidden; pay and phone numbers are not', () => {
  const t = O.maskIds('Passport No: AB1234567, NID 1234567890123, date of birth: 01/02/1999, salary 12,000, phone 01700000000');
  assert.ok(!/AB1234567|1234567890123|1999/.test(t)); assert.match(t, /12,000, phone 01700000000/);
});
const G = globalThis.ScamBunkerPdfSign, W = globalThis.ScamBunkerSender;
test('a PDF signature: valid, by the signer’s own certificate, changed, added to later, signed twice', async () => { // signed by an independent program (pyHanko) with made-up certificates
  const [ok] = await G.verify(file('signed.pdf')), [self] = await G.verify(file('signed-self.pdf')), [bad] = await G.verify(file('signed-changed.pdf')), [add] = await G.verify(file('signed-then-added.pdf')), two = await G.verify(file('signed-twice.pdf'));
  assert.deepStrictEqual([ok.state, ok.signer, ok.org, ok.issuer, ok.self, ok.whole], ['valid', 'Example Registrar', 'Example University', 'Example Test CA', false, true]);
  assert.deepStrictEqual([self.state, self.self], ['valid', true]); assert.strictEqual(bad.state, 'changed'); assert.deepStrictEqual([add.state, add.whole], ['valid', false]);
  assert.deepStrictEqual(two.map(x => [x.state, x.whole]), [['valid', false], ['valid', true]]); assert.deepStrictEqual(await G.verify(file('fake-job.pdf')), []);
});
test('any changed byte in the signed part or the signature is never valid, and a wider gap is refused', async () => {
  const good = file('signed.pdf'), s = Buffer.from(good).toString('latin1'), r = /ByteRange\s*\[\s*(\d+) (\d+) (\d+) (\d+)/.exec(s).slice(1).map(Number), hexEnd = s.indexOf('0000000000', r[1]);
  for (let i = 1; i < 40; i++) { const u = good.slice(), at = i % 2 ? (i * 7919) % r[1] : r[1] + 1 + (i * 104729) % (hexEnd - r[1] - 2); u[at] = u[at] === 0x31 ? 0x32 : 0x31; if (u[at] === good[at]) continue; const v = await G.verify(u); assert.ok(!v.some(x => x.state === 'valid' && at < r[1]), `byte ${at}`); }
  const wide = s.replace(/(ByteRange\s*\[\s*\d+ )(\d+)/, (m, a, n) => a + String(n - 9).padStart(n.length, '0')); assert.notStrictEqual((await G.verify(bytes(wide)))[0].state, 'valid');
});
test('a watermark is read, a normal letter has none', async () => { assert.deepStrictEqual((await D.read(file('watermark.pdf'))).watermarks, ['SPECIMEN']); assert.deepStrictEqual((await D.read(file('fake-job.pdf'))).watermarks, []); });
test('look-alike domains are found, different organisations are not', () => {
  for (const [a, b, r] of [['northgate-marlne.example', 'northgate-marine.example', 'letters'], ['exarnple-uni.edu', 'example-uni.edu', 'letters'], ['bk\u0430sh.com', 'bkash.com', 'letters'], ['northgate-marine.test', 'northgate-marine.example', 'ending'], ['northgate-marine-hr.example', 'northgate-marine.example', 'added'],
    ['northgate-marines.example', 'northgate-marine.example', 'close'], ['mail.northgate-marine.example', 'northgate-marine.example', ''], ['oxford.edu', 'stanford.edu', ''], ['manchester.ac.uk', 'winchester.ac.uk', ''], ['branch1.example', 'branch2.example', ''], ['gmail.com', 'northgate-marine.example', '']]) assert.strictEqual(W.lookalike(a, b), r, a + ' ' + b);
});
test('who sent it: one answer from all the evidence', () => {
  const j = x => { const r = W.judge({ domain: 'uni.example', dkim: 'none', ...x }); return [r.state, ...r.why]; };
  assert.deepStrictEqual(j({ dkim: 'pass' }), ['confirmed']); assert.deepStrictEqual(j({ dkim: 'pass', free: true }), ['free']); assert.deepStrictEqual(j({ dkim: 'error' }), ['unknown']);
  assert.deepStrictEqual(j({ dkim: 'pass', froms: 2 }), ['forged', 'twoFrom']); assert.deepStrictEqual(j({ dmarc: 'fail' }), ['forged', 'serviceFail']);
  assert.deepStrictEqual(j({ dkim: 'pass', dmarc: 'fail', policy: 'reject', mail: true }), ['confirmed']); // forwarding breaks the service's check, not the signature
  assert.deepStrictEqual(j({ policy: 'reject', mail: true }), ['doubt', 'strict']); assert.deepStrictEqual(j({ policy: '', mail: true }), ['unknown', 'open']); assert.deepStrictEqual(j({ policy: 'none', mail: false }), ['doubt', 'noMail']);
  assert.strictEqual(j({ dkim: 'pass', real: ['un1.example', 'university-example.test', 'other.example'] })[0], 'confirmed');
  assert.strictEqual(W.policy('v=DMARC1; pct=100; p=Reject; rua=mailto:x@y.example'), 'reject'); assert.strictEqual(W.policy('v=spf1 -all'), '');
});
const P = globalThis.ScamBunkerPii;
test('the reader’s details are replaced, the sender’s stay', () => {
  for (const x of require('./fixtures/personal-details.js').letters) { const t = P.standIn(x.text).text; assert.deepStrictEqual([x.hide.filter(w => t.includes(w)), x.keep.filter(w => !t.includes(w))], [[], []]); assert.strictEqual(P.standIn(t).text, t, 'a second pass changes nothing'); }
});
test('replacing details does not change what the checks find', () => { const L = require('./fixtures/offer-letters.js'); for (const t of [...L.fake, ...L.genuine]) assert.strictEqual(O.analyze({ text: P.standIn(t).text }).outcome, O.analyze({ text: t }).outcome); });
test('the To line of an email names the reader for certain', () => { const r = P.standIn('Your file, Rahim, is ready. Write to rahim.x@mail.example', { to: [{ name: 'Rahim Example', address: 'rahim.x@mail.example' }] }); assert.ok(!/rahim/i.test(r.text), r.text); });
test('a detail typed by hand is removed everywhere, but not the case id', () => assert.deepStrictEqual(P.hide({ id: 'Zed1', text: 'zed  one', list: [{ q: 'ZED ONE' }] }, 'Zed one'), { id: 'Zed1', text: '•••', list: [{ q: '•••' }] }));
test('hiding details in long repeated text is quick', () => { for (const u of ['Name: ', 'Dear Aa Bb ', 'To\nAa Bb\n', 'passport ', 'Aa ', 'নাম ', 'P<', '1 ', 'Mr Aa S/O ', 'Address: a\nName: Aa Bb\n', 'Dear Aa Bb,\n']) { const t = u.repeat(20000 / u.length), t0 = Date.now(); P.standIn(t); assert.ok(Date.now() - t0 < 1500, `${u} ${Date.now() - t0}`); } });
test('practice letters: no genuine one is told to stop, and the money in fake ones is shown', () => {
  const L = require('./fixtures/offer-letters.js'), stop = l => l.filter(t => O.analyze({ text: t }).outcome === 'stop');
  assert.deepStrictEqual(stop(L.genuine), []); assert.ok(stop(L.fake).length >= 15, `${stop(L.fake).length}`);
  assert.ok(L.fake.filter(t => O.analyze({ text: t, kind: 'job' }).money.length).length >= 34);
});
test('long repeated text does not freeze the page', () => { for (const u of ['pay ', 'visa ', 'no ', '1', 'www.', 'a@', 'passport ', 'paid a b ', 'ভিসা ', '[your ', '\n']) { const t = 'offer of employment ' + u.repeat(20000 / u.length), t0 = Date.now(); O.analyze({ text: t }); O.maskIds(t); assert.ok(Date.now() - t0 < 1500, u); } });
test('every sentence is in both languages, with the same blanks', () => {
  const en = JSON.parse(read('public/locales/en.json')), bn = JSON.parse(read('public/locales/bn.json')), src = read('public/offer-check.js'), pick = n => vm.runInNewContext('(' + new RegExp(`const ${n} = (\\{[\\s\\S]*?\\});\\n`).exec(src)[1] + ')'), want = {};
  for (const [k, v] of Object.entries(O.TEXT)) want['offer.sig.' + k] = v; for (const [k, v] of Object.entries(pick('STR'))) want['offer.ui.' + k] = v; for (const [k, v] of Object.entries({ ...pick('OUT'), verdict: pick('VERDICT') })) { want[`offer.out.${k}.title`] = v.title; want[`offer.out.${k}.text`] = v.text; }
  const blanks = s => (s.match(/\{\w+\}/g) || []).sort().join();
  for (const [k, v] of Object.entries(want)) { assert.strictEqual(en[k], v, k); assert.match(bn[k] || '', /[\u0980-\u09ff]/, k); assert.strictEqual(blanks(bn[k]), blanks(v), k); }
  assert.deepStrictEqual(Object.keys(en).filter(k => /^offer\./.test(k) && !(k in want)), []);
});
test('nothing says a letter is genuine', () => assert.doesNotMatch(read('public/offer-check.js') + JSON.stringify(O.TEXT), /(?:letter|offer) is (?:genuine|legitimate|safe|verified)/i));

(async () => { let bad = 0; for (const [n, f] of tests) try { await f(); console.log('✓', n); } catch (e) { bad++; console.log('✗', n, '\n ', e.stack.split('\n').slice(0, 4).join('\n  ')); } process.exit(bad ? 1 : 0); })();
