// Consent before a case is sent to claude.ai (docs/COMPETITORS.md §4 item 5): exact wording, PII removal on by
// default, every handoff button goes through the dialog. Invented data only. Run: npm test
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const ROOT = path.join(__dirname, '..'), read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const ctx = { window: {}, URL }; vm.createContext(ctx);
for (const f of ['public/scam.js', 'public/shared/prompt.js', 'public/handoff.js']) vm.runInContext(read(f), ctx);
const H = ctx.window.DeduceHeuristics, P = ctx.window.ScamBunkerPrompt, X = ctx.window.ScamBunkerHandoff;
assert(X, 'handoff.js exports window.ScamBunkerHandoff');
const norm = s => s.replace(/[’‘]/g, "'");

// Exact copy.
assert.strictEqual(norm(X.COPY['handoff.body']), "This sends the message text, links and any numbers in it to claude.ai, a service run by Anthropic. It will be in your Claude history and in this browser's history. Your Claude plan applies.");
assert.strictEqual(X.COPY['handoff.redact'], 'Remove phone numbers, emails and names first');
assert.strictEqual(X.COPY['handoff.send'], 'Send'); assert.strictEqual(X.COPY['handoff.cancel'], 'Cancel');
console.log('✓ dialog copy is exact');

// Redaction of invented data.
const text = 'Dear Ayla Brightwater, your parcel is on hold. Call +44 7700 900123 or 01632 960 001, or mail parcel.desk@example.invalid. Regards, Tomas Quill';
const r = X.redactText(text);
for (const leak of ['7700 900123', '01632 960 001', 'parcel.desk@example.invalid', 'Ayla', 'Brightwater', 'Tomas Quill']) assert(!r.includes(leak), `"${leak}" removed: ${r}`);
for (const ph of [X.PH.phone, X.PH.email, X.PH.name]) assert(r.includes(ph), `placeholder ${ph}`);
assert(r.includes('your parcel is on hold'), 'message itself kept');
const keep = 'Hi Mum, the meeting is on 2026-03-14 at 10:30, invoice 1234, pay 1.99 now. Sir, see https://example.invalid/track?id=12345';
assert.strictEqual(X.redactText(keep), keep, 'dates, times, small numbers, links and words like Mum/Sir are kept');
assert.strictEqual(X.redactText('কল করুন ০১৭১১-০০০০০০'), `কল করুন ${X.PH.phone}`, 'Bangla digits');
console.log('✓ phone numbers, emails and names are replaced by placeholders; other text kept');

// Numbers in links, percent-encoded emails and name fields in photo metadata are removed too.
const linky = X.redactText('Chat on https://wa.me/447700900123 or https://example.invalid/c?phone=%2B447700900124&m=desk%40example.invalid or tel:+447700900125');
for (const leak of ['447700900123', '447700900124', 'desk%40example.invalid', '447700900125']) assert(!linky.includes(leak), `"${leak}" removed: ${linky}`);
const meta = X.redactDeep({ text: 'Photo from Ruthven Okafor-Lyle attached', forensics: { exif: { Artist: 'Ruthven Okafor-Lyle', Copyright: '© Ruthven Okafor-Lyle', Make: 'Examplecam' }, textChunks: { Author: 'Ruthven Okafor-Lyle' } } });
assert(!JSON.stringify(meta).includes('Ruthven'), `metadata names removed everywhere: ${JSON.stringify(meta)}`);
assert.strictEqual(meta.forensics.exif.Make, 'Examplecam', 'other metadata kept');
// Tracking IDs and date-plus-time stamps are not phone numbers.
for (const k of ['Order #20241126103 has been dispatched.', 'Sent 2026-03-14 10:30, paid 14/03/2026 09:15.']) assert.strictEqual(X.redactText(k), k, `kept: ${k}`);
assert.strictEqual(X.redactText('On 2026-03-14 07700 900123 called'), `On 2026-03-14 ${X.PH.phone} called`, 'date kept, number after it removed');
for (const leak of ['Phone #07700900126', 'call 44-20-7946-0018 now', 'Tel: 12-03-2026-7']) assert(!/\d{4}/.test(X.redactText(leak).replace(/2026/, '')), `removed: ${leak} → ${X.redactText(leak)}`);
for (const leak of ['https://signal.me/#p/+447700900127', 'https://t.me/+447700900128', 'Order #20241126103\n07700 900129', 'Order #20241126103 07700 900129']) assert(!/90012[789]/.test(X.redactText(leak)), `removed: ${leak} → ${X.redactText(leak)}`);
assert.strictEqual(X.redactText('Order #123-4567890-1234567'), 'Order #123-4567890-1234567', '3-7-7 order reference kept whole');
assert.strictEqual(X.redactText('Order #123-4567890-1234567 07700 900135'), 'Order #123-4567890-1234567 [phone number removed]', 'number after a long reference removed');
for (const leak of ['Delivery #07700900134', 'Order #০১৭১২৩৪৫৬৭৮']) assert(X.redactText(leak).endsWith('#[phone number removed]'), `national phone after a label removed: ${leak} → ${X.redactText(leak)}`);
for (const leak of ['Account #+447700900133', 'Order #12345-07700900133', 'Ref #(07700) 900133']) assert(!/900133/.test(X.redactText(leak)), `phone in an ID position removed: ${leak} → ${X.redactText(leak)}`);
assert.strictEqual(X.redactText('Order #12345-07700900133'), 'Order #12345-[phone number removed]', 'ID part kept, phone part removed');
for (const leak of ['Order #1234-07700-900123', 'Order #123456-202-555-0123', 'Order #1234-5678-9012-07700 900123']) assert(!/900123|555-0123/.test(X.redactText(leak)), `hyphenated phone after an ID removed: ${leak} → ${X.redactText(leak)}`);
for (const leak of ['my new number #07700900131', 'Text me #07700900131', 'WhatsApp #07700900131']) assert(!/900131/.test(X.redactText(leak)), `unlabelled # number removed: ${leak}`);
for (const sp of ['\u00a0', '\u202f', '\u2009']) assert(!/900130/.test(X.redactText(`Call 07700${sp}900130`)), 'phone with a non-breaking or thin space removed');
assert(X.redactText('Order #20241126103 07700 900129').startsWith('Order #20241126103 '), 'order ID kept beside a removed number');
for (const k of ['Confirmation #20241126104', 'Reservation #20241126105', 'Delivery #20241126106', 'Tracking number #20241126103', 'https://t.me/+AbC123defGhi', 'https://t.me/examplechannel']) assert.strictEqual(X.redactText(k), k, `kept: ${k}`);
const ev = 'https://www.facebook.com/events/123456789012345/';
assert.strictEqual(X.redactText(ev), ev, 'event IDs in links are kept');
const tool = X.redactDeep({ text: 'Edited in Examplepix Studio', forensics: { exif: { Software: 'Examplepix Studio' }, 'xmp:CreatorTool': 'Examplepix Studio' } });
assert(tool.text.includes('Examplepix Studio') && tool.forensics['xmp:CreatorTool'] === 'Examplepix Studio', 'editing software is not a person');
console.log('✓ numbers in links, encoded emails and metadata names removed; tracking IDs and timestamps kept');

// Prompt built from a redacted case contains no PII; the unredacted one does (so the box really matters).
const h = H.analyze({ text });
const body = redact => { const c = { text, url: '', heuristics: { score: h.score, verdict: h.verdict, category: h.category, hits: h.hits.map(x => `${x.category}: ${x.label} ["${x.match}"]`), links: h.links, coordination: h.coordination, entities: h.entities } }; return { case: redact ? X.redactDeep(c) : c }; };
const clean = P.buildHandoffPrompt(body(true)), raw = P.buildHandoffPrompt(body(false));
for (const leak of ['900123', '960 001', 'parcel.desk@example.invalid', 'Brightwater', 'Quill']) { assert(!clean.includes(leak), `prompt leaks ${leak}`); assert(raw.includes(leak), `unredacted prompt has ${leak}`); }
assert(clean.includes(X.PH.phone) && clean.includes(X.PH.email), 'placeholders in the prompt');
assert(!decodeURIComponent(X.claudeUrl(clean)).includes('900123'), 'URL carries no phone number');
assert(X.claudeUrl('x'.repeat(X.URL_LIMIT)) === 'https://claude.ai/new', 'long prompts never go in the URL');
console.log('✓ prompt with removal on has placeholders, not the numbers/emails/names');

// What-is-sent list.
assert(X.whatIsSent({ text, heuristics: h }, { redact: true }).some(s => /removed/.test(s)));
assert(X.whatIsSent({ text, heuristics: h }, { redact: false }).some(s => /^Phone numbers and email addresses/.test(s)));
assert(X.whatIsSent({ text: 'x', forensics: {} }).some(s => /photo itself is not sent/.test(s)));
// Sent state.
const c = { id: 'case-1' }; assert(!X.wasSent(c)); X.markSent(c); assert(X.wasSent(c));
console.log('✓ what-is-sent list and sent state');

// Wiring: removal on by default, every [data-handoff] goes through confirm(), no window.open anywhere else.
const hs = read('public/handoff.js'), appJs = read('public/app.js'), simple = read('public/simple.js'), index = read('public/index.html');
assert(/id="handoff-redact" checked/.test(hs) && /box\.checked = true/.test(hs), 'removal box ticked by default, every time');
const opens = [...hs.matchAll(/window\.open\(/g)];
assert.strictEqual(opens.length, 1, 'one window.open in handoff.js');
{ const app = read('public/app.js'), fn = app.slice(app.indexOf('async function handoffPrompt'), app.indexOf('function handoff()'));
  assert(fn && !/post\(|fetch\(/.test(fn), 'the prompt preview is built in the browser, nothing is posted before Send'); }
assert(hs.indexOf('window.open(') > hs.indexOf('const onSend'), 'window.open only inside the Send handler');
assert(hs.indexOf('clipboard.writeText') > hs.indexOf('const onSend'), 'clipboard written only after Send');
assert(!/https:\/\/claude\.ai/.test(appJs + simple), 'only handoff.js builds a claude.ai address');
assert(!/window\.open\([^)]*claude/.test(appJs + simple), 'nothing else opens claude.ai');
assert(/\[data-handoff\]'\)\) handoff\(\)/.test(appJs) && /ScamBunkerHandoff\.confirm/.test(appJs), 'every [data-handoff] click goes through confirm()');
assert((appJs.match(/data-handoff/g) || []).length >= 2 && /data-handoff>\$\{esc\(t\('result\.handoff'\)\)\}</.test(simple) && JSON.parse(read('public/locales/en.json'))['result.handoff'] === 'Get an AI second opinion (opens claude.ai)' && /data-handoff/.test(index), 'Simple and Investigator buttons are [data-handoff]');
assert(/wasSent\(c\) \? t\(SB\.isStatic\(\) \? 'foot\.browser\.sent' : 'foot\.device\.sent'\)/.test(simple) && ['foot.browser.sent', 'foot.device.sent'].every(k => / You sent this case to claude\.ai\.$/.test(JSON.parse(read('public/locales/en.json'))[k])), 'Simple footer changes after a handoff');
assert(/<script defer src="handoff\.js"><\/script>/.test(index), 'handoff.js is loaded');
console.log('✓ every handoff button uses the consent dialog; navigation only on Send');

// Coordinator repros: a phone glued to text by a hyphen is still removed; a labelled reference without a dialing prefix stays.
assert.strictEqual(X.redactText('Call me on +8801712345678-ORDER#5521 now'), 'Call me on [phone number removed]-ORDER#5521 now');
assert.strictEqual(X.redactText('Order #00000001234 was delivered'), 'Order #00000001234 was delivered');
assert.strictEqual(X.redactText('Delivery #07700900123'), 'Delivery #[phone number removed]', 'national-format phone after a label still removed');
assert.strictEqual(X.redactText('Ref #০১৭১২৩৪৫৬৭৮'), 'Ref #[phone number removed]', 'Bangla-digit national phone after a label removed');
console.log('✓ hyphen-glued phone removed; zero-padded labelled reference kept');

// A hyphen-joined ID in a link stays (the link must still open); a '+' number glued after a hyphen is removed.
assert.strictEqual(X.redactText('https://news.example/story-12345678'), 'https://news.example/story-12345678');
assert.strictEqual(X.redactText('ticket-12345678 and REF-+8801712345678'), 'ticket-12345678 and REF-[phone number removed]');
console.log('✓ links keep hyphenated post IDs; a +number after a hyphen is removed');

assert.strictEqual(X.redactText('Ref #00298123456'), 'Ref #[phone number removed]', '00 international prefix after a label removed');
assert.strictEqual(X.redactText('Order #00000001234 was delivered'), 'Order #00000001234 was delivered');
console.log('✓ 00-prefixed international number after a label removed');

// A bullet hyphen, or a hyphen after a non-Latin word, doesn't hide a phone.
assert.strictEqual(X.redactText('Numbers:\n-07700900123\n-+447700900123'), 'Numbers:\n-[phone number removed]\n-[phone number removed]');
assert.strictEqual(X.redactText('নম্বর-+8801712345678 নম্বর-01712345678'), 'নম্বর-[phone number removed] নম্বর-[phone number removed]');
console.log('✓ phones after bullet hyphens and Bangla-word hyphens removed');

// 00 + at most 15 digits is the longest international number; an 18-digit labelled reference stays.
assert.strictEqual(X.redactText('Tracking #001234567890123456'), 'Tracking #001234567890123456');
console.log('✓ 18-digit 00-led tracking reference kept');

// Negative map coordinates in links are not phones.
assert.strictEqual(X.redactText('https://www.openstreetmap.org/?mlat=-33.868820&mlon=151.209290#map=15/-33.868820/151.209290'), 'https://www.openstreetmap.org/?mlat=-33.868820&mlon=151.209290#map=15/-33.868820/151.209290');
console.log('✓ negative coordinates in map links kept');

assert(!/004420794600/.test(X.redactText('Ref #004420794600-1234567')), 'an 00 phone joined to a 7-digit group is still removed');
assert.strictEqual(X.redactText('Order #123-4567890-1234567'), 'Order #123-4567890-1234567');
console.log('✓ 00 phone inside a grouped reference removed');

assert.strictEqual(X.redactText('Call 020.79460123 now'), 'Call [phone number removed] now', 'one-dot phone in text removed');
console.log('✓ one-dot phone outside links removed');

assert.strictEqual(X.redactText('Phone:-07700900123'), 'Phone:-[phone number removed]', 'label colon-hyphen');
console.log('✓ Phone:- label doesn\'t hide a number');

assert.strictEqual(X.redactText('Send 0.01234567 BTC to -33.868820, 151.209290 now'), 'Send 0.01234567 BTC to -33.868820, 151.209290 now', 'amounts and coordinate pairs kept');
assert.strictEqual(X.redactText('Call 020.79460123 now'), 'Call [phone number removed] now');
console.log('✓ decimal amounts and coordinate pairs kept; one-dot phone still removed');

for (const leak of ['Call 1.2025550123 now', 'Call 020.7946012, 020.7946013']) assert(!/7946012|2025550123/.test(X.redactText(leak)), `dotted phone removed: ${X.redactText(leak)}`);
assert.strictEqual(X.redactText('Send 0.01234567 BTC to -33.868820, 151.209290 now'), 'Send 0.01234567 BTC to -33.868820, 151.209290 now');
console.log('✓ dotted country-code and comma-separated dotted phones removed');

// Every remote AI path (public/ai.js, app.js, video.js) asks through this same dialog; only on-device providers skip it.
assert.strictEqual(X.isRemote({ kind: 'local' }), false);
assert.strictEqual(X.isRemote({ kind: 'cloud' }), true);
assert.strictEqual(X.isRemote(null), true, 'an unknown provider counts as remote');
assert(X.COPY['consent.title'].includes('{to}') && X.COPY['consent.body'].includes('Nothing is sent until you press Send'));
const sentCase = {}; X.markSent(sentCase, 'Test Cloud'); assert.strictEqual(sentCase.sentTo, 'Test Cloud');
console.log('✓ remote providers need consent; the dialog names who receives the case');

for (const s of ['Phone:+44 7700 900123', 'Phone:07700900123', 'tel.:01712345678', 'WhatsApp: +8801712345678']) assert(!/\d{4}/.test(X.redactText(s)), `labelled phone removed: ${X.redactText(s)}`);
assert.strictEqual(X.redactText('Meet at 9:41 or 10:30'), 'Meet at 9:41 or 10:30', 'times kept');
assert(X.whatIsSent({ forensics: {} }, { photo: true }).includes(X.COPY['handoff.item.photoSent']), 'the dialog says when the photo itself is sent');
console.log('✓ Phone:/Tel: labelled numbers removed; times kept; photo sending is listed');

// Regression: long prompts (>= URL_LIMIT) open an empty claude.ai/new chat without transferring the prompt,
// so handoff.js must only call markSent(kase) when short === true (prompt < URL_LIMIT).
const handoffSrc = read('public/handoff.js');
assert.match(handoffSrc, /const img = !!kase\?\.forensics, short = p\.length < URL_LIMIT;\s*if \(short\) markSent\(kase\);/, 'long prompts must not mark the case as sent');
console.log('✓ long handoffs (>= URL_LIMIT) do not falsely mark the case as sent');
