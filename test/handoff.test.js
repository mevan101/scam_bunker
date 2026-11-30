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
assert(hs.indexOf('window.open(') > hs.indexOf('const onSend'), 'window.open only inside the Send handler');
assert(hs.indexOf('clipboard.writeText') > hs.indexOf('const onSend'), 'clipboard written only after Send');
assert(!/https:\/\/claude\.ai/.test(appJs + simple), 'only handoff.js builds a claude.ai address');
assert(!/window\.open\([^)]*claude/.test(appJs + simple), 'nothing else opens claude.ai');
assert(/\[data-handoff\]'\)\) handoff\(\)/.test(appJs) && /ScamBunkerHandoff\.confirm/.test(appJs), 'every [data-handoff] click goes through confirm()');
assert((appJs.match(/data-handoff/g) || []).length >= 2 && /data-handoff>Get an AI second opinion \(opens claude\.ai\)</.test(simple) && /data-handoff/.test(index), 'Simple and Investigator buttons are [data-handoff]');
assert(/You sent this case to claude\.ai\./.test(simple) && /wasSent\(c\)/.test(simple), 'Simple footer changes after a handoff');
assert(/<script src="handoff\.js"><\/script>/.test(index), 'handoff.js is loaded');
console.log('✓ every handoff button uses the consent dialog; navigation only on Send');
