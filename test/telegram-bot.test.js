// Telegram checker (bots/telegram/): mocked Bot API, no network. Run: npm test
const assert = require('assert');
const { createBot, rateLimiter } = require('../bots/telegram/bot');
const { createEngine, pickLang, mask } = require('../bots/telegram/engine');
const { countryFor } = require('../bots/telegram/reporting');

const TOKEN = '123456:TEST-token-not-real-aaaaaaaaaaaaaaaa';
const engine = createEngine({ appUrl: 'https://example.test/scam_bunker/' });
const ME = { id: 999, is_bot: true, username: 'TestCheckerBot' };

// Invented messages only.
const BN_SCAM = 'আপনার বিকাশ একাউন্ট বন্ধ হয়ে যাবে। এখনই আপনার পিন নম্বর দিন। ওটিপি কোড 482913 পাঠান।';
const EN_SCAM = 'ALERT: Your account has been suspended. Verify your identity and confirm your card details immediately: http://examplebank.com.secure-verify-account.top/signin';

// A fake Bot API: answers getUpdates from a queue and records every other call.
function mockApi(batches = []) {
  const calls = [];
  const fetch = async (url, init) => {
    const method = url.split('/').pop(), body = JSON.parse(init.body || '{}');
    calls.push({ url, method, body });
    if (method === 'getMe') return { json: async () => ({ ok: true, result: ME }) };
    if (method === 'getUpdates') {
      if (!batches.length) await new Promise(r => setTimeout(r, 5)); // an idle long poll: yield like a real one
      const next = batches.shift();
      if (next instanceof Error) throw next;
      if (next && next.ok === false) return { json: async () => next };
      return { json: async () => ({ ok: true, result: next || [] }) };
    }
    return { json: async () => ({ ok: true, result: { message_id: 1 } }) };
  };
  return { fetch, calls, sent: () => calls.filter(c => c.method === 'sendMessage').map(c => c.body) };
}
const silent = { lines: [], log(...a) { this.lines.push(a.join(' ')); }, error(...a) { this.lines.push(a.join(' ')); } };
const msg = (id, text, extra = {}) => ({ update_id: id, message: { message_id: id, date: 0, chat: { id: 4242, type: 'private' }, from: { id: 4242, is_bot: false, first_name: 'Zorvexa', language_code: 'en' }, text, ...extra } });
function bot(batches, opts = {}) {
  const api = mockApi(batches);
  const b = createBot({ token: TOKEN, fetch: api.fetch, engine, log: silent, sleep: async () => { }, ...opts });
  b.me = ME;
  return { b, api };
}

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('Bangla getUpdates input gets a Bangla verdict, at most three reasons and an app link', async () => {
  const { b, api } = bot([[msg(1, BN_SCAM, { from: { id: 1, is_bot: false, first_name: 'T', language_code: 'bn' } })]]);
  await b.pollOnce();
  const [r] = api.sent();
  assert.ok(r, 'a reply was sent');
  assert.strictEqual(r.chat_id, 4242);
  assert.match(r.text, /^বিপদ: এটা (প্রায় নিশ্চিতভাবেই )?প্রতারণা/);
  assert.match(r.text, /কেন এমন মনে হচ্ছে/);
  assert.match(r.text, /এখন কী করবেন/);
  const reasons = r.text.split('\n').filter(l => /^\d+\. /.test(l));
  assert.ok(reasons.length >= 1 && reasons.length <= 3, `1-3 reasons, got ${reasons.length}`);
  assert.ok(r.text.includes('https://example.test/scam_bunker/'), 'app link');
  assert.match(r.text, /বাংলাদেশ-এ কোথায় জানাবেন[\s\S]*999[\s\S]*16247/, 'Bangladesh reporting routes');
  assert.ok(!r.text.includes('482913'), 'the code in the message is not echoed');
  assert.deepStrictEqual(r.link_preview_options, { is_disabled: true });
  assert.strictEqual(r.reply_parameters.message_id, 1);
  assert.strictEqual(b.offset, 2, 'offset moves past the update');
});

test('English scam: plain answer, reasons, what to do, country routes from the language tag', async () => {
  const { b, api } = bot([[msg(5, EN_SCAM, { from: { id: 2, is_bot: false, first_name: 'T', language_code: 'en-GB' } })]]);
  await b.pollOnce();
  const t = api.sent()[0].text;
  assert.match(t, /^Danger: This (is very likely|looks like) a scam/);
  assert.match(t, /Why we think so\n1\. /);
  assert.match(t, /What to do now\n• Don’t send money/);
  assert.match(t, /Report it in the United Kingdom\n• Report Fraud/);
  assert.ok(!/ask Claude/.test(t), 'no web-only advice');
  assert.ok(t.length < 4096);
});

test('a forwarded Bangla message keeps an English user\'s language; hidden text links are analysed', async () => {
  const fwd = msg(6, 'অভিনন্দন! আপনি পুরস্কার জিতেছেন। এখানে ক্লিক করুন', { forward_origin: { type: 'hidden_user', sender_user_name: 'X', date: 0 }, entities: [{ type: 'text_link', offset: 0, length: 5, url: 'http://192.0.2.7/claim-prize-login' }] });
  const { b, api } = bot([[fwd]]);
  await b.pollOnce();
  const t = api.sent()[0].text;
  assert.match(t, /^(Danger|Warning|No known pattern|Not sure): /, 'answered in English');
  assert.match(t, /192\.0\.2\.7|IP address/, 'the hidden link was checked');
  assert.strictEqual(pickLang({ languageCode: '', text: BN_SCAM }), 'bn');
  assert.strictEqual(pickLang({ languageCode: 'en', text: BN_SCAM, forwarded: true }), 'en');
  assert.strictEqual(pickLang({ languageCode: 'en', text: BN_SCAM }), 'bn', 'typing Bangla yourself gets Bangla');
});

test('a bare link is checked as a link; a forwarded "/start…" message is checked, not run', async () => {
  const bare = engine.check({ text: 'paypa1-login.top', languageCode: 'en' }).reply;
  const web = engine.check({ text: '', links: ['https://paypa1-login.top'], languageCode: 'en' }).reply;
  assert.strictEqual(bare.split('\n')[0], web.split('\n')[0], 'same verdict as the website link intake');
  assert.ok(!/^No known pattern/.test(bare), 'the .top link is flagged');
  assert.match(engine.check({ text: 'https://www.google.com.', languageCode: 'en' }).reply, /^No known pattern/, 'a full stop after a link is not part of it');
  assert.doesNotMatch(engine.check({ text: 'https://[2001:db8::1]', languageCode: 'en' }).reply, /malformed|not a valid/i, 'an IPv6 host keeps its closing bracket');
  assert.doesNotMatch(engine.check({ text: 'https://paypal-login-verify.top]', languageCode: 'en' }).reply, /^No known pattern/, 'a stray bracket after a link is not part of it');
  assert.doesNotMatch(engine.check({ text: 'https://paypal-login-verify.top/x?ref=facebook.com', languageCode: 'en' }).reply, /Facebook/, 'the platform comes from the host, not the query');
  const weak = engine.check({ text: 'Congratulations, you won a prize in the school art contest!', languageCode: 'en' }).reply;
  assert.match(weak, /We found a warning sign/, 'a rule hit under the warning line is not called "no warning signs"');
  assert.doesNotMatch(weak, /weak/i, 'nor called weak: the hit itself can be strong');
  assert.doesNotMatch(weak, /None of the scam/);
  const { b, api } = bot([[msg(15, '/start ' + EN_SCAM, { forward_origin: { type: 'hidden_user', sender_user_name: 'X', date: 0 } })]]);
  await b.pollOnce();
  assert.match(api.sent()[0].text, /^Danger: /);
  assert.strictEqual(countryFor('hu-HU', ''), 'EU');
});

test('/start (and /privacy) returns the privacy notice in the user\'s language', async () => {
  const { b, api } = bot([[msg(10, '/start'), msg(11, '/privacy', { from: { id: 3, is_bot: false, first_name: 'T', language_code: 'bn' } })]]);
  await b.pollOnce();
  const [en, bn] = api.sent();
  assert.match(en.text, /Telegram and the computer running this bot can see what you send/);
  assert.match(en.text, /Nothing is saved and nothing is sent to anyone else/);
  assert.match(en.text, /never send your PIN, OTP, passwords/);
  assert.ok(en.text.includes('https://example.test/scam_bunker/'));
  assert.match(bn.text, /গোপনীয়তা: .*কিছুই সংরক্ষণ করা হয় না/);
});

test('/report shows routes for a chosen country; /help lists the commands', async () => {
  const { b, api } = bot([[msg(12, '/report IN'), msg(13, '/report'), msg(14, '/help')]]);
  await b.pollOnce();
  const [inR, none, help] = api.sent().map(s => s.text);
  assert.match(inR, /Report it in India[\s\S]*cybercrime\.gov\.in[\s\S]*1930/);
  assert.match(none, /econsumer\.gov[\s\S]*\/report with its code: US, UK, IN, BD, EU/);
  assert.match(help, /\/report[\s\S]*\/privacy/);
  assert.strictEqual(countryFor('pt-br', ''), null);
  assert.strictEqual(countryFor('de-DE', ''), 'EU');
  assert.strictEqual(countryFor('en', 'bd'), 'BD', 'operator default');
  assert.strictEqual(countryFor('bn', ''), 'BD');
});

test('the 21st message in a minute is ignored (one "please wait" first)', async () => {
  let t = 1e6;
  const batch = Array.from({ length: 23 }, (_, i) => msg(100 + i, 'Hello, is the meeting still at 3pm?'));
  const { b, api } = bot([batch], { now: () => t });
  await b.pollOnce();
  const sent = api.sent();
  assert.strictEqual(sent.length, 21, '20 answers + 1 notice');
  assert.match(sent[20].text, /wait a minute/);
  assert.strictEqual(b.stats.limited, 3);
  t += 61e3;
  const l = rateLimiter({ max: 2, now: () => t });
  assert.deepStrictEqual(['a', 'a', 'a', 'a', 'b'].map(k => l.allow(k)), ['ok', 'ok', 'notify', 'drop', 'ok']);
  t += 61e3; l.allow('c');
  assert.strictEqual(l.size(), 1, 'old chats are forgotten');
});

test('photos and empty messages get the app link, and no file is downloaded', async () => {
  const { b, api } = bot([[msg(30, undefined, { photo: [{ file_id: 'F', width: 1, height: 1 }] }), msg(31, '   ')]]);
  await b.pollOnce();
  const [photo, empty] = api.sent().map(s => s.text);
  assert.match(photo, /did not open this file[\s\S]*https:\/\/example\.test\/scam_bunker\//);
  assert.match(empty, /Send me the text or link/);
  assert.ok(!api.calls.some(c => /getFile/.test(c.method)), 'never calls getFile');
});

test('groups: only commands, mentions and replies; /check in reply checks the replied-to message', async () => {
  const group = (id, text, extra) => msg(id, text, { chat: { id: -100, type: 'supergroup' }, ...extra });
  const replied = { message_id: 40, chat: { id: -100, type: 'supergroup' }, from: { id: 7, is_bot: false, first_name: 'S' }, text: EN_SCAM };
  const { b, api } = bot([[group(41, EN_SCAM), group(42, '/check', { reply_to_message: replied }), group(43, '/check@OtherBot', { reply_to_message: replied }), group(44, '@TestCheckerBot', { reply_to_message: replied })]]);
  await b.pollOnce();
  const sent = api.sent();
  assert.strictEqual(sent.length, 2, 'plain group chatter and other bots\' commands are ignored');
  assert.ok(sent.every(s => /^Danger: /.test(s.text)));
});

test('logs never contain message text, names, chat ids or the token', async () => {
  silent.lines.length = 0;
  const orig = console.log, origErr = console.error, seen = [];
  console.log = (...a) => seen.push(a.join(' ')); console.error = (...a) => seen.push(a.join(' '));
  try {
    const api = mockApi([[msg(50, EN_SCAM), msg(51, BN_SCAM)], new TypeError('fetch failed'), []]);
    const b = createBot({ token: TOKEN, fetch: api.fetch, engine, sleep: async () => { } }); // default logger = console
    const run = b.start();
    await new Promise(r => setTimeout(r, 50)); b.stop(); await run;
    assert.ok(api.sent().length === 2);
  } finally { console.log = orig; console.error = origErr; }
  const all = seen.join('\n');
  assert.match(all, /Telegram checker: on as @TestCheckerBot/);
  for (const bad of ['suspended', 'বিকাশ', '4242', 'Zorvexa', TOKEN, '123456']) assert.ok(!all.includes(bad), `log leaks ${bad}`);
});

test('network errors back off and polling continues; a rejected token stops cleanly', async () => {
  const waits = [];
  const api = mockApi([new TypeError('fetch failed'), new TypeError('fetch failed'), { ok: false, error_code: 429, description: 'Too Many Requests', parameters: { retry_after: 7 } }, [msg(60, 'hi there')]]);
  let b;
  b = createBot({ token: TOKEN, fetch: api.fetch, engine, log: silent, sleep: async ms => { waits.push(ms); if (waits.length > 4) b.stop(); } });
  const done = b.start();
  for (let i = 0; i < 50 && !api.sent().length; i++) await new Promise(r => setTimeout(r, 5));
  b.stop(); await done;
  assert.deepStrictEqual(waits.slice(0, 3), [1000, 2000, 7000], 'exponential backoff, then Telegram\'s retry_after');
  assert.strictEqual(api.sent().length, 1, 'the next batch is still answered');
  const bad = { fetch: async u => ({ json: async () => (/getMe$/.test(u) ? { ok: false, error_code: 401, description: 'Unauthorized' } : { ok: true, result: [] }) }) };
  silent.lines.length = 0;
  await createBot({ token: TOKEN, fetch: bad.fetch, engine, log: silent, sleep: async () => { } }).start();
  assert.match(silent.lines.join('\n'), /TELEGRAM_BOT_TOKEN was rejected/);
  assert.throws(() => createBot({ token: '', engine }), /TELEGRAM_BOT_TOKEN/);
});

test('one failing message does not stop the batch', async () => {
  const { b, api } = bot([[msg(70, 'first'), msg(71, 'second')]]);
  let n = 0; const real = api.fetch;
  b.call; // calls go through the mocked fetch
  const flaky = createBot({ token: TOKEN, engine, log: silent, sleep: async () => { }, fetch: async (u, i) => (/sendMessage$/.test(u) && n++ === 0 ? Promise.reject(new TypeError('fetch failed')) : real(u, i)) });
  flaky.me = ME;
  await flaky.pollOnce();
  assert.strictEqual(api.sent().length, 1);
  assert.strictEqual(flaky.stats.errors, 1);
});

test('quotes mask codes and card numbers; replies stay under Telegram\'s limit', () => {
  assert.strictEqual(mask('code 482913 now'), 'code •••••• now');
  assert.strictEqual(mask('call 01712345678'), 'call 01712345678', 'phone numbers stay visible');
  assert.strictEqual(mask('card 4111111111111111'), 'card ••••••');
  const long = engine.check({ text: (EN_SCAM + ' ').repeat(60), languageCode: 'en' });
  assert.ok(long.reply.length <= 4000 && /checked the first 4096 characters/.test(long.reply));
});

test('the web app and the bot share one wording implementation', () => {
  const fs = require('fs'), path = require('path'), vm = require('vm'), read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
  const ctx = { window: {}, URL }; vm.createContext(ctx);
  for (const f of ['public/i18n.js', 'public/scam.js', 'public/shared/plain-words.js', 'public/simple.js']) vm.runInContext(read(f), ctx);
  assert.strictEqual(ctx.window.ScamBunkerSimple.verdictCopy, ctx.window.ScamBunkerPlain.verdictCopy);
  const html = read('public/index.html');
  assert.ok(html.indexOf('"i18n.js"') < html.indexOf('shared/plain-words.js') && html.indexOf('shared/plain-words.js') < html.indexOf('"simple.js"'), 'index.html loads i18n.js, then the shared wording, then simple.js');
  const bn = JSON.parse(read('public/locales/bn.json'));
  for (const k of Object.keys(ctx.window.ScamBunkerPlain.VERDICTS)) assert.ok(bn[`verdict.${ctx.window.ScamBunkerPlain.slug(k)}`], `Bangla for verdict ${k}`);
  const r = engine.check({ text: BN_SCAM, languageCode: 'bn' }).reply;
  assert.ok(r.includes(bn['tone.danger']) && r.includes(bn['act.noMoney']), 'the bot replies with bn.json sentences');
});

test('web and Telegram give identical verdict wording, reasons and steps for the same input', () => {
  const fs = require('fs'), path = require('path'), vm = require('vm'), read = f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
  const ctx = { window: {}, URL }; vm.createContext(ctx);
  vm.runInContext(read('public/i18n.js'), ctx);
  for (const l of ['en', 'bn']) ctx.window.ScamBunkerI18n.add(l, JSON.parse(read(`public/locales/${l}.json`)));
  for (const f of ['public/scam.js', 'public/shared/plain-words.js', 'public/simple.js']) vm.runInContext(read(f), ctx);
  const H = ctx.window.DeduceHeuristics, S = ctx.window.ScamBunkerSimple, I = ctx.window.ScamBunkerI18n;
  const web = (lang, text, url = '') => { // what the website's Simple mode shows (public/app.js builds the case this way)
    I.use(lang);
    const h = H.analyze({ text, url }), c = { text, url, heuristics: h, platform: h.platform || '' }, v = { verdict: h.verdict, category: h.category, risk: h.score };
    const vc = S.verdictCopy(v, c);
    return { head: `${vc.toneWord}: ${vc.title}`, sub: vc.sub, reasons: S.plainReasons(c).slice(0, 3).map(r => r.text), acts: S.plainActions(c, v).map(a => a.text).filter(a => !/Claude/.test(a)) };
  };
  const cases = [
    ['en', EN_SCAM], ['bn', BN_SCAM], ['en', 'Type AMEN if you believe, and share this with everyone you love today.'],
    ['en', 'Hey, are we still on for lunch on Thursday at the usual place?'], ['en', 'ok'],
    ['en', 'Your account is locked. Send us the 6-digit code we texted you, then install AnyDesk so our technician can fix it. Visit https://secure-bank-verify.top/unlock'],
    ['en', 'Your parcel is on hold. Scan the QR code to pay the 1.99 redelivery fee.'],
  ];
  for (const [lang, text] of cases) {
    const w = web(lang, text), reply = engine.check({ text, languageCode: lang }).reply, lines = reply.split('\n');
    assert.strictEqual(lines[0], w.head, `headline for ${text.slice(0, 30)}`);
    assert.strictEqual(lines[2], w.sub, `sub-line for ${text.slice(0, 30)}`);
    for (const r of w.reasons) assert.ok(reply.includes(r), `reason "${r.slice(0, 40)}" for ${text.slice(0, 30)}`);
    for (const a of w.acts) assert.ok(reply.includes(`• ${a}`), `step "${a.slice(0, 40)}" for ${text.slice(0, 30)}`);
  }
  // URL-only input: the website checks it as a link, and so does the bot.
  const link = 'https://paypal-login-verify.top/x';
  assert.strictEqual(engine.check({ text: link, languageCode: 'en' }).reply.split('\n')[0], web('en', '', link).head, 'link-only headline');
});

test('weak-only rule matches read as a warning sign; no rule advice is dropped from the steps', () => {
  const weak = engine.check({ text: 'Type AMEN if you believe, and share this with everyone you love today.', languageCode: 'en' }).reply;
  assert.match(weak, /^Warning: We found a warning sign/, 'a weak match is a warning sign');
  assert.doesNotMatch(weak, /didn’t find known scam patterns/);
  // Many rules with their own advice: the remote-access step must survive however many come before it.
  const r = engine.check({ text: 'URGENT: your account is locked and your card blocked. Send the OTP code, pay the 50 USD release fee in gift cards, and install AnyDesk so our technician can fix it today: https://secure-bank-verify.top/unlock', languageCode: 'en' }).reply;
  assert.match(r, /Do not install apps or give anyone remote access/, 'remote-access advice kept');
  const steps = r.split('\n\n').find(b => b.startsWith('What to do now')).split('\n').filter(l => l.startsWith('• '));
  assert.ok(steps.length > 4, `every step is listed, not the first four (${steps.length})`);
  assert.ok(r.length < 4096, 'still under Telegram’s limit');
});

test('Item 8: TELEGRAM_API_BASE env, deduped econsumer.gov, no mid-URL quote cut, ECONNREFUSED log, Bangla advice, BD routes for EN users', async () => {
  // 1. TELEGRAM_API_BASE env is used by createBot
  const prevBase = process.env.TELEGRAM_API_BASE;
  let seenUrl = '';
  try {
    process.env.TELEGRAM_API_BASE = 'http://127.0.0.1:9999/';
    const b = createBot({ token: TOKEN, engine, log: { log() { }, error() { } }, fetch: async u => { seenUrl = u; return { ok: true, status: 200, json: async () => ({ ok: true, result: { id: 1, username: 't' } }) }; } });
    await b.call('getMe');
    assert.strictEqual(seenUrl, `http://127.0.0.1:9999/bot${TOKEN}/getMe`, 'TELEGRAM_API_BASE env is respected without double slash');
  } finally {
    if (prevBase === undefined) delete process.env.TELEGRAM_API_BASE; else process.env.TELEGRAM_API_BASE = prevBase;
  }

  // 2. Dedupe repeated report links (econsumer.gov link must appear at most once)
  const enReply = engine.check({ text: EN_SCAM, languageCode: 'en' }).reply;
  const ecLinks = (enReply.match(/https:\/\/www\.econsumer\.gov/gi) || []).length;
  assert.strictEqual(ecLinks, 1, `econsumer.gov link should appear once, got ${ecLinks}`);

  // 3. Never cut a quote mid-URL
  const longUrl = 'https://secure-account-verify-login.example.top/path/to/confirm/session/token12345';
  const urlReply = engine.check({ text: `URGENT: verify your account now at ${longUrl} before it is locked`, languageCode: 'en' }).reply;
  assert.doesNotMatch(urlReply, /https?:\/\/[^\s]*…/, 'must never cut a quote mid-URL');

  // 4. Log refused connections with the error code (including AggregateError), never "TypeError"
  const errs = [];
  const agg = new AggregateError([Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:1'), { code: 'ECONNREFUSED' })], 'AggregateError');
  const fetchErr = new TypeError('fetch failed', { cause: agg });
  const bErr = createBot({
    token: TOKEN, engine,
    log: { log() { }, error: m => errs.push(String(m)) },
    sleep: async () => { bErr.stop(); },
    fetch: async () => { throw fetchErr; },
  });
  await bErr.start();
  assert.ok(errs.some(m => m.includes('ECONNREFUSED')), `expected ECONNREFUSED in log, got: ${errs.join(' | ')}`);
  assert.ok(!errs.some(m => m.includes('TypeError')), `must not log TypeError: ${errs.join(' | ')}`);

  // 5. Bangla replies translate the generic advice steps
  const bnReply = engine.check({ text: 'জরুরি: আপনার বিকাশ অ্যাকাউন্ট বন্ধ হয়ে যাবে। এখনই আপনার OTP কোড আর PIN পাঠান এবং নিচের লিংকে ক্লিক করুন https://bkash-verify.top/pin', languageCode: 'bn' }).reply;
  assert.doesNotMatch(bnReply, /Never share a code|Check with the company|Slow down\.|Do not tap the link/, 'generic steps must be translated in Bangla');
  assert.match(bnReply, /কখনো কোনো কোড, পিন/, 'Bangla translated dont_share_code step present');

  // 6. Bangladesh report routes shown when message is Bangla, Banglish, or mentions bKash/Nagad/Rocket even if Telegram language is English
  for (const sample of [
    'Your bKash account will be suspended! Send your PIN and OTP immediately to keep it active.',
    'Urgent Nagad verification: share your 6-digit OTP code now or your wallet will be blocked.',
    'Apnar Rocket account verify korun, ekhoni 500 taka pathan ar PIN din.',
    BN_SCAM,
  ]) {
    const r = engine.check({ text: sample, languageCode: 'en' });
    assert.strictEqual(r.country, 'BD', `expected BD country for "${sample.slice(0, 40)}"`);
    assert.match(r.reply, /16247|999|cirt\.gov\.bd/, `expected Bangladesh report routes in reply for "${sample.slice(0, 40)}"`);
  }
});

(async () => {
  let failed = 0;
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`✓ ${name}`); } catch (e) { failed++; console.error(`✗ ${name}\n  ${e.stack}`); }
  }
  if (failed) { console.error(`${failed} Telegram bot test(s) failed`); process.exit(1); }
})();
