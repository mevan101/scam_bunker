// Zero-dependency tests for the i18n layer (public/i18n.js) and the locale files (public/locales/*.json).
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PUB = path.join(__dirname, '..', 'public');
const read = f => fs.readFileSync(path.join(PUB, f), 'utf8');
const en = JSON.parse(read('locales/en.json'));
const bn = JSON.parse(read('locales/bn.json'));
const I18n = require('../public/i18n.js');

const results = []; let fail = 0;
function t(name, fn) { try { fn(); results.push(name); console.log(`  ok  ${name}`); } catch (e) { fail++; console.log(`  FAIL ${name}\n       ${e.message}`); } }
const vars = s => [...String(s).matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
const tags = s => [...String(s).matchAll(/<\/?([a-z]+)\b/gi)].map(m => m[0].toLowerCase()).sort().join(' ');
const hrefs = s => [...String(s).matchAll(/href="([^"]*)"/g)].map(m => m[1]).sort().join(' ');

t('every key in en.json exists in bn.json', () => {
  const missing = Object.keys(en).filter(k => !(k in bn));
  assert.deepStrictEqual(missing, [], `missing in bn.json: ${missing.join(', ')}`);
});
t('bn.json has no keys that en.json lacks (English is the source)', () => {
  assert.deepStrictEqual(Object.keys(bn).filter(k => !(k in en)), []);
});
t('every value is a non-empty string', () => {
  for (const [k, v] of [...Object.entries(en), ...Object.entries(bn)]) assert.ok(typeof v === 'string' && v.trim(), k);
});
t('placeholders, HTML tags and links match between languages', () => {
  for (const k of Object.keys(en)) {
    assert.strictEqual(vars(bn[k]), vars(en[k]), `placeholders differ: ${k}`);
    assert.strictEqual(tags(bn[k]), tags(en[k]), `tags differ: ${k}`);
    assert.strictEqual(hrefs(bn[k]), hrefs(en[k]), `links differ: ${k}`);
  }
});
t('locale HTML is limited to safe inline tags and https or local links', () => {
  for (const [k, v] of Object.entries(en)) {
    for (const m of v.matchAll(/<\/?([a-z]+)/gi)) assert.ok(['a', 'b', 'em', 'span'].includes(m[1].toLowerCase()), `${k}: <${m[1]}>`);
    for (const h of hrefs(v).split(' ').filter(Boolean)) assert.ok(/^(https:\/\/|#|\.\/|guide\.html|tel:\+?\d+$)/.test(h), `${k}: ${h}`);
    assert.ok(!/\bon\w+=|javascript:/i.test(v), k);
  }
});
t('Bangla text is actually Bangla, and keeps the terms people use', () => {
  const bengali = Object.entries(bn).filter(([k]) => !/^(meta\.title|file\.meta|summary\.quote|inv\.subjects|guide\.read\.16)$/.test(k));
  for (const [k, v] of bengali) assert.ok(/[\u0980-\u09FF]/.test(v), `no Bengali script in ${k}`);
  assert.match(bn['plain.mfs-pin'], /bKash/); assert.match(bn['plain.mfs-pin'], /Nagad/); assert.match(bn['plain.mfs-pin'], /পিন/);
  assert.match(bn['plain.otp'], /OTP/);
});
t('every data-i18n key used in the pages exists in en.json', () => {
  for (const f of ['index.html', 'guide.html', 'going-abroad.html']) {
    const html = read(f);
    for (const m of html.matchAll(/data-i18n(?:-html)?="([^"]+)"/g)) assert.ok(m[1] in en, `${f}: ${m[1]}`);
    for (const m of html.matchAll(/data-i18n-attr="([^"]+)"/g)) m[1].split(';').forEach(p => assert.ok(p.split(':')[1] in en, `${f}: ${p}`));
  }
});
for (const page of ['guide.html', 'going-abroad.html']) t(`${page} English text matches en.json, so the page reads the same without JavaScript`, () => {
  const html = read(page);
  for (const m of html.matchAll(/<(\w+)[^>]*data-i18n-html="([^"]+)"[^>]*>(.*?)<\/\1>/g)) assert.strictEqual(m[3], en[m[2]], m[2]);
});
t('every t() key used by simple.js, shared/plain-words.js and tour.js exists in en.json', () => {
  for (const f of ['simple.js', 'shared/plain-words.js', 'tour.js']) {
    const src = read(f);
    for (const m of src.matchAll(/\bt\('([a-z][\w.-]+)'/g)) assert.ok(m[1] in en, `${f}: ${m[1]}`);
    for (const m of src.matchAll(/\btx\('([a-z][\w.-]+)'/g)) assert.ok(m[1] in en, `${f}: ${m[1]}`);
  }
});
t('every plain-language key other modules send to the Simple result exists in en.json', () => {
  let n = 0;
  for (const f of fs.readdirSync(PUB).filter(f => f.endsWith('.js'))) {
    const src = read(f);
    for (const m of src.matchAll(/\bkey: '((?:reason|act|osint)\.[\w.-]+)'|\bT\('([a-z][\w.-]+)'|'(reason\.young\.(?:one|other)|osint\.age\.sends(?:Via)?)'/g)) { const k = m[1] || m[2] || m[3]; if (/^(input|examples|actions|mode)$/.test(k)) continue; n++; assert.ok(k in en, `${f}: ${k}`); }
    for (const m of src.matchAll(/'osint\.age\.line\.'/g)) { n++; ['error', 'none', 'nodate', 'date', 'days', 'part.nodate', 'part.date', 'part.days'].forEach(x => assert.ok(`osint.age.line.${x}` in en, x)); }
  }
  assert.ok(n >= 20, `only ${n} keys found`);
});
t('every tour step has en.json keys that match its built-in English', () => {
  const src = read('tour.js'); let n = 0;
  for (const m of src.matchAll(/key: (\[[^\]]+\]|'[\w-]+')[\s\S]*?(?=\n    \{ key:|\n  \];)/g)) {
    const k = `tour.${[].concat(JSON.parse(m[1].replace(/'/g, '"'))).join('-')}`; n++;
    for (const f of ['title', 'body', 'draftBody', 'altTitle', 'altBody']) {
      const lit = m[0].match(new RegExp(`\\b${f}: '((?:[^'\\\\]|\\\\.)*)'`));
      if (lit) assert.strictEqual(en[`${k}.${f}`], lit[1], `${k}.${f}`);
    }
    assert.ok(`${k}.title` in en, `${k}.title`);
  }
  assert.ok(n >= 5, `found ${n} tour steps`);
});
t('detect(): saved choice wins, then browser language, then English; storage errors are ignored', () => {
  const store = v => ({ getItem: () => v });
  assert.strictEqual(I18n.detect(store('bn'), ['en-US']), 'bn');
  assert.strictEqual(I18n.detect(store('en'), ['bn-BD']), 'en');
  assert.strictEqual(I18n.detect(store(null), ['bn-BD', 'en']), 'bn');
  assert.strictEqual(I18n.detect(store('xx'), ['fr-FR', 'bn']), 'bn');
  assert.strictEqual(I18n.detect(store(null), ['fr-FR']), 'en');
  assert.strictEqual(I18n.detect({ getItem() { throw new Error('denied'); } }, ['bn']), 'bn');
  assert.strictEqual(I18n.detect(null, []), 'en');
});
t('t() fills placeholders and falls back to English, then to the key', () => {
  I18n.add('en', { 'x.hi': 'Hi {name}', 'x.only': 'English only' });
  assert.strictEqual(I18n.t('x.hi', { name: 'A' }), 'Hi A');
  assert.strictEqual(I18n.t('x.only'), 'English only');
  assert.strictEqual(I18n.t('x.none'), 'x.none');
  assert.strictEqual(I18n.tx('x.none', 'Fallback {n}', { n: 2 }), 'Fallback 2');
});
t('simple.js renders Bangla reasons and actions, including rule plain/advice overrides', () => {
  const ctx = { window: {}, URL, console };
  vm.createContext(ctx);
  ctx.module = undefined;
  vm.runInContext(read('i18n.js'), ctx);
  const I = ctx.window.ScamBunkerI18n;
  I.add('en', en); I.add('bn', bn);
  vm.runInContext(read('scam.js'), ctx); vm.runInContext(read('shared/plain-words.js'), ctx); vm.runInContext(read('simple.js'), ctx);
  const S = ctx.window.ScamBunkerSimple, H = ctx.window.DeduceHeuristics;
  const c = { text: 'আপনার bKash অ্যাকাউন্ট বন্ধ হয়ে যাবে। এখনই পিন নম্বর দিন।' };
  c.heuristics = H.analyze ? H.analyze(c.text, '') : H.run(c.text);
  const v = { verdict: 'Likely scam', risk: 60, category: 'Mobile-money fraud' };
  // English first (current language is 'en' outside a browser).
  assert.strictEqual(S.verdictCopy(v, c).title, en['verdict.likely-scam']);
  // A rule's own English `plain` is used in English; a Bangla translation for the rule id wins in Bangla.
  assert.strictEqual(S.plainFor({ id: 'mfs-pin', plain: 'Rule text.' }), 'Rule text.');
  assert.strictEqual(S.plainFor({ id: 'new-rule', plain: 'New rule.', category: 'Phishing' }), 'New rule.');
});
t('Bangla context: verdict, reasons and actions come from bn.json', () => {
  const ctx = { window: {}, URL, console }; vm.createContext(ctx);
  vm.runInContext(read('i18n.js'), ctx);
  const I = ctx.window.ScamBunkerI18n; I.add('en', en); I.add('bn', bn);
  I.use('bn');
  vm.runInContext(read('scam.js'), ctx); vm.runInContext(read('shared/plain-words.js'), ctx); vm.runInContext(read('simple.js'), ctx);
  const S = ctx.window.ScamBunkerSimple;
  const v = { verdict: 'Scam', risk: 80, category: 'Mobile-money fraud' };
  const c = { heuristics: { hits: [{ id: 'mfs-pin', weight: 24, match: 'পিন নম্বর', category: 'Mobile-money fraud', plain: 'English rule text.', advice: 'x' }], links: [], entities: {}, coordination: [] } };
  const vc = S.verdictCopy(v, c);
  assert.strictEqual(vc.title, bn['verdict.scam']); assert.strictEqual(vc.riskLabel, bn['risk.very-high']); assert.strictEqual(vc.toneWord, bn['tone.danger']);
  assert.ok(vc.sub.includes(bn['scheme.mobile-money-fraud']));
  const r = S.plainReasons(c);
  assert.strictEqual(r[0].text, bn['plain.mfs-pin']);
  // A rule without a Bangla line falls back to its category's Bangla sentence, not English.
  assert.strictEqual(S.plainFor({ id: 'future-rule', plain: 'English.', category: 'Mobile-money fraud' }), bn['why.mobile-money-fraud']);
  // A rule with neither keeps its English plain text (never a raw key).
  assert.strictEqual(S.plainFor({ id: 'future-rule', plain: 'English.', category: 'Brand-new category' }), 'English.');
  const acts = S.plainActions(c, v).map(a => a.text);
  assert.ok(acts.includes(bn['act.mfs']) && acts.includes(bn['act.noMoney']));
  assert.ok(S.summaryText(c, v, '').startsWith(bn['summary.head'].split('{')[0]));
  assert.strictEqual(S.plainLinkFlag('Uses brand name "bkash"'), bn['link.brand'].replace(/\{x\}/g, 'bkash'));
  assert.strictEqual(S.intakeLabel({ id: 'image', label: 'Photo or screenshot' }), bn['intake.image']);
});

t('the reverse-image searches Simple mode shows have translated instructions', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'forensics.js'), 'utf8');
  const names = [...src.slice(src.indexOf('function reverseLinks')).matchAll(/name: '([^']+)'/g)].slice(0, 3).map(m => m[1]);
  assert.strictEqual(names.length, 3);
  for (const n of names) {
    const k = `check.how.${n.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}`;
    assert.ok(en[k] && bn[k], `missing ${k}`);
  }
});

console.log(`\n${results.length}/${results.length + fail} i18n tests passed`);
if (fail) process.exitCode = 1;
