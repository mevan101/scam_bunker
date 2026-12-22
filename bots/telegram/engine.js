// Runs the web app's own engine on a message: public/scam.js (rules) and public/shared/plain-words.js (the Simple-mode
// wording, translated by public/i18n.js from public/locales/*.json), loaded into a vm context as the browser loads them.
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm');
const strings = require('./strings');
const fallbackReporting = require('./reporting');

const ROOT = path.join(__dirname, '..', '..');
const FILES = ['public/i18n.js', 'public/shared/wording-model.js', 'public/shared/wording-model.data.js', 'public/scam.js', 'public/shared/plain-words.js'];
const LOCALES = ['en', 'bn'];
const MAX_CHARS = 4096; // Telegram's own message limit
const MAX_REPLY = 4000;
const SCAMMY = ['Scam', 'Likely scam', 'Suspicious'];
const URL_ONLY = /^(https?:\/\/\S+|(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?)$/i; // same as the web intake's link adapter (public/simple.js)

function load(root = ROOT) {
  const ctx = { window: {}, URL, Buffer, console: { log() { }, warn() { }, error() { } } };
  vm.createContext(ctx);
  for (const f of FILES) {
    vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
    if (f === 'public/i18n.js') for (const l of LOCALES) ctx.window.ScamBunkerI18n.add(l, JSON.parse(fs.readFileSync(path.join(root, 'public/locales', `${l}.json`), 'utf8')));
  }
  const H = ctx.window.DeduceHeuristics, P = ctx.window.ScamBunkerPlain;
  if (!H || !P) throw new Error('Could not load public/scam.js and public/shared/plain-words.js');
  return { H, P, reporting: H.REPORTING || fallbackReporting.REPORTING };
}

// Bangla when the user's Telegram language is Bangla, or when the message is mostly in Bengali script and either the
// user has no language set or wrote it themselves (a forwarded Bangla message keeps an English user's language).
function pickLang({ languageCode, text, forwarded }) {
  const lc = String(languageCode || '').toLowerCase();
  if (lc.startsWith('bn')) return 'bn';
  const s = String(text || ''), bengali = (s.match(/[\u0980-\u09FF]/g) || []).length, latin = (s.match(/[A-Za-z]/g) || []).length;
  return bengali > 0 && bengali >= latin && (!lc || !forwarded) ? 'bn' : 'en';
}

// Never echo codes, PINs or card numbers back: runs of 4–8 and 15–19 digits are masked in quotes.
const DIGITS = /(?<![\d০-৯])[\d০-৯]{4,8}(?![\d০-৯])|(?<![\d০-৯])[\d০-৯]{15,19}(?![\d০-৯])/g;
const mask = s => String(s || '').replace(DIGITS, m => '•'.repeat(Math.min(m.length, 6)));

// Detect Bangladesh context from the message itself (Bengali script, Banglish, or BD mobile-money services)
// so Bangladesh report routes are shown even when the user's Telegram interface language is English.
const BD_MSG = /[\u0980-\u09FF]|\b(?:bkash|bekash|nagad|rocket|upay|mcash|surecash|bdt|taka|dhaka|chittagong|chattogram|sylhet|bangladesh|apnar|tomar|pathan|korun|koren|jitechen|pin\s+din|otp\s+din)\b/i;
const normUrl = u => String(u || '').trim().toLowerCase().replace(/\/+$/, '');

function createEngine({ root, appUrl = 'https://mevan101.github.io/scam_bunker/', defaultCountry = '' } = {}) {
  const E = load(root);
  const T = lang => (lang === 'bn' ? strings.bn : strings.en);
  const countries = () => Object.keys(E.reporting).join(', ');
  const text = (lang, key, vars) => strings.fill(T(lang)[key] ?? strings.en[key], { url: appUrl, countries: countries(), ...vars });
  const countryFor = lc => fallbackReporting.countryFor(lc, defaultCountry, E.reporting);

  function routes(lang, country, seenUrls = new Set()) {
    const L = T(lang), r = country && E.reporting[country];
    const label = x => (lang === 'bn' && strings.bn.route[x]) || x;
    if (!r) {
      const generic = 'https://www.econsumer.gov/';
      if (seenUrls.has(normUrl(generic))) return [text(lang, 'reportPick')];
      seenUrls.add(normUrl(generic));
      return [text(lang, 'reportAny'), `• ${L.reportGeneric}: ${generic}`, text(lang, 'reportPick')];
    }
    const links = [];
    for (const l of (r.links || [])) {
      if (!/^https:\/\//.test(l.url)) continue;
      const key = normUrl(l.url);
      if (seenUrls.has(key)) continue;
      seenUrls.add(key);
      links.push(`• ${label(l.label)}: ${l.url}`);
    }
    return [text(lang, 'reportIn', { country: L.country[country] || r.name }),
      ...links,
      ...(r.phones || []).map(p => `• ${label(p.label)}: ${p.number}`)];
  }

  // input: { text, links: hidden link URLs from Telegram entities, languageCode, forwarded }. Returns the reply only;
  // nothing about the message is kept.
  function check({ text: input = '', links = [], languageCode = '', forwarded = false } = {}) {
    const lang = pickLang({ languageCode, text: input, forwarded });
    const truncated = input.length > MAX_CHARS;
    const body = truncated ? input.slice(0, MAX_CHARS) : input;
    const hidden = [...new Set(links.filter(u => /^https?:\/\//i.test(u) && !body.includes(u)))].slice(0, 10);
    // A message that is only a link is checked as a link, like the website does.
    // Sentence punctuation after a pasted link isn't part of it; a closing ']' is, only for an IPv6 host like [2001:db8::1].
    const link = body.trim().replace(body.includes('[') ? /[.,;:!?)]+$/ : /[.,;:!?)\]]+$/, '');
    const bare = !hidden.length && URL_ONLY.test(link) ? link.replace(/^(?!https?:)/i, 'https://') : '';
    const msg = bare ? '' : body, url = hidden[0] || bare;
    const h = E.H.analyze({ text: [msg, ...hidden.slice(1)].join('\n'), url });
    const country = BD_MSG.test(body) || h.lang === 'bn' || h.lang === 'banglish' ? 'BD' : countryFor(languageCode || (lang === 'bn' ? 'bn' : ''));
    const c = { text: msg, url, heuristics: h, platform: h.platform || '' };
    const v = { verdict: h.verdict, category: h.category, risk: h.score };
    const { vc, reasons, actions } = E.P.withLang(lang, () => ({ vc: E.P.verdictCopy(v, c), reasons: E.P.plainReasons(c), actions: E.P.plainActions(c, v) }));

    const lines = [`${vc.toneWord}: ${vc.title}`, text(lang, 'risk', { word: vc.riskLabel }), vc.sub];
    if (truncated) lines.push(text(lang, 'long', { n: MAX_CHARS }));
    lines.push('', text(lang, 'why'), ...reasons.slice(0, 3).map((r, i) => `${i + 1}. ${r.quote ? `“${mask(r.quote)}”: ` : ''}${r.text}`));
    // "Open the full investigation, or ask Claude" points at the web app's buttons, which a chat doesn't have.
    const acts = actions.filter(a => !/Claude/.test(a.text)); // every step the website lists, so no rule's advice is cut
    const shownUrls = new Set();
    const actLines = [];
    for (const a of acts) {
      let line = `• ${a.text}`;
      if (a.href && /^https:\/\//.test(a.href)) {
        const key = normUrl(a.href);
        if (!shownUrls.has(key)) { shownUrls.add(key); line += `\n  ${a.label || a.href}: ${a.href}`; }
      }
      actLines.push(line);
    }
    if (actLines.length) lines.push('', text(lang, 'todo'), ...actLines);
    if (SCAMMY.includes(v.verdict)) lines.push('', ...routes(lang, country, shownUrls));
    lines.push('', text(lang, 'app'), text(lang, 'footer'));
    let reply = lines.join('\n');
    if (reply.length > MAX_REPLY) reply = reply.slice(0, MAX_REPLY - 1) + '…';
    return { lang, country, verdict: v.verdict, tone: vc.tone, reply };
  }

  const reportText = (lang, country) => { const r = routes(lang, country); return (country && E.reporting[country] ? [...r, '', text(lang, 'reportPick')] : r).join('\n'); };

  return { check, reportText, text, pickLang, countryFor, reporting: E.reporting };
}

module.exports = { createEngine, pickLang, mask, MAX_CHARS };
