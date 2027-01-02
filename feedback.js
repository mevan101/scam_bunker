// Scam Bunker — "Was this right?" on every result (docs/COMPETITORS.md §4 item 10).
// Private by default: answers are stored only in this browser (localStorage 'scambunker.feedback') with the
// verdict, rule IDs and a one-way fingerprint of the message, never the message itself. Nothing is sent anywhere.
// Optional "Help improve Scam Bunker": a PII-stripped JSON the user reviews, edits and saves themselves, then may
// attach to a GitHub issue (.github/ISSUE_TEMPLATE/feedback-case.yml) that they file themselves.
// "No, it was safe" lowers the warning one step the next time exactly that pattern (same fingerprint and same
// rule IDs) is checked on this device, with a visible note and an undo.
// Pure helpers are exported as window.ScamBunkerFeedback for tests.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;
  const APP_VERSION = '0.1.0'; // keep in step with package.json (test/feedback.test.js checks it)
  const KEY = 'scambunker.feedback', MAX = 500;
  const REPO = 'https://github.com/mevan101/scam_bunker';
  const ANSWERS = { right: 'Yes', scam: 'No, it was a scam', safe: 'No, it was safe' };
  const FLAGGED = ['Scam', 'Likely scam', 'Suspicious', 'Misleading / manipulated', 'Coordinated / inauthentic', 'AI-generated content', 'Edited image'];
  // Suspicious stays Suspicious with a Low risk: "no patterns matched" would contradict the reasons still shown.
  const DEMOTE = { 'Scam': 'Likely scam', 'Likely scam': 'Suspicious', 'Suspicious': 'Suspicious', 'Misleading / manipulated': 'Suspicious', 'Coordinated / inauthentic': 'Suspicious' };
  const RISK_CAP = { 'Likely scam': 69, 'Suspicious': 49 };
  const RISK_CAP_SAME = 24;

  // =====================================================================================
  // 1. PII stripping (pure). Placeholders keep the scam signal ("call [PHONE]") without the personal detail.
  // =====================================================================================
  const P = { phone: '[PHONE]', email: '[EMAIL]', name: '[NAME]', account: '[ACCOUNT]', wallet: '[WALLET]', code: '[CODE]', handle: '[HANDLE]', id: '[ID]' };
  const D = '[0-9\u09E6-\u09EF]'; // ASCII and Bangla digits
  const ci = w => w.replace(/[a-z]/g, ch => `[${ch}${ch.toUpperCase()}]`); // case-insensitive literal for case-sensitive regexes
  const NAME = String.raw`[A-Z][a-z'’-]+(?![A-Za-z])`;
  const NAMES = `${NAME}(?:[ \\t]+${NAME}){0,2}`;
  // Capitalised words that follow greetings but are not names (roles, family words, brands people impersonate).
  const NOT_NAME = new Set(('mum mom mam mummy mommy ma dad daddy papa sir madam maam ma’am customer customers user users friend friends team all there everyone everybody guys folks ' +
    'mr mrs ms miss dr prof mister md mohd dear valued member members client clients subscriber sister brother bhai apu bro sis beta love honey babe baby darling sweetheart boss sir/madam ' +
    'netflix amazon microsoft apple google facebook meta instagram whatsapp telegram paypal chase hsbc bkash nagad rocket daraz dhl fedex usps ups binance coinbase metamask ' +
    'bank support security service care admin hr manager account card police office department government court customs tax post parcel delivery').split(' '));
  const ORG_WORD = /^(bank|team|support|security|service|services|care|ltd|limited|inc|company|group|department|office|police|customs|official|desk|centre|center|agency|helpline)$/i;
  const AMOUNT_BEFORE = /(?:tk\.?|taka|bdt|usd|gbp|eur|inr|rs\.?|[$£€₹৳])\s*$/i;
  const AMOUNT_AFTER = /^\s*(?:tk\b|taka|টাকা|bdt|usd|dollars?|pounds?|euros?|rupees?|%)/i;
  const PHONE_CONTEXT = /(call|phone|mobile|cell|tel|contact|whats ?app|viber|imo|telegram|text|sms|number|hotline|ring|dial|ফোন|কল|নম্বর|নাম্বার|মোবাইল|যোগাযোগ|nombor|nambar)\W*(?:\w+\W+){0,3}$/i;
  const ACCOUNT_CONTEXT = /(account|a\/c|acct|card|iban|routing|sort code|অ্যাকাউন্ট|অ্যাকাউন্ট|হিসাব|কার্ড)\W*(?:no\.?|number|#)?\W*$/i;
  const DATE_LIKE = /^(\d{4}[-./]\d{1,2}[-./]\d{1,2}|\d{1,2}[-./]\d{1,2}[-./]\d{2,4})$/;
  const SOCIAL_HOST = /(^|\.)(t\.me|telegram\.me|wa\.me|facebook\.com|fb\.com|fb\.me|instagram\.com|x\.com|twitter\.com|tiktok\.com|linkedin\.com|youtube\.com|threads\.net|m\.me)$/i;

  const EMAIL_RE = /\b(?:mailto:)?[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g;
  const URL_RE = /\b(?:https?:\/\/|www\.|(?:t|wa|m|fb|telegram)\.me\/)[^\s<>"'`]+/gi;
  const WALLET_RES = [
    /\b0x[a-fA-F0-9]{40}\b/g,                                  // Ethereum / EVM
    /\b(?:bc1|tb1)[ac-hj-np-z02-9]{11,71}\b/gi,                // Bitcoin bech32
    /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/g,                          // TRON
    /\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b/g,                    // Bitcoin legacy
  ];
  const BASE58_LONG = /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g;      // Solana and similar: only with digits and mixed case
  const IBAN_RE = /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g;
  const TXN_RE = new RegExp(String.raw`\b((?:${ci('trx')}|${ci('txn')}|${ci('tx')})\s?${ci('id')}|${ci('transaction')}\s+(?:${ci('id')}|${ci('no')}\.?|${ci('number')})|${ci('ref')}(?:${ci('erence')})?\s*(?:${ci('no')}\.?|${ci('number')}|#))(\s*[:#-]?\s*)([A-Za-z0-9]{6,})`, 'g');
  const CODE_RES = [
    new RegExp(String.raw`\b((?:${['code', 'otp', 'pin', 'passcode', 'password', 'verification code', 'security code'].map(ci).join('|')})\b(?:\s+(?:${ci('is')}|${ci('was')}))?\s*[:=-]?\s*)(${D}{4,8})(?!${D})`, 'g'),
    new RegExp(String.raw`(?<![0-9\u09E6-\u09EF])(${D}{4,8})(\s+(?:${ci('is')}\s+)?(?:${ci('your')}\s+)?(?:[A-Za-z]+\s+){0,3}(?:${['code', 'otp', 'pin', 'passcode'].map(ci).join('|')})\b)`, 'g'),
    new RegExp(String.raw`((?:ওটিপি|কোড|পিন|ভেরিফিকেশন কোড)\s*(?:হলো|হল|:|-)?\s*)(${D}{4,8})(?!${D})`, 'g'),
  ];
  const DIGIT_RUN = new RegExp(String.raw`(?<![\w\u09E6-\u09EF+])(?:\+|00)?\(?${D}[${'0-9\\u09E6-\\u09EF'}()\s.\-]{5,}${D}`, 'g');
  const BN_WORD = '[\\u0980-\\u09FF]+';
  const BN_STOP = new Set(['আপনার', 'আপনি', 'আপনাকে', 'আপনারা', 'আমি', 'আমার', 'আমাদের', 'এবং', 'ও', 'কে', 'এর', 'থেকে', 'বলছি', 'জরুরি', 'শুভেচ্ছা', 'অভিনন্দন', 'আসসালামু', 'আলাইকুম', 'সাহেব', 'আপা', 'এই', 'আজ', 'এখনই', 'দয়া', 'করে']);
  const BN_NOT_NAME = new Set(['গ্রাহক', 'গ্রাহকগণ', 'গ্রাহকবৃন্দ', 'সদস্য', 'ভাই', 'বোন', 'আপু', 'বন্ধু', 'বন্ধুরা', 'স্যার', 'ম্যাডাম', 'ব্যবহারকারী', 'আম্মু', 'আব্বু', 'মা', 'বাবা', 'বিকাশ', 'নগদ', 'রকেট', 'ব্যাংক', 'সবাই', 'আপনার', 'আপনি', 'আমাদের', 'একজন']);

  const digitCount = s => (s.match(/[0-9\u09E6-\u09EF]/g) || []).length;

  // URL: keep the scheme and host (that is the evidence), drop user info, query and fragment, and mask personal path parts.
  function stripUrl(raw, bump = () => { }) {
    const m = String(raw || '').trim(); if (!m) return '';
    let trail = (m.match(/[).,!?;:'"\]]+$/) || [''])[0];
    // A closing bracket belongs to the link only if the link opened one (e.g. an earlier placeholder).
    if (trail.includes(']') && (m.match(/\[/g) || []).length >= (m.match(/\]/g) || []).length) trail = trail.slice(trail.lastIndexOf(']') + 1);
    const core = m.slice(0, m.length - trail.length);
    const schemed = /^https?:\/\//i.test(core);
    if (!schemed && /^[a-z][a-z0-9+.-]*:(?!\d)/i.test(core)) return '';
    let u; try { u = new URL(schemed ? core : 'http://' + core); } catch {
      const hostAt = schemed ? 3 : 1, f = core.replace(/[?#].*$/, '').replace(/^((?:https?:\/\/)?)[^/\s]*@/i, '$1');
      return f.split('/').map((seg, i) => i < hostAt ? seg : /@/.test(seg) ? (bump('email'), P.email) : digitCount(seg) >= 7 ? (bump('id'), P.id) : seg).join('/') + trail;
    }
    if (!/^https?:$/.test(u.protocol)) return '';
    const social = SOCIAL_HOST.test(u.hostname);
    const segs = u.pathname.split('/').map((seg, i) => {
      if (!seg || /^(%5B|\[)[A-Z]+(%5D|\])$/.test(seg)) return seg.replace(/%5B/g, '[').replace(/%5D/g, ']'); // already a placeholder
      let s; try { s = decodeURIComponent(seg); } catch { s = seg; }
      if (/@/.test(s) && /\.[a-z]{2,}$/i.test(s)) { bump('email'); return P.email; }
      if (social && i === 1 && digitCount(s) >= 7) { bump('phone'); return P.phone; }
      // On social sites every path part that is not a fixed section name (/in/, /groups/, /watch …) names a person or account.
      if (social && !/^(groups?|pages?|profile\.php|watch|shorts|share|joinchat|channel|c|in|company|p|reel|reels|status|posts?|events?|marketplace|messages?|videos?|photos?|story\.php|permalink\.php|s|r|t)$/i.test(s)) { bump(digitCount(s) >= 7 ? 'id' : 'handle'); return digitCount(s) >= 7 ? P.id : P.handle; }
      if (digitCount(s) >= 7) { bump('id'); return P.id; }
      if (s.length >= 16 && /\d/.test(s) && /[a-z]/i.test(s)) { bump('id'); return P.id; }
      return seg;
    });
    if (u.search || u.hash) bump('query');
    const host = u.host.toLowerCase();
    const out = (schemed ? u.protocol + '//' : '') + host + segs.join('/');
    return out.replace(/\/$/, u.pathname === '/' && !/\/$/.test(core) ? '' : '/') + trail;
  }

  function stripPii(input) {
    let s = String(input || '').normalize('NFC').replace(/[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/g, ' ');
    const counts = {}, bump = k => { counts[k] = (counts[k] || 0) + 1; return P[k]; };
    const kept = [], stash = v => `\u0000${kept.push(v) - 1}\u0000`;

    s = s.replace(URL_RE, m => stash(stripUrl(m, bump)));
    s = s.replace(EMAIL_RE, () => stash(bump('email')));
    for (const re of WALLET_RES) s = s.replace(re, () => stash(bump('wallet')));
    s = s.replace(BASE58_LONG, m => /\d/.test(m) && /[a-z]/.test(m) && /[A-Z]/.test(m) ? stash(bump('wallet')) : m);
    s = s.replace(IBAN_RE, m => /\d{6}/.test(m.replace(/ /g, '')) ? stash(bump('account')) : m);
    s = s.replace(TXN_RE, (m, label, sep, id) => /\d/.test(id) ? label + sep + stash(bump('id')) : m);
    for (const re of CODE_RES) s = s.replace(re, (m, a, b) => /^[0-9\u09E6-\u09EF]+$/.test(a) ? stash(bump('code')) + b : a + stash(bump('code')));
    s = s.replace(DIGIT_RUN, (m, off, all) => {
      const lead = /^\((?![^)]*\))/.test(m) ? '(' : '', t0 = m.slice(lead.length).replace(/[\s.\-(]+$/, ''), t = /^[^(]*\)$/.test(t0) ? t0.slice(0, -1) : t0;
      const rest = m.slice(lead.length + t.length), n = digitCount(t), bare = t.replace(/^\(/, '');
      if (n < 7 || DATE_LIKE.test(t.trim())) return m;
      const before = all.slice(Math.max(0, off - 40), off), after = all.slice(off + lead.length + t.length, off + lead.length + t.length + 12);
      if (AMOUNT_BEFORE.test(before) || AMOUNT_AFTER.test(after)) return m;
      const plus = /^(\+|00)/.test(bare), local = /^[0\u09E6]/.test(bare) && n >= 10 && n <= 11, bd = /^880/.test(bare) && n === 13;
      const phone = !ACCOUNT_CONTEXT.test(before) && (plus || local || bd || (n <= 13 && PHONE_CONTEXT.test(before)));
      return lead + stash(bump(phone ? 'phone' : 'account')) + rest;
    });
    s = s.replace(/(?<![\w@.])@[A-Za-z0-9_](?:[A-Za-z0-9_.]{0,28}[A-Za-z0-9_])?/g, () => stash(bump('handle')));

    // Names: after greetings, honorifics, self-introductions and sign-offs (English, Banglish, Bangla).
    const nameOk = (grp, next = '') => { const ws = grp.split(/\s+/); if (ws.some(w => NOT_NAME.has(w.toLowerCase()) || ORG_WORD.test(w))) return false; return !/^\s+(customer|user|member|team|client|subscriber|account|support|bank)\b/i.test(next); };
    const named = (pre, grp, next) => nameOk(grp, next) ? pre + stash(bump('name')) : null;
    const GREET = ['hi', 'hello', 'hey', 'hiya', 'dear', 'greetings', 'good morning', 'good afternoon', 'good evening', 'salam', 'assalamualaikum', 'assalamu alaikum', 'asalam o alaikum'].map(ci).join('|');
    const HON = ['mr', 'mrs', 'ms', 'miss', 'dr', 'prof', 'sir', 'madam', 'mister'].map(ci).join('|');
    s = s.replace(new RegExp(String.raw`\b((?:${GREET})\b[ \t]*[,!]?[ \t]+(?:(?:${HON})\.?[ \t]+)?)(${NAMES})(?=([^\n]{0,14}))`, 'g'), (m, pre, grp, next) => named(pre, grp, next) ?? m);
    s = s.replace(new RegExp(String.raw`\b((?:Mr|Mrs|Ms|Miss|Dr|Prof|Mister|Madam|Sir)\.?[ \t]+)(${NAMES})(?=([^\n]{0,14}))`, 'g'), (m, pre, grp, next) => named(pre, grp, next) ?? m);
    s = s.replace(new RegExp(String.raw`\b(?:Md|Mohammad|Mohammed|Muhammad|Mohd)\.?[ \t]+${NAMES}`, 'g'), () => stash(bump('name')));
    const INTRO = ['my name is', 'my name\'s', 'my name’s', 'i am', 'i\'m', 'i’m', 'im', 'this is', 'it\'s', 'it’s', 'it is', 'ami', 'amar nam', 'amar naam', 'amar name', 'ami holam'].map(ci).join('|');
    s = s.replace(new RegExp(String.raw`\b((?:${INTRO})[ \t]+)(${NAMES})(?=([^\n]{0,14}))`, 'g'), (m, pre, grp, next) => named(pre, grp, next) ?? m);
    const SIGN = ['regards', 'kind regards', 'best regards', 'warm regards', 'thanks', 'thank you', 'many thanks', 'sincerely', 'yours sincerely', 'yours faithfully', 'yours truly', 'cheers', 'love', 'best', 'dhonnobad', 'thanks and regards'].map(ci).join('|');
    s = s.replace(new RegExp(String.raw`\b((?:${SIGN})[ \t]*[,.!]?[ \t]*\n?[ \t]*[-–—]?[ \t]*)(${NAMES})(?=[ \t]*(?:$|\n|[.!]))`, 'g'), (m, pre, grp) => named(pre, grp) ?? m);
    s = s.replace(new RegExp(String.raw`((?:^|\n)[ \t]*[-–—~][ \t]*)(${NAMES})(?=[ \t]*(?:$|\n))`, 'g'), (m, pre, grp) => named(pre, grp) ?? m);
    s = s.replace(new RegExp(`(আমার নাম\\s+)(${BN_WORD}(?:[ \\t]+${BN_WORD})?)(?=\\s*(?:[।,.!]|$|\\n|এবং|আমি|বলছি))`, 'g'), (m, pre, grp) => BN_NOT_NAME.has(grp.split(/\s+/)[0]) ? m : pre + stash(bump('name')));
    s = s.replace(new RegExp(`(আমি[ \\t]+)(${BN_WORD}(?:[ \\t]+${BN_WORD})?)([ \\t]+বলছি)`, 'g'), (m, pre, grp, post) => BN_NOT_NAME.has(grp.split(/\s+/)[0]) ? m : pre + stash(bump('name')) + post);
    s = s.replace(new RegExp(`((?:প্রিয়|জনাব|জনাবা)[ \\t]+)(${BN_WORD}(?:[ \\t]+${BN_WORD}){0,2})`, 'g'), (m, pre, grp) => {
      const ws = grp.split(/[ \t]+/), n = ws.findIndex(w => BN_NOT_NAME.has(w) || BN_STOP.has(w));
      const take = n === -1 ? ws.length : n; if (!take) return m;
      return pre + stash(bump('name')) + (take < ws.length ? ' ' + ws.slice(take).join(' ') : '');
    });

    s = s.replace(/\u0000(\d+)\u0000/g, (m, i) => kept[+i]);
    return { text: s, counts };
  }

  // Plain summary of what was removed, for the export dialog.
  const KIND_WORDS = { phone: ['phone number', 'phone numbers'], email: ['email address', 'email addresses'], name: ['name', 'names'], account: ['account or card number', 'account or card numbers'], wallet: ['wallet address', 'wallet addresses'], code: ['code', 'codes'], handle: ['username', 'usernames'], id: ['ID', 'IDs'], query: ['link tracking part', 'link tracking parts'] };
  function removedSummary(counts) {
    const parts = Object.entries(counts || {}).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${KIND_WORDS[k] ? KIND_WORDS[k][n === 1 ? 0 : 1] : k}`);
    const queries = counts?.query || 0;
    const tail = queries ? ` We also removed ${queries === 1 ? 'the tracking part of 1 link' : `the tracking parts of ${queries} links`}.` : '';
    parts.splice(0, parts.length, ...parts.filter(x => !/link tracking/.test(x)));
    if (!parts.length) return `We found no phone numbers, emails, names, account numbers or wallet addresses to replace.${tail}`;
    const list = parts.length > 1 ? parts.slice(0, -1).join(', ') + ' and ' + parts[parts.length - 1] : parts[0];
    return `We replaced ${list} with placeholders such as [PHONE] or [NAME].${tail}`;
  }

  // =====================================================================================
  // 2. Fingerprints, rule IDs and the local "safe" down-weight (pure)
  // =====================================================================================
  function cyrb53(str, seed = 0) {
    let h1 = 0xdeadbeef ^ seed, h2 = 0x41c6ce57 ^ seed;
    for (let i = 0; i < str.length; i++) { const ch = str.charCodeAt(i); h1 = Math.imul(h1 ^ ch, 2654435761); h2 = Math.imul(h2 ^ ch, 1597334677); }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, '0');
  }
  // Contact points (phones, emails, links, wallets) must match exactly, so a copy of a genuine message with
  // a scammer's number or link never inherits the user's "safe" answer. Other digits (codes, amounts) may vary.
  // A link is its whole destination (scheme, host, port, path, query), and bare or defanged domains
  // ("paypa1-secure.com", "example[.]top") count too: the wording fingerprint turns their digits into '#'.
  const BARE_DOMAIN_RE = /(?<![@\w.\-\/])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.|\[\.\]|\(\.\)))+[a-z][a-z0-9-]*[a-z0-9](?![\w-])(?:\/[^\s<>"'`]*)?/gi;
  // Text links lose trailing punctuation (and an unbalanced closing bracket) and have defanged dots read in the
  // host only; the checked URL is taken as typed. A link without a scheme is read as https, as analyzeUrl does.
  const trimLink = x => {
    let r = x.replace(/[.,;:!?]+$/, '');
    for (const [o, c] of [['(', ')'], ['[', ']']]) while (r.endsWith(c) && r.split(c).length > r.split(o).length) r = r.slice(0, -1).replace(/[.,;:!?]+$/, '');
    return r;
  };
  const linkPoint = (x, fromText) => {
    const m = (fromText ? trimLink(x) : x.trim()).match(/^(https?:\/\/)?([^/?#]*)(.*)$/i);
    const raw = (m[1] || 'https://') + (fromText ? m[2].replace(/\[\.\]|\(\.\)/g, '.') : m[2]) + m[3];
    try { const u = new URL(raw); return 'h:' + u.protocol + '//' + u.host.toLowerCase() + u.pathname.replace(/\/+$/, '') + u.search; } catch { return 'h:' + raw.toLowerCase(); }
  };
  // An all-digit name before a dot is a domain ("1337.top", "1337[.]top", "1337.Top/pay", "1337.Bd") unless the
  // word after the dot is a capitalised word that is not a real TLD: "123456.Please" and "123456.If" are a code and a sentence.
  const KNOWN_TLD = new Set(('com net org info biz io co me top xyz site online shop club live app dev link click store tech space website fun pro mobi asia tv cc ws icu vip win bid loan work support help cam buzz rest sbs cfd lat quest monster cyou zip mov ' +
    'ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw').split(' '));
  const isDomainLike = x => {
    const host = x.split('/')[0], labels = host.split(/\[\.\]|\(\.\)|\./), tld = labels[labels.length - 1];
    if (/[a-z]/i.test(labels.slice(0, -1).join('')) || /\[\.\]|\(\.\)/.test(host) || x.includes('/')) return true;
    return !/^[A-Z]/.test(tld) || KNOWN_TLD.has(tld.toLowerCase());
  };
  function contactPoints(text, url) {
    const t = String(text || '').normalize('NFC'), out = new Set();
    (t.match(EMAIL_RE) || []).forEach(e => out.add('e:' + e.toLowerCase().replace(/^mailto:/, '')));
    [...(t.match(URL_RE) || []), ...(t.replace(URL_RE, ' ').replace(EMAIL_RE, ' ').match(BARE_DOMAIN_RE) || []).filter(isDomainLike)].forEach(x => out.add(linkPoint(x, true)));
    if (url) out.add(linkPoint(String(url), false));
    for (const re of WALLET_RES) (t.match(re) || []).forEach(w => out.add('w:' + w));
    (t.replace(URL_RE, ' ').replace(EMAIL_RE, ' ').match(DIGIT_RUN) || []).forEach(d => { const n = d.replace(/\D/g, ''); if (n.length >= 7) out.add('n:' + n.slice(-9)); });
    return [...out].sort();
  }
  function fingerprint(text, url) {
    const body = stripPii(text).text.toLowerCase().replace(/https?:\/\/\S+|www\.\S+/g, ' ').replace(/[0-9\u09E6-\u09EF]+/g, '#').replace(/[^\p{L}\p{N}#\[\]]+/gu, ' ').trim();
    const contacts = contactPoints(text, url).join('|');
    if (!body && !contacts) return '';
    return cyrb53(body) + cyrb53(contacts, 7);
  }
  const ruleIdsOf = c => [...new Set((c?.heuristics?.hits || []).map(h => h.id).filter(Boolean))].sort();
  const verdictOf = c => c ? (c.final || c.local || {}) : {};
  const isFlagged = verdict => FLAGGED.includes(verdict);
  // Verdicts Scam Bunker itself can produce; anything else (e.g. free text from an AI model) is not put in a URL.
  const KNOWN_VERDICTS = [...FLAGGED, 'No strong red flags', 'Likely legitimate', 'Insufficient evidence'];
  const urlVerdict = v => !v ? '' : KNOWN_VERDICTS.includes(v) ? v : 'other';
  const sameRules = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

  // The earlier "safe" answer for exactly this pattern, if any (never the same case).
  // rerun: a check is starting. An identical re-run keeps its case id (I-3), so the answer given on that case counts.
  // Otherwise (agents finishing after the visitor answered) a case never matches its own answer.
  function findSafeMatch(entries, c, { rerun = false } = {}) {
    if (!c || c.forensics || c.video) return null; // text and links only: an image fingerprint would need its pixels
    const fp = fingerprint(c.text, c.url), rules = ruleIdsOf(c);
    if (!fp) return null;
    return (entries || []).find(e => e && e.answer === 'safe' && (rerun || e.id !== c.id) && e.fp === fp && sameRules(e.ruleIds || [], rules) && isFlagged(e.verdict)) || null;
  }
  // One step down the ladder; the risk is capped at the top of the new band.
  function demote(v) {
    const to = DEMOTE[v?.verdict]; if (!to) return null;
    const same = to === v.verdict, risk = Math.min(+v.risk || 0, same ? RISK_CAP_SAME : RISK_CAP[to]);
    if (same && risk === (+v.risk || 0)) return null;
    const headline = `Lowered from “${v.verdict}”${same ? ` (risk ${Math.round(+v.risk || 0)})` : ''} on this device, because you marked a message exactly like this as safe. The signs below still apply.`;
    return { ...v, verdict: to, risk, headline };
  }

  // =====================================================================================
  // 3. Exports (pure): one case for the benchmark, the whole local log, and the GitHub issue link
  // =====================================================================================
  const today = (d = new Date()) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; // local date
  function langOf(text) {
    const t = String(text || '');
    if (/[\u0980-\u09FF]/.test(t)) return 'bn';
    const hits = (t.match(/\b(apnar|apni|apnake|koren|korun|korte|taka|hobe|ache|hoye|diye|din|ekhoni|kauke|bhai|amar|amader|tomar|kore|jonno|kono|nai|na|ei|ar)\b/gi) || []).length;
    return hits >= 2 ? 'banglish' : 'en';
  }
  const truthOf = (answer, verdict) => answer === 'scam' ? 'scam' : answer === 'safe' ? 'safe' : isFlagged(verdict) ? 'scam' : 'safe';

  // `text` lets the user's own edits replace the message text; it is stripped again either way.
  function buildCaseExport(c, answer, { text, date = today() } = {}) {
    const v = verdictOf(c), s = stripPii(text !== undefined ? text : c?.text || ''), counts = { ...s.counts };
    const url = c?.url ? stripUrl(c.url, k => { counts[k] = (counts[k] || 0) + 1; }) : '';
    const lang = langOf(s.text), truth = truthOf(answer, v.verdict);
    const item = url ? [lang, s.text, url] : [lang, s.text];
    return {
      format: 'scam-bunker-feedback/1', app_version: APP_VERSION, date,
      answer, answer_label: ANSWERS[answer] || answer, truth,
      verdict: v.verdict || '', risk: Math.round(+v.risk || 0), rule_ids: ruleIdsOf(c),
      lang, text: s.text, url,
      removed: counts,
      benchmark: { corpus: truth === 'scam' ? 'test/bench/corpus/scams.js' : 'test/bench/corpus/benign.js', item },
    };
  }
  function wrongByRule(entries) {
    const out = {};
    (entries || []).filter(e => e && (e.answer === 'scam' || e.answer === 'safe') && !(e.answer === 'scam' && isFlagged(e.verdict) && e.verdict !== 'Suspicious') && !(e.answer === 'safe' && !isFlagged(e.verdict))).forEach(e => {
      const ids = (e.ruleIds || []).length ? e.ruleIds : ['(no rule fired)'];
      ids.forEach(id => { out[id] = (out[id] || 0) + 1; });
    });
    return Object.fromEntries(Object.entries(out).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
  }
  // `cases` are this browser's saved cases; their text is included only when asked for, and always stripped.
  function buildLogExport(entries, { cases = [], includeText = false, date = today() } = {}) {
    const byId = new Map((cases || []).map(x => [x.id, x]));
    const list = (entries || []).map(e => {
      const out = { date: e.at, answer: e.answer, answer_label: ANSWERS[e.answer] || e.answer, truth: truthOf(e.answer, e.verdict), verdict: e.verdict, risk: e.risk, rule_ids: e.ruleIds || [], lang: e.lang || '' };
      const saved = includeText && byId.get(e.id);
      if (saved && (saved.text || saved.url)) { out.text = stripPii(saved.text || '').text; out.url = saved.url ? stripUrl(saved.url) : ''; }
      return out;
    });
    const counts = { right: 0, scam: 0, safe: 0 }; (entries || []).forEach(e => { if (e.answer in counts) counts[e.answer]++; });
    return { format: 'scam-bunker-feedback-log/1', app_version: APP_VERSION, date, counts, marked_wrong_by_rule: wrongByRule(entries), entries: list };
  }
  // The issue form is pre-filled with the answer, verdict, rule IDs and app version only: never text, numbers, links or file names.
  function issueUrl(answer, c) {
    const vd = urlVerdict(verdictOf(c).verdict), q = new URLSearchParams({
      template: 'feedback-case.yml',
      title: `Feedback: ${ANSWERS[answer] || answer} (${vd || 'no verdict'})`,
      answer: ANSWERS[answer] || answer, verdict: vd, rule_ids: ruleIdsOf(c).join(', ') || '(none)', app_version: APP_VERSION,
    });
    return `${REPO}/issues/new?${q}`;
  }

  // Local store (try/catch: private windows and full storage must never break a result).
  function makeStore(ls) {
    const read = () => { try { const v = JSON.parse(ls.getItem(KEY) || '[]'); return Array.isArray(v) ? v : []; } catch { return []; } };
    const write = list => { try { ls.setItem(KEY, JSON.stringify(list.slice(0, MAX))); } catch { } };
    return {
      all: read,
      get: id => read().find(e => e.id === id) || null,
      answer(c, answer) {
        const v = verdictOf(c), base = c.feedbackAdjust ? c.feedbackAdjust.original : v;
        const e = { id: c.id, at: today(), answer, verdict: base.verdict || '', risk: Math.round(+base.risk || 0), ruleIds: ruleIdsOf(c), fp: c.forensics || c.video ? '' : fingerprint(c.text, c.url), lang: langOf(c.text) };
        write([e, ...read().filter(x => x.id !== c.id)]); return e;
      },
      remove: id => write(read().filter(e => e.id !== id)),
      clear: () => write([]),
    };
  }

  const API = { APP_VERSION, ANSWERS, PLACEHOLDERS: P, stripPii, stripUrl, removedSummary, fingerprint, contactPoints, ruleIdsOf, findSafeMatch, demote, isFlagged, langOf, buildCaseExport, buildLogExport, wrongByRule, issueUrl, makeStore };
  root.ScamBunkerFeedback = API;

  // =====================================================================================
  // 4. UI
  // =====================================================================================
  if (typeof document === 'undefined' || !root.ScamBunker) return;
  const SB = root.ScamBunker, esc = SB.esc, $ = s => document.querySelector(s);
  const store = makeStore(root.localStorage);
  const fmtDate = iso => { try { return new Date(iso + 'T12:00:00').toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }); } catch { return iso; } };

  const tx = (k, en, vars) => (root.ScamBunkerI18n ? root.ScamBunkerI18n.tx(k, en, vars) : en);
  function noteFor(c, e) {
    if (!e) return tx('fb.local', 'Your answer is saved only on this device. Nothing is sent.');
    const saved = tx('fb.saved', 'Thanks. Saved on this device only; nothing was sent.');
    if (e.answer === 'safe' && isFlagged(e.verdict) && demote({ verdict: e.verdict, risk: e.risk }) && !c.forensics && !c.video) return `${saved} ${tx('fb.lower', 'If you check a message exactly like this again, we’ll lower the warning one step, on this device only.')}`;
    return saved;
  }
  function widget(c, where) {
    const e = c && store.get(c.id), id = `fb-h-${where}`, adj = c?.feedbackAdjust;
    return `<section class="fb fb-${where}" data-fb-root aria-labelledby="${id}">
      <h3 class="fb-h" id="${id}">${esc(tx('fb.q', 'Was this right?'))}</h3>
      <div class="fb-opts" role="group" aria-labelledby="${id}">${Object.entries(ANSWERS).map(([k, label]) => `<button type="button" class="ghost fb-btn" data-fb="${k}" aria-pressed="${e?.answer === k}">${esc(tx('fb.' + k, label))}</button>`).join('')}</div>
      <p class="fb-note" role="status">${esc(noteFor(c, e))}</p>
      ${e && e.answer !== 'right' ? `<p class="fb-more"><button type="button" class="link fb-link" data-fb-export>${esc(tx('fb.help', 'Help improve Scam Bunker'))}</button> <span class="fb-quiet">${esc(tx('fb.helpNote', 'You choose what to share. Nothing is sent.'))}</span></p>` : ''}
      ${adj ? `<p class="fb-adjust" role="note"><b>Lowered one step by your earlier answer.</b> On ${esc(fmtDate(adj.at))} you said a message exactly like this was safe, so this shows ${adj.to === adj.original.verdict ? `a ${esc(String(adj.toRisk))}/100 risk instead of ${esc(String(Math.round(+adj.original.risk || 0)))}/100` : `“${esc(adj.to)}” instead of “${esc(adj.original.verdict)}”`}. This only applies on this device. <button type="button" class="link fb-link" data-fb-undo>Undo</button></p>` : ''}
    </section>`;
  }

  // Simple mode: the result is re-rendered by simple.js, so the widget is put back each time. It comes last, once the person
  // has read the evidence; a result lowered by an earlier answer says so right under the verdict.
  const simpleResult = $('#s-result');
  const placeSimple = () => {
    const card = simpleResult?.querySelector('.s-verdict'); if (!card || !SB.current) return;
    const old = simpleResult.querySelector('[data-fb-root]');
    if (old?.dataset.case === SB.current.id) return;
    old?.remove();
    (SB.current.feedbackAdjust ? card : simpleResult.lastElementChild).insertAdjacentHTML('afterend', widget(SB.current, 'simple'));
    simpleResult.querySelector('[data-fb-root]').dataset.case = SB.current.id;
  };
  if (simpleResult) new MutationObserver(placeSimple).observe(simpleResult, { childList: true });

  // Investigator mode: one row at the foot of the verdict summary.
  const verdictEl = $('#verdict .v-body');
  const placeInv = () => {
    if (!verdictEl || !SB.current) return;
    const old = $('#fb-inv'); const html = widget(SB.current, 'inv');
    if (old) old.outerHTML = `<div id="fb-inv">${html}</div>`; else verdictEl.insertAdjacentHTML('beforeend', `<div id="fb-inv">${html}</div>`);
  };
  const refresh = () => { placeInv(); const w = simpleResult?.querySelector('[data-fb-root]'); if (w) { w.remove(); placeSimple(); } renderLog(); };
  ['sb:lang', 'sb:lang-ready'].forEach(ev => document.addEventListener(ev, () => { if (SB.current) refresh(); }));
  const refreshKeepFocus = (sel) => { const inSimple = !!document.activeElement?.closest('.fb-simple'); refresh(); const scope = inSimple ? simpleResult : $('#fb-inv'); scope?.querySelector(sel)?.focus(); };

  function rerender(c) { SB.renderAll(); SB.addReasons?.(c, []); }
  const pick = v => ({ verdict: v.verdict, risk: v.risk, headline: v.headline });
  // app.js saves the case before sb:case-complete and ai.js just after it; keep Case files in step with the adjustment (and its undo).
  function patchSaved(c) {
    const list = SB.store.get('scambunker.cases', []), x = list.find(i => i.id === c.id); if (!x) return;
    const v = verdictOf(c);
    Object.assign(x, { verdict: v.verdict, risk: v.risk, headline: v.headline, local: c.local, final: c.final || null });
    if (c.feedbackAdjust) x.feedbackAdjust = c.feedbackAdjust; else delete x.feedbackAdjust;
    SB.store.set('scambunker.cases', list);
  }
  function applySafeMatch(c, opts) {
    if (!c || c.feedbackAdjust) return;
    const m = findSafeMatch(store.all(), c, opts); if (!m) return;
    const v = verdictOf(c), d = demote(v); if (!d) return;
    const tgt = c.final ? 'final' : 'local';
    c.feedbackAdjust = { at: m.at, from: m.id, original: { verdict: v.verdict, risk: v.risk }, originals: { [tgt]: pick(v) }, to: d.verdict, toRisk: d.risk };
    c[tgt] = d;
    SB.addReasons?.(c, [{ weight: 'info', text: `You said a message exactly like this was safe, so we lowered the warning one step. This only applies on this device.`, source: 'feedback' }]);
    SB.renderAll();
  }
  function undoAdjust(c) {
    const a = c?.feedbackAdjust; if (!a) return;
    store.remove(a.from);
    // Restore exactly what was lowered: an agent verdict that was never lowered is left alone.
    for (const [k, o] of Object.entries(a.originals || {})) if (c[k]) c[k] = { ...c[k], ...o };
    c.simpleReasons = (c.simpleReasons || []).filter(r => r.source !== 'feedback');
    delete c.feedbackAdjust;
    patchSaved(c);
    rerender(c); refresh(); SB.toast('Done. Your earlier “safe” answer was removed');
  }

  document.addEventListener('sb:case', e => { applySafeMatch(e.detail, { rerun: true }); placeInv(); });
  document.addEventListener('sb:case-open', () => placeInv());
  document.addEventListener('sb:case-complete', e => {
    const c = e.detail; if (!c) return;
    // An agent verdict arrived after the local one was lowered: lower it the same way.
    const a = c.feedbackAdjust;
    if (a && c.final && !a.originals.final && c.final.verdict === a.original.verdict) { const d = demote(c.final); if (d) { a.originals.final = pick(c.final); c.final = d; a.to = d.verdict; a.toRisk = d.risk; rerender(c); } }
    else if (!a) applySafeMatch(c);
    // The browser AI team saves its (unlowered) verdict right after this event, so patch again once it has.
    if (c.feedbackAdjust) { patchSaved(c); queueMicrotask(() => c.feedbackAdjust && patchSaved(c)); }
    placeInv();
  });

  document.addEventListener('click', e => {
    const fb = e.target.closest('[data-fb-root] [data-fb]');
    if (fb) { const c = SB.current; if (!c) return; store.answer(c, fb.dataset.fb); refreshKeepFocus(`[data-fb="${fb.dataset.fb}"]`); return; }
    if (e.target.closest('[data-fb-root] [data-fb-export]')) { const c = SB.current, en = c && store.get(c.id); if (en) openExport({ kind: 'case', c, answer: en.answer }); return; }
    if (e.target.closest('[data-fb-root] [data-fb-undo]')) { undoAdjust(SB.current); return; }
  });

  // ---------- Export dialog (shows exactly what the file contains before anything is saved) ----------
  let dlg = null, state = null;
  function ensureDialog() {
    if (dlg) return dlg;
    document.body.insertAdjacentHTML('beforeend', `<dialog id="dlg-fb" class="drawer fb-dlg" aria-labelledby="fb-x-h" aria-describedby="fb-x-lede">
      <form method="dialog">
        <header role="none"><h3 id="fb-x-h">Help improve Scam Bunker</h3><button class="x" value="close" aria-label="Close">×</button></header>
        <p id="fb-x-lede" class="fb-x-lede">Nothing has been sent. This makes a small file on your device. If you want, you can share it with the Scam Bunker team, who add examples like it to the tests that measure how accurate the checks are.</p>
        <p class="fb-x-removed" id="fb-x-removed"></p>
        <div class="fb-x-textwrap" id="fb-x-textwrap">
          <label for="fb-x-text">Message text, with personal details replaced. Check it, and delete anything personal we missed.</label>
          <textarea id="fb-x-text" rows="5" spellcheck="false"></textarea>
        </div>
        <label class="fb-x-check" id="fb-x-checkwrap" hidden><input type="checkbox" id="fb-x-include"> Include the message text from saved cases (personal details replaced)</label>
        <label for="fb-x-json">Exactly what the file will contain</label>
        <textarea id="fb-x-json" class="fb-x-json" rows="10" readonly spellcheck="false"></textarea>
        <div class="fb-x-actions">
          <button type="button" class="primary sm" data-fbx-save>Save the file</button>
          <button type="button" class="ghost" data-fbx-copy>Copy the text</button>
          <a class="ghost" id="fb-x-issue" href="${REPO}/issues/new?template=feedback-case.yml" target="_blank" rel="noopener noreferrer">Open the GitHub form ↗<span class="sr-only"> (opens in a new tab)</span></a>
        </div>
        <p class="fb-x-sends" id="fb-x-sends"></p>
      </form>
    </dialog>`);
    dlg = $('#dlg-fb');
    let t; $('#fb-x-text').addEventListener('input', () => { clearTimeout(t); t = setTimeout(update, 120); });
    $('#fb-x-include').addEventListener('change', update);
    dlg.addEventListener('click', async e => {
      if (e.target.closest('[data-fbx-save]')) {
        const blob = new Blob([$('#fb-x-json').value + '\n'], { type: 'application/json' });
        const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = state.kind === 'log' ? `scam-bunker-feedback-log-${today()}.json` : `scam-bunker-feedback-${today()}.json`;
        document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        SB.toast('Saved to your device. Nothing was sent');
      }
      if (e.target.closest('[data-fbx-copy]')) {
        try { await navigator.clipboard.writeText($('#fb-x-json').value); SB.toast('Copied. Paste it into the GitHub form if you want to share it'); }
        catch { $('#fb-x-json').select(); SB.toast('Your browser blocked copying. The text is selected: copy it yourself'); }
      }
    });
    return dlg;
  }
  function update() {
    if (!state) return;
    let data;
    if (state.kind === 'case') {
      data = buildCaseExport(state.c, state.answer, { text: $('#fb-x-text').value });
      $('#fb-x-removed').textContent = removedSummary(buildCaseExport(state.c, state.answer).removed);
    } else {
      const cases = SB.store.get('scambunker.cases', []);
      data = buildLogExport(store.all(), { cases, includeText: $('#fb-x-include').checked });
      $('#fb-x-removed').textContent = $('#fb-x-include').checked ? 'Message text comes from cases still saved in Case files, with phone numbers, emails, names, account numbers and wallet addresses replaced. Check it before you share.' : 'This contains your answers, verdicts and rule IDs only, no message text.';
    }
    $('#fb-x-json').value = JSON.stringify(data, null, 2);
  }
  function openExport(s) {
    ensureDialog(); state = s;
    const isCase = s.kind === 'case';
    $('#fb-x-h').textContent = isCase ? 'Help improve Scam Bunker' : 'Export all feedback';
    $('#fb-x-textwrap').hidden = !isCase; $('#fb-x-checkwrap').hidden = isCase; $('#fb-x-include').checked = false;
    if (isCase) $('#fb-x-text').value = stripPii(s.c.text || '').text;
    const issue = $('#fb-x-issue'); issue.href = isCase ? issueUrl(s.answer, s.c) : `${REPO}/issues/new?template=feedback-case.yml`;
    $('#fb-x-sends').textContent = isCase ? 'The GitHub form opens on github.com with only your answer, the result, the names of the checks that fired and the app version filled in. The message is not included: paste the file’s text yourself if you want to share it. Issues on GitHub are public.'
      : 'The GitHub form opens on github.com empty. Paste the file’s text yourself if you want to share it. Issues on GitHub are public.';
    update();
    const opener = document.activeElement;
    dlg.addEventListener('close', () => { if (opener?.isConnected) opener.focus(); }, { once: true });
    dlg.showModal();
    (isCase ? $('#fb-x-text') : $('#fb-x-include')).focus();
  }

  // ---------- Investigator: past feedback in Case files ----------
  function renderLog() {
    const host = $('#dlg-history form'); if (!host) return;
    let box = $('#fb-log');
    if (!box) { host.querySelector('footer')?.insertAdjacentHTML('beforebegin', '<section id="fb-log" class="fb-log" aria-labelledby="fb-log-h"></section>'); box = $('#fb-log'); if (!box) return; }
    const all = store.all(), wrong = Object.entries(wrongByRule(all)), counts = { right: 0, scam: 0, safe: 0 };
    all.forEach(e => { if (e.answer in counts) counts[e.answer]++; });
    box.innerHTML = `<h4 id="fb-log-h">“Was this right?” answers <span class="count">${all.length}</span></h4>
      ${all.length ? `<p class="muted fb-log-sum">Stored only in this browser. ${counts.right} yes · ${counts.scam} said it was a scam · ${counts.safe} said it was safe.</p>
      ${wrong.length ? `<table class="fb-log-t"><caption>Marked wrong, per rule ID</caption><thead><tr><th scope="col">Rule ID</th><th scope="col">Marked wrong</th></tr></thead><tbody>${wrong.slice(0, 12).map(([id, n]) => `<tr><td><code>${esc(id)}</code></td><td>${n}</td></tr>`).join('')}</tbody></table>` : ''}
      <table class="fb-log-t"><caption>Latest answers</caption><thead><tr><th scope="col">Date</th><th scope="col">Verdict</th><th scope="col">Answer</th><th scope="col">Rule IDs</th></tr></thead><tbody>${all.slice(0, 10).map(e => `<tr><td>${esc(e.at)}</td><td>${esc(e.verdict)}</td><td>${esc(ANSWERS[e.answer] || e.answer)}</td><td>${(e.ruleIds || []).map(r => `<code>${esc(r)}</code>`).join(' ') || '—'}</td></tr>`).join('')}</tbody></table>
      <div class="fb-log-actions"><button type="button" class="ghost sm" data-fb-log-export>Export all feedback</button><button type="button" class="ghost sm" data-fb-log-clear>Clear feedback</button></div>`
        : '<p class="empty">No answers yet. Use “Was this right?” under a result.</p>'}`;
  }
  renderLog();
  $('#btn-history')?.addEventListener('click', renderLog, true);
  document.addEventListener('click', e => {
    if (e.target.closest('#fb-log [data-fb-log-export]')) openExport({ kind: 'log' });
    if (e.target.closest('#fb-log [data-fb-log-clear]')) { store.clear(); refresh(); $('#fb-log h4')?.setAttribute('tabindex', '-1'); $('#fb-log h4')?.focus(); SB.toast('All feedback answers were removed from this device'); }
  });

  Object.assign(SB, { feedback: { all: store.all, get: store.get } });
})();
