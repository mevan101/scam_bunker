// Scam Bunker — local template / script matching (BACKLOG P2-1, CheckMate pipeline).
// Order of matching (CheckMate): 1) exact hash, 2) normalised text (case, whitespace, URLs/numbers/wallets/PII
// replaced by placeholders, Unicode NFC + Bangla & Banglish spelling variants), 3) word 5-gram shingle + MinHash
// similarity with exact Jaccard verification.
// Only a PII-stripped copy of each case's text is stored for matching (phone numbers, emails, names after greetings
// and account numbers replaced). Optional community "known scam scripts" JSON packs are OFF by default.
// Everything stays in this browser (localStorage). Pure functions are on window.ScamBunkerSimilar and unit-tested
// under node's vm; the UI only boots when window.ScamBunker exists.
(function () {
  'use strict';
  const K = 5, PERMS = 128, MIN_TOKENS = 12, MIN_MATCH_TOKENS = 6;
  const SAME_SCRIPT = 0.6, RELATED = 0.35;
  const PACK_FORMAT = 'scambunker-template-pack', PACK_VERSION = 1, MAX_PACK_ENTRIES = 1000;
  const STORE_TEMPLATES = 'scambunker.templates';
  const STORE_PACKS_ON = 'scambunker.templatePacks.enabled';
  const STORE_PACKS = 'scambunker.templatePacks.list';
  const BAD = ['Scam', 'Likely scam', 'Suspicious', 'Coordinated / inauthentic', 'Misleading / manipulated'];

  // ---------- Pure-JS UTF-8 + SHA-256 (synchronous; works in browsers and node vm without TextEncoder) ----------
  function utf8Bytes(str) {
    const s = String(str || ''), out = [];
    for (let i = 0; i < s.length; i++) {
      let c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        const lo = s.charCodeAt(i + 1);
        if (lo >= 0xdc00 && lo <= 0xdfff) { c = 0x10000 + ((c - 0xd800) << 10) + (lo - 0xdc00); i++; }
      }
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return new Uint8Array(out);
  }
  const SHA_K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  function sha256Hex(str) {
    const bytes = utf8Bytes(str), len = bytes.length, total = ((len + 9 + 63) >> 6) << 6;
    const m = new Uint8Array(total); m.set(bytes); m[len] = 0x80;
    const dv = new DataView(m.buffer);
    dv.setUint32(total - 8, Math.floor(len / 0x20000000));
    dv.setUint32(total - 4, (len << 3) >>> 0);
    const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const W = new Uint32Array(64), rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let o = 0; o < total; o += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + W[i]) >>> 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    return H.map(x => x.toString(16).padStart(8, '0')).join('');
  }

  // ---------- PII stripping (stored text never keeps personal details) ----------
  const bnDigitsToAscii = s => String(s || '').replace(/[\u09E6-\u09EF]/g, ch => String(ch.charCodeAt(0) - 0x09e6));
  const GENERIC_EN = new Set([
    'customer', 'customers', 'user', 'users', 'member', 'members', 'friend', 'friends', 'sir', 'madam', 'maam',
    'dear', 'winner', 'winners', 'client', 'clients', 'subscriber', 'subscribers', 'applicant', 'applicants',
    'valued', 'all', 'everyone', 'team', 'staff', 'partner', 'partners', 'investor', 'investors',
    'mum', 'mom', 'mommy', 'mummy', 'dad', 'daddy', 'mother', 'father', 'maman', 'papa', 'brother', 'sister', 'bro', 'sis', 'boss',
    'there', 'again', 'sorry', 'thanks', 'thank', 'i', 'we', 'you', 'this', 'that', 'it', 'my', 'our', 'your', 'is', 'are', 'do', 'did', 'can',
    'please', 'pls', 'plz', 'urgent', 'important', 'notice', 'alert', 'welcome', 'congratulations',
    'bhai', 'vai', 'bhaiya', 'vaiya', 'apu', 'apa', 'ammu', 'abbu', 'mama', 'chacha', 'grahok', 'bondhu', 'shodossho',
    'apni', 'tumi', 'ami', 'apnar', 'amar', 'vul', 'bhul', 'ekta', 'kotha', 'salam', 'alaikum',
  ]);
  const GENERIC_BN = new Set([
    'গ্রাহক', 'বন্ধু', 'সদস্য', 'ভাই', 'ভাইয়া', 'আপু', 'আপা', 'আম্মু', 'আব্বু', 'ব্যবহারকারী',
    'স্যার', 'ম্যাডাম', 'সবাই', 'আপনি', 'আপনার', 'আমি', 'আমাদের', 'সুধী', 'মহাশয়',
  ]);
  const isDateOrIpOrMoney = raw => {
    const s = bnDigitsToAscii(String(raw || '').replace(/-[ \t]*\r?\n[ \t]*/g, '-')).trim();
    let m = s.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:\s+(\d{1,2})(?::(\d{2}))?)?$/);
    if (m) {
      const mo = +m[2], da = +m[3], hr = m[4] === undefined ? 0 : +m[4], mi = m[5] === undefined ? 0 : +m[5];
      if (mo >= 1 && mo <= 12 && da >= 1 && da <= 31 && hr <= 23 && mi <= 59) return true;
    }
    m = s.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{2,4})(?:\s+(\d{1,2})(?::(\d{2}))?)?$/);
    if (m) {
      const a = +m[1], b = +m[2], hr = m[4] === undefined ? 0 : +m[4], mi = m[5] === undefined ? 0 : +m[5];
      if (a >= 1 && b >= 1 && ((a <= 31 && b <= 12) || (a <= 12 && b <= 31)) && hr <= 23 && mi <= 59) return true;
    }
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(s)) return true;
    if (/^\d{1,3}(?:,\d{3})+(?:\.\d+)?$/.test(s)) return true;
    return false;
  };
  const CURRENCY_AFTER = /^[ \t]*(?:taka|tk\.?|bdt|usd|eur|gbp|inr|usdt|dollars?|pounds?|টাকা)(?![A-Za-z\u0980-\u09FF])/i;
  const digitCount = s => (bnDigitsToAscii(s).match(/\d/g) || []).length;

  // Redact personal data that can hide inside URLs (query strings, fragments, wa.me/tel/mailto, embedded emails/phones).
  function redactUrlPii(url) {
    let u = String(url || '');
    u = u.replace(/[?#].*$/, m => (m.length > 1 ? m[0] + '[REDACTED]' : m));
    u = u.replace(/(wa\.me\/|t\.me\/\+?)(\d{7,15})/gi, '$1[PHONE]');
    u = u.replace(/[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}/g, '[EMAIL]');
    u = u.replace(/(?:\+?880|00880|0)1[3-9]\d{8}/g, '[PHONE]');
    return u;
  }

  function redactPii(text) {
    let s = String(text || '').normalize('NFC').replace(/[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/g, ' ');
    const counts = { emails: 0, accounts: 0, phones: 0, names: 0 };
    // Redact PII inside URLs before stashing; protect URLs and crypto wallets from general phone/account rules.
    const saved = [];
    const stash = m => { const i = saved.length; saved.push(m); return `\uE000${i}\uE001`; };
    s = s.replace(/mailto:[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}/gi, () => { counts.emails++; return 'mailto:[EMAIL]'; });
    s = s.replace(/tel:\+?[\d\s().-]{7,18}\d/gi, () => { counts.phones++; return 'tel:[PHONE]'; });
    s = s.replace(/https?:\/\/\S+|\bwww\.\S+/gi, m => stash(redactUrlPii(m)));
    s = s.replace(/\b(?:0x[0-9a-fA-F]{40}|T[1-9A-Za-z]{33}|(?:bc1|[13])[0-9A-Za-z]{25,61})\b/g, stash);

    // 1. Emails
    s = s.replace(/\b[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}\b/g, () => { counts.emails++; return '[EMAIL]'; });

    // 2. Structured account & card numbers (IBAN, 16-digit grouped cards, labeled accounts)
    s = s.replace(/\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/g, m => {
      if (digitCount(m) < 6) return m;
      counts.accounts++; return '[ACCOUNT]';
    });
    s = s.replace(/\b\d{4}[ \t-]\d{4}[ \t-]\d{4}[ \t-]\d{4}(?:[ \t-]\d{1,3})?\b/g, () => { counts.accounts++; return '[ACCOUNT]'; });
    s = s.replace(/(^|[^\u09E6-\u09EF])[\u09E6-\u09EF]{4}[ \t-][\u09E6-\u09EF]{4}[ \t-][\u09E6-\u09EF]{4}[ \t-][\u09E6-\u09EF]{4}(?:[ \t-][\u09E6-\u09EF]{1,3})?(?![\u09E6-\u09EF])/g, (m, pre) => { counts.accounts++; return pre + '[ACCOUNT]'; });
    // Labeled account numbers: allow a newline after the label, keep horizontal separators inside the value,
    // never redact single payment amounts followed by a currency unit (e.g. "bank\n120000 taka"),
    // and never swallow a trailing standalone calendar date (e.g. "Account 123456 2026-03-15").
    const splitTrailingDate = val => {
      const m = val.match(/^([\s\S]+?)([ \t]+)((?:(?:19|20|১৯|২০)[\d\u09E6-\u09EF]{2}[-/.][\d\u09E6-\u09EF]{1,2}[-/.][\d\u09E6-\u09EF]{1,2}|[\d\u09E6-\u09EF]{1,2}[-/.][\d\u09E6-\u09EF]{1,2}[-/.](?:19|20|১৯|২০)[\d\u09E6-\u09EF]{2}))((?:[ \t]+[\s\S]*)?)$/);
      return m && digitCount(m[1]) >= 6 && !isDateOrIpOrMoney(m[1]) && isDateOrIpOrMoney(m[3]) ? [m[1], m[2] + m[3] + m[4]] : [val, ''];
    };
    // The value stopped inside a number that goes on ("12345678 15/03/26", "1234 5678 9012 2026-03-15" cut at the length
    // limit): its last group starts a date or other figure, not the account. End the account before that group.
    const cutMidNumber = (val, rest) => {
      if (!/^[-/.][\d\u09E6-\u09EF]/.test(rest)) return null;
      const k = val.search(/[ \t]+[\d\u09E6-\u09EF]+(?:-[\d\u09E6-\u09EF]+)*$/);
      return k > 0 ? [val.slice(0, k), val.slice(k)] : null;
    };
    s = s.replace(/\b((?:account|acct|a\/c|card|iban|routing|bank|acc)(?:[ \t]*(?:no\.?|num(?:ber)?|#)[ \t]*[:#-]?\s*|[ \t]*[:#-]\s*|\s+))((?:[A-Z]{2}\d{2}[ \t-]?)?[\d\u09E6-\u09EF][\d\u09E6-\u09EF \t-]{4,22}[\d\u09E6-\u09EF]|[A-Z0-9]{6,24})\b/gi, (m, pre, val, offset, full) => {
      const [acct, tail] = cutMidNumber(val, full.slice(offset + m.length)) || splitTrailingDate(val);
      if (digitCount(acct) < 6 || isDateOrIpOrMoney(acct)) return m;
      if (!tail && !/[\s-]/.test(acct) && CURRENCY_AFTER.test(full.slice(offset + m.length))) return m;
      counts.accounts++; return pre + '[ACCOUNT]' + tail;
    });
    s = s.replace(/((?:একাউন্ট|অ্যাকাউন্ট|ব্যাংক|কার্ড)(?:[ \t]*(?:নম্বর|নাম্বার|নং)[ \t]*[:#-]?\s*|[ \t]*[:#-]\s*|\s+))([\u09E6-\u09EF\d][\u09E6-\u09EF\d \t-]{5,22}[\u09E6-\u09EF\d])/g, (m, pre, val, offset, full) => {
      const [acct, tail] = cutMidNumber(val, full.slice(offset + m.length)) || splitTrailingDate(val);
      if (digitCount(acct) < 6 || isDateOrIpOrMoney(acct)) return m;
      if (!tail && !/[\s-]/.test(acct) && CURRENCY_AFTER.test(full.slice(offset + m.length))) return m;
      counts.accounts++; return pre + '[ACCOUNT]' + tail;
    });

    // 3. Phone numbers (Bangladesh ASCII + Bangla digits, international and local) — run before unlabeled card numbers
    // so unspaced +8801712345678 (13 digits) is tagged as [PHONE] just like +880 1712-345678, without slicing longer account numbers.
    // Stash standalone calendar dates (including hyphen-wrapped dates) after emails/accounts so adjacent phones never merge with them.
    s = s.replace(/(^|[^\d\u09E6-\u09EF./-])((?:[\d\u09E6-\u09EF]{4}(?:-[ \t]*\r?\n[ \t]*|[-/.])[\d\u09E6-\u09EF]{1,2}(?:-[ \t]*\r?\n[ \t]*|[-/.])[\d\u09E6-\u09EF]{1,2}|[\d\u09E6-\u09EF]{1,2}(?:-[ \t]*\r?\n[ \t]*|[-/.])[\d\u09E6-\u09EF]{1,2}(?:-[ \t]*\r?\n[ \t]*|[-/.])[\d\u09E6-\u09EF]{2,4})(?:[ \t]+[\d\u09E6-\u09EF]{1,2}:[\d\u09E6-\u09EF]{2})?)(?![\d\u09E6-\u09EF./-])/g, (m, pre, val) => (
      isDateOrIpOrMoney(val) ? pre + stash(val) : m
    ));
    // Match hyphen-wrapped phones first (continuation line stays within one whitespace-free token so adjacent phones are untouched);
    // if a wrapped match exceeds 15 digits (e.g. "+1 415-555-2671-\n99999"), it returns unchanged and the same-line pass redacts the prefix.
    s = s.replace(/(^|[^\d\u09E6-\u09EF])((?:\+?880(?:[ \t-]|-[ \t]*\r?\n[ \t]*)?|00880(?:[ \t-]|-[ \t]*\r?\n[ \t]*)?|0)1[3-9]\d(?:[ \t-]|-[ \t]*\r?\n[ \t]*)?\d{3}(?:[ \t-]|-[ \t]*\r?\n[ \t]*)?\d{4})(?![\d\u09E6-\u09EF])/g, (m, pre) => { counts.phones++; return pre + '[PHONE]'; });
    s = s.replace(/(^|[^\d\u09E6-\u09EF])((?:\+?৮৮০(?:[ \t-]|-[ \t]*\r?\n[ \t]*)?|০)১[৩-৯][\u09E6-\u09EF](?:[ \t-]|-[ \t]*\r?\n[ \t]*)?[\u09E6-\u09EF]{3}(?:[ \t-]|-[ \t]*\r?\n[ \t]*)?[\u09E6-\u09EF]{4})(?![\d\u09E6-\u09EF])/g, (m, pre) => { counts.phones++; return pre + '[PHONE]'; });
    s = s.replace(/(^|[^\d\u09E6-\u09EF])(\+?[\d\u09E6-\u09EF][\d\u09E6-\u09EF \t().-]{1,14}-[ \t]*\r?\n[ \t]*[\d\u09E6-\u09EF][\d\u09E6-\u09EF().-]{1,12}[\d\u09E6-\u09EF])(?![\d\u09E6-\u09EF])/g, (m, pre, val) => {
      if (isDateOrIpOrMoney(val)) return m;
      const d = digitCount(val);
      if (d < 8 || d > 15) return m;
      counts.phones++; return pre + '[PHONE]';
    });
    s = s.replace(/(^|[^\d\u09E6-\u09EF])(\+?[\d\u09E6-\u09EF][\d\u09E6-\u09EF \t().-]{1,14}-[ \t]*\r?\n[ \t]*[\d\u09E6-\u09EF][\d\u09E6-\u09EF \t().-]{1,12}[\d\u09E6-\u09EF])(?![\d\u09E6-\u09EF])/g, (m, pre, val) => {
      if (isDateOrIpOrMoney(val)) return m;
      const d = digitCount(val);
      if (d < 8 || d > 15) return m;
      counts.phones++; return pre + '[PHONE]';
    });
    s = s.replace(/(^|[^\d\u09E6-\u09EF])(\+?[\d\u09E6-\u09EF][\d\u09E6-\u09EF \t().-]{7,18}[\d\u09E6-\u09EF])(?![\d\u09E6-\u09EF])/g, (m, pre, val) => {
      if (isDateOrIpOrMoney(val)) return m;
      const d = digitCount(val);
      if (d < 8 || d > 15) return m;
      // Standalone 12-15 digit sequences without + or phone formatting are usually account/reference numbers
      if (!val.startsWith('+') && !/[ \t().-]/.test(val) && d >= 12) { counts.accounts++; return pre + '[ACCOUNT]'; }
      counts.phones++; return pre + '[PHONE]';
    });
    // Final pass for whitespace-free phones (catches adjacent phones separated by space/em-space whose combined match exceeded 15 digits)
    s = s.replace(/(^|[^\d\u09E6-\u09EF])(\+?[\d\u09E6-\u09EF][\d\u09E6-\u09EF().-]{7,18}[\d\u09E6-\u09EF])(?![\d\u09E6-\u09EF])/g, (m, pre, val) => {
      if (isDateOrIpOrMoney(val)) return m;
      const d = digitCount(val);
      if (d < 8 || d > 15) return m;
      if (!val.startsWith('+') && !/[().-]/.test(val) && d >= 12) { counts.accounts++; return pre + '[ACCOUNT]'; }
      counts.phones++; return pre + '[PHONE]';
    });

    // Unlabeled 13-19 digit card/account numbers (ASCII and Bangla digits)
    s = s.replace(/\b\d{13,19}\b/g, () => { counts.accounts++; return '[ACCOUNT]'; });
    s = s.replace(/[\u09E6-\u09EF]{13,19}/g, () => { counts.accounts++; return '[ACCOUNT]'; });

    // 4. Names after greetings:
    // 4a. Same-line names after greetings (Title Case, mixed Title+ALL-CAPS, or punctuation-delimited ALL-CAPS)
    const SINGLE_WORD_HEADING = new Set(['warning', 'alert', 'notice', 'reminder', 'important', 'urgent']);
    const NOT_HEADING_NAME = new Set(['no', 'not', 'payment', 'required', 'received', 'needed', 'now', 'today', 'free', 'account', 'verify', 'warning', 'alert', 'important', 'urgent', 'notice', 'delivery', 'parcel', 'invoice', 'confirmation', 'receipt', 'status', 'reminder', 'suspended', 'locked', 'expired', 'order', 'billing', 'refund', 'transfer', 'bank', 'office', 'support', 'service', 'security', 'update', 'final', 'action', 'immediate', 'code', 'pin', 'otp', 'prize', 'offer', 'job', 'click', 'send', 'call', 'pay']);
    s = s.replace(/(^|[\n.!?:;"'“‘(\s])((?:dear|hello|hi|hey|good[ \t]+(?:morning|afternoon|evening)|greetings|attn|attention|priyo|assalamu[ \t]*alaikum|salam)\b[,:]?(?:[ \t]+(?:mr|mrs|ms|miss|dr|prof|md)\.?)?[ \t]+)([A-Z][A-Za-z]{1,20}(?:[ \t]+[A-Z][A-Za-z]{1,20}){0,2})(?=[,\s!.:;\n]|$)/gim, (m, lead, greet, cand, offset, full) => {
      const trail = full[offset + m.length] || '';
      const words = cand.split(/\s+/);
      const hasHonorific = /\b(?:mr|mrs|ms|miss|dr|prof|md)\.?\s*$/i.test(greet);
      const isDirectSalutation = /^\s*(?:dear|attn|attention)\b/i.test(greet);
      const allCapsOnly = words.every(w => /^[A-Z]{2,20}$/.test(w));
      const allHeadingWords = words.length >= 2 && words.every(w => NOT_HEADING_NAME.has(w.toLowerCase()));
      const singleNoticeHeading = words.length === 1 && /^[!:]$/.test(trail) && SINGLE_WORD_HEADING.has(words[0].toLowerCase());
      if ((allHeadingWords || singleNoticeHeading) && !hasHonorific && !isDirectSalutation) return m;
      const validWords = words.every(w => {
        const low = w.toLowerCase();
        if (GENERIC_EN.has(low)) return false;
        if (/^[A-Z][a-z]{1,20}$/.test(w)) return true;
        return /^[A-Z]{2,20}$/.test(w) && (!allCapsOnly || !NOT_HEADING_NAME.has(low));
      });
      if (!validWords) return m;
      if (allCapsOnly && !/^[,\n!:]$/.test(trail)) return m;
      counts.names++; return lead + greet + '[NAME]';
    });
    // 4b. Wrapped Title-Case recipient names across a line break (e.g. "Dear\nRahim Ahmed," or "Hello,\nMr. Rahim Ahmed:")
    // Strictly Title Case so next-line ALL-CAPS headings ("Hello,\nPARCEL DELIVERED:") are never erased, and
    // notice headings without an honorific ("Hello,\nPayment Required:" or "Hello,\nWarning!") are preserved.
    s = s.replace(/(^|[\n.!?][ \t]*)((?:dear|hello|hi|hey|greetings|attn|attention|priyo|assalamu[ \t]*alaikum|salam)\b,?(?:\s+(?:mr|mrs|ms|miss|dr|prof|md)\.?)?\s+)([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,2})(?=[,!\n:;]|$)/gim, (m, lead, greet, cand, offset, full) => {
      if (!/\r?\n/.test(m)) return m;
      const trail = full[offset + m.length] || '';
      const hasHonorific = /\b(?:mr|mrs|ms|miss|dr|prof|md)\.?\s*$/i.test(greet);
      const isDirectSalutation = /^\s*(?:dear|attn|attention)\b/i.test(greet);
      const words = cand.split(/\s+/);
      if (!words.every(w => /^[A-Z][a-z]{1,20}$/.test(w) && !GENERIC_EN.has(w.toLowerCase()))) return m;
      const allHeadingWords = words.length >= 2 && words.every(w => NOT_HEADING_NAME.has(w.toLowerCase()));
      const singleNoticeHeading = words.length === 1 && /^[!:]$/.test(trail) && SINGLE_WORD_HEADING.has(words[0].toLowerCase());
      if (!hasHonorific && !isDirectSalutation && (allHeadingWords || singleNoticeHeading || (trail === ':' && words.some(w => NOT_HEADING_NAME.has(w.toLowerCase()))))) return m;
      counts.names++; return lead + greet + '[NAME]';
    });
    // Also catch a trailing wrapped surname after an already-redacted [NAME] (e.g. "Dear [NAME]\nAhmed,")
    s = s.replace(/(\[NAME\][ \t]*\r?\n[ \t]*)([A-Z][a-z]{1,20})(?=[,!\n:;]|$)/g, (m, pre, surname) => {
      if (GENERIC_EN.has(surname.toLowerCase())) return m;
      return '[NAME]';
    });
    s = s.replace(/(^|[\n।.!?][ \t]*)((?:প্রিয়|আসসালামু[ \t]*আলাইকুম|সালাম|হ্যালো|হাই),?\s+)([\u0980-\u09FF]{2,20}(?:\s+[\u0980-\u09FF]{2,20})?)(?=[,\s!।.:;\n]|$)/gm, (m, lead, greet, cand) => {
      const words = cand.split(/\s+/);
      if (words.some(w => GENERIC_BN.has(w))) {
        // Keep trailing honorific if first word is a name (e.g. "প্রিয় রাহুল ভাই")
        if (words.length === 2 && !GENERIC_BN.has(words[0]) && GENERIC_BN.has(words[1])) {
          counts.names++; return lead + greet + '[NAME] ' + words[1];
        }
        return m;
      }
      counts.names++; return lead + greet + '[NAME]';
    });

    s = s.replace(/\uE000(\d+)\uE001/g, (_, i) => saved[+i]);
    return { text: s, counts };
  }
  const stripPii = text => redactPii(text).text;

  // ---------- Normalisation (CheckMate stage 2: Unicode NFC, Bangla + Banglish variants, placeholders) ----------
  const BANGLA_VARIANTS = [
    [/অ্যাকাউন্ট/g, 'একাউন্ট'],
    [/নাম্বার/g, 'নম্বর'],
    [/রেজিষ্ট্রেশন/g, 'রেজিস্ট্রেশন'],
    [/লটারী/g, 'লটারি'],
    [/পুরষ্কার/g, 'পুরস্কার'],
    [/চাকুরী|চাকুরি/g, 'চাকরি'],
    [/ফ্রী/g, 'ফ্রি'],
  ];
  const BANGLISH_MAP = {
    vul: 'bhul', vool: 'bhul', bhool: 'bhul', vule: 'bhule',
    vai: 'bhai', vaiya: 'bhai', bhaiya: 'bhai', vaia: 'bhai', bhaia: 'bhai',
    apa: 'apu',
    bikash: 'bkash', bikas: 'bkash',
    nogod: 'nagad', nagod: 'nagad',
    roket: 'rocket',
    tk: 'taka', tka: 'taka',
    pherot: 'ferot', ferat: 'ferot', fert: 'ferot',
    pathaychi: 'pathaisi', pathaichi: 'pathaisi', pathiyesi: 'pathaisi', pathiyechi: 'pathaisi', pathaesi: 'pathaisi',
    pathaan: 'pathan',
    korsi: 'korchi', kortesi: 'korchi', kortechi: 'korchi',
    bolsi: 'bolchi', boltesi: 'bolchi', boltechi: 'bolchi',
    bolun: 'bolen',
    disi: 'dichi', diyechi: 'dichi', diyesi: 'dichi', ditesi: 'dichi',
    gese: 'geche', giyeche: 'geche', giyese: 'geche',
    hoyese: 'hoyeche', hoise: 'hoyeche', hoiche: 'hoyeche',
    hoiye: 'hoye',
    ekhuni: 'ekhoni', akhoni: 'ekhoni', akhuni: 'ekhoni',
    joroori: 'joruri', zaruri: 'joruri', jaruri: 'joruri',
    chakuri: 'chakri',
    bose: 'boshe',
    inkam: 'income',
    namber: 'number', nambar: 'number', nombor: 'number',
    ekaunt: 'account', acount: 'account',
    bondo: 'bondho',
    puraskar: 'puroskar', purushkar: 'puroskar',
    lotari: 'lottery', lotary: 'lottery',
    bides: 'bidesh',
    baton: 'beton',
    apnr: 'apnar', amr: 'amar',
    plz: 'please', pls: 'please',
    phn: 'phone', fon: 'phone',
  };

  function normalize(text) {
    let s = stripPii(text)
      .normalize('NFC')
      .replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g, '');
    s = bnDigitsToAscii(s);
    s = s
      .replace(/https?:\/\/\S+|\bwww\.\S+/gi, ' urltoken ')
      .replace(/\[EMAIL\]/g, ' emailtoken ')
      .replace(/\[PHONE\]/g, ' phonetoken ')
      .replace(/\[ACCOUNT\]/g, ' accttoken ')
      .replace(/\[NAME\]/g, ' nametoken ')
      .replace(/\[NUMBER\]/g, ' numtoken ')
      .replace(/\bb-kash\b/gi, 'bkash')
      .toLowerCase()
      .replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, ' emailtoken ')
      .replace(/@[\w.]{2,}/g, ' handletoken ')
      .replace(/\b(?:0x[0-9a-f]{40}|t[1-9a-z]{33}|(?:bc1|[13])[0-9a-z]{25,61})\b/g, ' wallettoken ')
      .replace(/\+?\d[\d\s().-]{6,}\d/g, ' phonetoken ')
      .replace(/\d+(?:[.,]\d+)*/g, ' numtoken ');
    for (const [re, rep] of BANGLA_VARIANTS) s = s.replace(re, rep);
    // Preserve Unicode combining marks (\p{M}) so Bangla matras/hasanta stay attached to letters.
    s = s.replace(/[^\p{L}\p{N}\p{M}]+/gu, ' ').trim();
    if (!s) return '';
    return s.split(' ').map(w => BANGLISH_MAP[w] || w).join(' ');
  }
  const tokens = text => { const n = normalize(text); return n ? n.split(' ') : []; };
  const exactHash = text => sha256Hex(String(text || '').normalize('NFC').trim());
  const normHash = text => sha256Hex(normalize(text));

  // ---------- Shingles + MinHash (CheckMate stage 3) ----------
  function shingles(text, k = K) {
    const t = tokens(text), out = new Set();
    if (t.length < MIN_TOKENS) return out;
    for (let i = 0; i + k <= t.length; i++) out.add(t.slice(i, i + k).join(' '));
    return out;
  }
  function fnv1a(s) { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); } return h >>> 0; }
  function mix(h, seed) {
    h = (h ^ seed) >>> 0; h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16; return h >>> 0;
  }
  const SEEDS = Array.from({ length: PERMS }, (_, i) => fnv1a('scambunker-minhash-' + i));
  function minhash(set) {
    const sig = new Uint32Array(PERMS).fill(0xffffffff);
    for (const sh of set) { const h = fnv1a(sh); for (let i = 0; i < PERMS; i++) { const v = mix(h, SEEDS[i]); if (v < sig[i]) sig[i] = v; } }
    return sig;
  }
  function estimate(a, b) { if (!a || !b || a.length !== b.length) return 0; let n = 0; for (let i = 0; i < a.length; i++) n += a[i] === b[i]; return n / a.length; }
  function jaccard(a, b) {
    if (!a.size || !b.size) return 0;
    const [s, l] = a.size < b.size ? [a, b] : [b, a]; let inter = 0;
    for (const x of s) if (l.has(x)) inter++;
    return inter / (a.size + b.size - inter);
  }

  // Did the case's own wording carry scam signs? A case judged bad only for its link, a list hit or its file is not a
  // scam *script*: the same words with a different link are not evidence (undefined = not known, e.g. older records).
  const wordingSigns = c => (c && c.heuristics && Array.isArray(c.heuristics.hits) ? c.heuristics.hits.length > 0 : undefined);
  const badScript = m => !!m && (m.source === 'pack' || (BAD.includes(m.verdict) && m.wordingSigns !== false));

  // The verdict the message's own words earned. A verdict raised only because one link is on a phishing list
  // (feeds.js keeps the earlier one in feedsRaised) belongs to that link, not to every message with the same words.
  function templateVerdict(c) {
    if (c.correction && c.correction.verdict) return c.correction.verdict;
    const raised = (c.final && c.final.feedsRaised) || (!c.final && c.local && c.local.feedsRaised);
    if (raised && raised.verdict) return raised.verdict;
    const baseLocalVerdict = c.local && c.local._simBase ? c.local._simBase.verdict : null;
    return (c.final && c.final.verdict) || baseLocalVerdict || c.verdict || null;
  }

  // ---------- PII-stripped template record ----------
  function toTemplateRecord(c) {
    if (!c) return null;
    const raw = typeof c.text === 'string' ? c.text : '';
    const stripped = typeof c.strippedText === 'string' && !raw ? stripPii(c.strippedText) : stripPii(raw);
    const norm = normalize(raw || stripped);
    if (!norm) return null;
    const verdict = templateVerdict(c) || (c.local && c.local.verdict) || 'Unknown';
    const category = (c.correction && c.correction.category) || c.category || (c.final && c.final.category) || (c.local && c.local.category) || (c.heuristics && c.heuristics.category) || '';
    return {
      id: c.id || ('tpl-' + sha256Hex(norm).slice(0, 12)),
      at: c.at || c.addedAt || null,
      verdict,
      category,
      platform: c.platform || '',
      exactHash: c.exactHash || (raw ? exactHash(raw) : null),
      normHash: c.normHash || sha256Hex(norm),
      strippedText: stripped.slice(0, 4000),
      wordingSigns: c.wordingSigns !== undefined ? c.wordingSigns : wordingSigns(c),
      source: c.source || 'local',
      packName: c.packName || '',
      packOrg: c.packOrg || '',
      packLicense: c.packLicense || '',
      packUrl: c.packUrl || '',
    };
  }

  // Identity of a case's content: the same normalised text, link and attachment hash is the same case, run again (I-3).
  // Saved cases carry `fp`; older saves are fingerprinted from what they kept (text excerpt, link, image hash).
  // Only the scheme and host are case-insensitive; path (trailing slash included) and query are kept as typed.
  const normUrl = u => { u = String(u || '').trim(); try { const x = new URL(u); return `${x.protocol}//${x.host}${x.pathname}${x.search}`; } catch { return u; } };
  function fingerprint(c) {
    if (!c) return '';
    if (c.fp) return c.fp;
    const s = [String(c.text || '').normalize('NFKC').toLowerCase().replace(/\s+/g, ' ').trim(), normUrl(c.url), (c.forensics && c.forensics.sha256) || (c.video && c.video.sha256) || ''].join('\u0001');
    return s.replace(/\u0001/g, '') ? fnv1a(s).toString(16) + '-' + s.length.toString(16) : '';
  }
  const sameContent = (a, b) => { const x = fingerprint(a); return !!x && x === fingerprint(b); };

  // ---------- CheckMate ordered matching ----------
  const STAGE_ORDER = { exact: 0, normalised: 1, similarity: 2 };
  const diffHintFor = (rawText, matchType) => {
    if (matchType === 'exact') return '';
    const r = redactPii(rawText);
    if (r.counts.phones || r.counts.accounts) return 'same script, different number';
    if (/https?:\/\/|\bwww\./i.test(rawText || '')) return 'same script, different link';
    if (/\b(?:0x[0-9a-f]{40}|T[1-9A-Za-z]{33}|(?:bc1|[13])[0-9A-Za-z]{25,61})\b/i.test(rawText || '')) return 'same script, different wallet';
    if (r.counts.emails || r.counts.names) return 'same script, different details';
    return matchType === 'normalised' ? 'same script, different wording or numbers' : 'very similar script';
  };

  // past: saved cases or PII-stripped template records.
  // Order: 1) exact hash, 2) normalised text, 3) shingle / MinHash similarity.
  function findSimilar(c, past, { threshold = RELATED, packs = null } = {}) {
    const qText = c && (c.text || c.strippedText);
    if (!qText) return [];
    const qNorm = normalize(qText);
    const qToks = qNorm ? qNorm.split(' ') : [];
    if (qToks.length < MIN_MATCH_TOKENS) return [];
    const qExact = exactHash(qText), qNormH = sha256Hex(qNorm);
    const qSh = shingles(qText);
    const qSig = qSh.size ? minhash(qSh) : null;

    const candidates = [...(past || []), ...(Array.isArray(packs) ? packEntries(packs) : [])];
    const out = [], seen = new Set();
    for (const p of candidates) {
      if (!p || p.id === c.id || sameContent(p, c)) continue; // the same content is the same case run again (I-3)
      if (p.source !== 'pack' && c.at && p.at && p.at > c.at) continue;
      const pText = p.strippedText || p.text;
      if (!pText && !p.normHash && !p.exactHash) continue;
      const dedupKey = `${p.source || 'local'}:${p.packId || p.packName || ''}:${p.id || p.normHash}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);

      const pVerdict = (p.correction && p.correction.verdict) || p.verdict || 'Unknown';
      const pExact = p.exactHash || (p.text ? exactHash(p.text) : null);
      const pNormH = p.normHash || (pText ? normHash(pText) : null);
      const pStripped = p.strippedText ? stripPii(p.strippedText) : stripPii(p.text || '');

      let matchType = null, similarity = 0, sameScript = false, matchChain = null;

      // Stage 1: Exact hash
      if (pExact && qExact === pExact) {
        matchType = 'exact';
        similarity = 1;
        sameScript = true;
        matchChain = [{ stage: 'exact', matched: true }];
      }
      // Stage 2: Normalised text (case, whitespace, placeholders, NFC, Bangla & Banglish variants)
      else if (pNormH && qNormH === pNormH) {
        matchType = 'normalised';
        similarity = 1;
        sameScript = true;
        matchChain = [{ stage: 'exact', matched: false }, { stage: 'normalised', matched: true }];
      }
      // Stage 3: Shingle / MinHash similarity
      else if (qSh.size && pText) {
        const b = shingles(pText);
        if (b.size) {
          const est = estimate(qSig, minhash(b));
          if (est >= threshold - 0.15) {
            const j = jaccard(qSh, b);
            if (j >= threshold) {
              matchType = 'similarity';
              similarity = Math.round(j * 1000) / 1000;
              sameScript = j >= SAME_SCRIPT;
              matchChain = [
                { stage: 'exact', matched: false },
                { stage: 'normalised', matched: false },
                { stage: 'similarity', matched: true, score: similarity, minhashEstimate: Math.round(est * 1000) / 1000 },
              ];
            }
          }
        }
      }

      if (matchType) {
        out.push({
          id: p.id,
          at: p.at || p.addedAt || null,
          verdict: pVerdict,
          category: p.category || '',
          platform: p.platform || '',
          similarity,
          sameScript,
          matchType,
          matchChain,
          diffHint: diffHintFor(qText, matchType),
          wordingSigns: p.source === 'pack' ? true : p.wordingSigns,
          source: p.source || 'local',
          packName: p.packName || '',
          packOrg: p.packOrg || '',
          packLicense: p.packLicense || '',
          packUrl: p.packUrl || '',
          snippet: pStripped.replace(/\s+/g, ' ').trim().slice(0, 140),
        });
      }
    }
    return out.sort((x, y) => (y.sameScript - x.sameScript) || (STAGE_ORDER[x.matchType] - STAGE_ORDER[y.matchType]) || (y.similarity - x.similarity));
  }

  // ---------- Plain-language reason for Simple mode (ScamBunker.addReasons) ----------
  function simpleReason(matches) {
    const same = (matches || []).filter(m => m.sameScript && badScript(m));
    if (!same.length) return null;
    const top = same[0];
    const weight = (top.matchType === 'exact' || top.matchType === 'normalised') ? 'strong' : 'moderate';
    if (top.source === 'pack') {
      const label = top.packName ? ` (${top.packName})` : '';
      const hint = top.diffHint ? ` — ${top.diffHint}` : '';
      return { text: `This message matches a known scam script from an imported community pack${label}${hint}.`, weight, source: 'similar' };
    }
    if (top.matchType === 'exact') {
      return { text: 'This exact message matches a scam you checked before.', weight, source: 'similar' };
    }
    const hint = top.diffHint || 'same script, different details';
    return { text: `This message matches a scam you checked before (${hint}).`, weight, source: 'similar' };
  }

  // ---------- Observation for Investigator report ----------
  function observation(matches) {
    const same = (matches || []).filter(m => m.sameScript); if (!same.length) return null;
    const top = same[0];
    const bad = same.filter(badScript).length;
    const pct = Math.round(top.similarity * 100);
    const how = top.matchType === 'exact' ? 'Exact hash match'
      : top.matchType === 'normalised' ? 'Normalised-text match (same script after stripping personal details, links and spelling variants)'
      : `${pct}% shingle similarity`;
    const fromPack = same.filter(m => m.source === 'pack').length;
    const localN = same.length - fromPack;
    const where = [localN ? `${localN} earlier case${localN > 1 ? 's' : ''}` : '', fromPack ? `${fromPack} imported community script${fromPack > 1 ? 's' : ''}` : ''].filter(Boolean).join(' and ');
    return {
      fact: `${how} with ${where}`,
      inference: `Same script reused${bad ? `; ${bad} of those ${bad > 1 ? 'were' : 'was'} judged a scam or manipulation` : ''}. Shared wording links campaigns, not necessarily the same sender. Legitimate notices are templated too.`,
      weight: bad ? 'moderate' : 'weak',
      similar: true,
    };
  }

  // ---------- Community "known scam scripts" pack (export / import, PII-stripped, provenance) ----------
  const safeHttpUrl = u => (/^https?:\/\/\S+$/i.test(String(u || '').trim()) ? String(u).trim().slice(0, 300) : '');
  const cleanStr = (v, n = 140) => String(v || '').replace(/\s+/g, ' ').trim().slice(0, n);

  // Backstop for everything that leaves the device in a pack. redactPii decides what each number is; this does not:
  // any run of digits (ASCII or Bangla, joined by the separators numbers are written with) holding six or more digits,
  // and anything still shaped like an email address in any script, is removed. A date or price next to a phone
  // or account goes with it: losing a deadline in a shared script is acceptable, leaking a number is not.
  const scrubForExport = text => String(text || '')
    .replace(/[^\s@<>()[\]"'`,;]+@[^\s@<>()[\]"'`,;]+\.[^\s@<>()[\]"'`,;]+/gu, '[EMAIL]')
    .replace(/\+?[\d\u09E6-\u09EF](?:[\d\u09E6-\u09EF]|[ \t.,:/()+_-]+(?=[\d\u09E6-\u09EF]))*/g, m => (digitCount(m) >= 6 ? '[NUMBER]' : m));
  const packText = text => scrubForExport(stripPii(text));

  function exportPack(items, provenance = {}) {
    const prov = {
      name: cleanStr(packText(provenance.name || ''), 120) || 'Scam Bunker community script pack',
      organization: cleanStr(packText(provenance.organization || ''), 120) || 'Local export',
      license: cleanStr(packText(provenance.license || ''), 60) || 'CC0-1.0',
      updatedAt: String(provenance.updatedAt || new Date().toISOString()).slice(0, 10),
      url: safeHttpUrl(scrubForExport(redactUrlPii(provenance.url || ''))),
      notes: cleanStr(packText(provenance.notes || ''), 300) || 'PII-stripped scam scripts exported from Scam Bunker. Phone numbers, emails, account numbers and names after greetings were removed.',
    };
    const seen = new Set(), entries = [];
    for (const item of items || []) {
      const rec = toTemplateRecord(item);
      if (!rec || !BAD.includes(rec.verdict) || rec.wordingSigns === false) continue;
      if (tokens(rec.strippedText).length < MIN_MATCH_TOKENS) continue;
      if (seen.has(rec.normHash)) continue;
      seen.add(rec.normHash);
      entries.push({
        id: 'script-' + rec.normHash.slice(0, 12),
        verdict: rec.verdict,
        category: cleanStr(packText(rec.category || ''), 80),
        platform: cleanStr(packText(rec.platform || ''), 60),
        strippedText: packText(rec.strippedText),
        normHash: rec.normHash,
        addedAt: String(rec.at || prov.updatedAt).slice(0, 10),
      });
      if (entries.length >= MAX_PACK_ENTRIES) break;
    }
    return { format: PACK_FORMAT, version: PACK_VERSION, provenance: prov, entries };
  }

  function validatePack(raw) {
    if (!raw || typeof raw !== 'object') return { ok: false, error: 'Pack must be a JSON object.' };
    if (raw.format !== PACK_FORMAT || raw.version !== PACK_VERSION) {
      return { ok: false, error: `Unsupported pack format. Expected "${PACK_FORMAT}" v${PACK_VERSION}.` };
    }
    const p = raw.provenance;
    if (!p || typeof p !== 'object' || !cleanStr(p.name, 120)) {
      return { ok: false, error: 'Pack provenance requires at least a "name".' };
    }
    if (!Array.isArray(raw.entries) || !raw.entries.length) {
      return { ok: false, error: 'Pack contains no script entries.' };
    }
    const prov = {
      name: cleanStr(p.name, 120),
      organization: cleanStr(p.organization, 120) || 'Unspecified',
      license: cleanStr(p.license, 60) || 'Unspecified',
      updatedAt: cleanStr(p.updatedAt, 40) || new Date().toISOString(),
      url: safeHttpUrl(p.url),
      notes: cleanStr(p.notes, 300),
    };
    const seen = new Set(), entries = [];
    for (const e of raw.entries.slice(0, MAX_PACK_ENTRIES)) {
      if (!e || typeof e !== 'object' || typeof e.strippedText !== 'string') continue;
      // Defense in depth: re-strip PII on import so personal data never enters the local store.
      const strippedText = stripPii(e.strippedText).slice(0, 4000);
      const norm = normalize(strippedText);
      if (!norm || norm.split(' ').length < MIN_MATCH_TOKENS) continue;
      const nh = sha256Hex(norm);
      if (seen.has(nh)) continue;
      seen.add(nh);
      entries.push({
        id: cleanStr(e.id, 80) || ('pack-' + nh.slice(0, 12)),
        verdict: BAD.includes(e.verdict) ? e.verdict : 'Scam',
        category: cleanStr(e.category, 60),
        platform: cleanStr(e.platform, 40),
        strippedText,
        normHash: nh,
        addedAt: cleanStr(e.addedAt, 40) || prov.updatedAt,
      });
    }
    if (!entries.length) return { ok: false, error: 'No usable script entries found in this pack (entries must have at least 6 words).' };
    const contentKey = entries.map(e => e.normHash).sort().join(',');
    return {
      ok: true,
      pack: {
        id: 'pack-' + sha256Hex(prov.name + '|' + prov.organization + '|' + prov.updatedAt + '|' + contentKey).slice(0, 12),
        format: PACK_FORMAT,
        version: PACK_VERSION,
        provenance: prov,
        entries,
      },
    };
  }

  function packEntries(packs) {
    const out = [];
    for (const pk of packs || []) {
      if (!pk || !Array.isArray(pk.entries)) continue;
      const prov = pk.provenance || {};
      for (const e of pk.entries) {
        out.push({
          ...e,
          source: 'pack',
          packId: pk.id || prov.name || 'pack',
          packName: prov.name || 'Community pack',
          packOrg: prov.organization || '',
          packLicense: prov.license || '',
          packUrl: safeHttpUrl(prov.url),
        });
      }
    }
    return out;
  }

  const api = {
    sha256Hex, redactPii, stripPii, normalize, exactHash, normHash,
    shingles, minhash, estimate, jaccard, toTemplateRecord,
    findSimilar, simpleReason, observation, fingerprint, sameContent,
    exportPack, validatePack, packEntries,
    SAME_SCRIPT, RELATED, MIN_TOKENS, MIN_MATCH_TOKENS, PACK_FORMAT, PACK_VERSION, BAD,
  };
  if (typeof window !== 'undefined') window.ScamBunkerSimilar = api;
  if (typeof window === 'undefined' || !window.ScamBunker || typeof document === 'undefined') return;

  // ======================= UI & Storage =======================
  const SB = window.ScamBunker, esc = SB.esc;

  // Scoped minimal styles using existing design-system variables (keeps app.css untouched).
  if (!document.getElementById('sim-css')) {
    const st = document.createElement('style');
    st.id = 'sim-css';
    st.textContent = `
      .sim-chain { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 4px; font-size: var(--fs-sm); color: var(--ink-2); }
      .sim-step { display: inline-flex; align-items: center; padding: 1px 6px; border-radius: 999px; border: 1px solid var(--line-2); background: var(--subtle); font-size: var(--fs-sm); }
      .sim-step.hit { background: var(--accent-soft); border-color: color-mix(in srgb, var(--accent) 40%, var(--line)); color: var(--ink); font-weight: 600; }
      .sim-packs { margin-top: var(--s4); padding: var(--s3) var(--s4); border: 1px solid var(--line); border-radius: var(--radius); background: var(--subtle); }
      .sim-packs-head { display: flex; align-items: center; justify-content: space-between; gap: var(--s2); flex-wrap: wrap; }
      .sim-packs-toggle { display: inline-flex; align-items: center; gap: 8px; font-weight: 500; cursor: pointer; font-size: var(--fs-md); color: var(--ink); }
      .sim-packs-actions { display: flex; flex-wrap: wrap; gap: var(--s2); margin-top: var(--s3); align-items: center; }
      .sim-file-label { cursor: pointer; position: relative; }
      .sim-file-label:focus-within { outline: 2px solid var(--accent); outline-offset: 2px; }
      .sim-packs-list { margin-top: var(--s3); }
      .sim-export-preview { margin-top: var(--s3); padding: var(--s3); border: 1px solid var(--line-2); border-radius: var(--radius); background: var(--bg); }
      .sim-export-text { width: 100%; box-sizing: border-box; min-height: 140px; margin-top: var(--s2); padding: var(--s2); font: 12px/1.45 var(--mono, ui-monospace, monospace); color: var(--ink); background: var(--subtle); border: 1px solid var(--line-2); border-radius: var(--radius); resize: vertical; }
    `;
    document.head.appendChild(st);
  }

  const packsEnabled = () => !!SB.store.get(STORE_PACKS_ON, false);
  const setPacksEnabled = on => SB.store.set(STORE_PACKS_ON, !!on);
  let pendingExport = null;
  const loadPacks = () => { const p = SB.store.get(STORE_PACKS, []); return Array.isArray(p) ? p : []; };
  const savePacks = list => {
    const trimmed = (list || []).slice(0, 20);
    try {
      localStorage.setItem(STORE_PACKS, JSON.stringify(trimmed));
      return true;
    } catch {
      return false;
    }
  };

  // Maintain PII-stripped local template index, backfilling any legacy saved cases and respecting custody corrections.
  function loadTemplates() {
    const stored = SB.store.get(STORE_TEMPLATES, []);
    const byId = new Map((Array.isArray(stored) ? stored : []).filter(Boolean).map(t => [t.id, t]));
    const cases = SB.store.get('scambunker.cases', []);
    let changed = false;
    for (const c of Array.isArray(cases) ? cases : []) {
      if (!c || !c.id) continue;
      const effVerdict = templateVerdict(c) || 'Unknown';
      const existing = byId.get(c.id);
      if (existing) {
        if (existing.verdict !== effVerdict) { existing.verdict = effVerdict; changed = true; }
        if (existing.wordingSigns === undefined && wordingSigns(c) !== undefined) { existing.wordingSigns = wordingSigns(c); changed = true; }
      } else if (c.text) {
        const rec = toTemplateRecord(c);
        if (rec) { byId.set(rec.id, rec); changed = true; }
      }
    }
    const list = [...byId.values()].slice(0, 200);
    if (changed) SB.store.set(STORE_TEMPLATES, list);
    return list;
  }

  function saveTemplateForCase(c) {
    if (!c || !c.id || !c.text) return;
    const rec = toTemplateRecord(c);
    if (!rec) return;
    const list = loadTemplates().filter(t => t.id !== rec.id);
    list.unshift(rec);
    SB.store.set(STORE_TEMPLATES, list.slice(0, 200));
  }

  function apply(c, { persist = false } = {}) {
    if (!c) return;
    const past = loadTemplates();
    const activePacks = packsEnabled() ? loadPacks() : null;
    c.similar = findSimilar(c, past, { packs: activePacks });
    c.caseExtras = {
      ...(c.caseExtras || {}),
      similar: c.similar.slice(0, 5).map(({ at, verdict, platform, similarity, matchType, source, packName }) => ({
        at, verdict, platform, similarity, matchType, source, packName,
      })),
    };
    const v = c.final || c.local;
    if (v) {
      v.observations = (v.observations || []).filter(o => !o.similar);
      const o = observation(c.similar);
      if (o) v.observations.unshift(o);
    }
    // Contribute plain-language reason to Simple mode via ScamBunker.addReasons (deduplicated per case).
    c.simpleReasons = (c.simpleReasons || []).filter(r => r && r.source !== 'similar');
    const sr = simpleReason(c.similar);
    // Avoid showing "No warning signs found" when a known scam script matched; lift to Suspicious (never Scam alone)
    // and store _simBase on c.local so saveCase preserves it and removing/disabling a pack restores the original verdict.
    if (c.local) {
      if (sr && c.local.verdict === 'No strong red flags') {
        if (!c.local._simBase) {
          c.local._simBase = {
            verdict: c.local.verdict,
            risk: c.local.risk,
            headline: c.local.headline,
            advice: c.local.advice,
          };
        }
        c.local.verdict = 'Suspicious';
        c.local.risk = Math.max(+c.local.risk || 0, 35);
        c.local.headline = sr.text;
        c.local.advice = 'Do not send money, share codes, or click links until you verify this through an official channel.';
      } else if (!sr && c.local._simBase) {
        Object.assign(c.local, c.local._simBase);
        delete c.local._simBase;
      }
    }
    if (sr && typeof SB.addReasons === 'function') SB.addReasons(c, [sr]);
    else if (typeof SB.addReasons === 'function') SB.addReasons(c, []); // re-render Simple mode if a pack was toggled off
    if (persist) saveTemplateForCase(c);
    SB.renderAll();
    document.dispatchEvent(new CustomEvent('sb:similar', { detail: c }));
  }

  const STAGE_LABEL = { exact: 'Exact hash', normalised: 'Normalised text', similarity: 'Shingle / MinHash' };
  function chainHtml(m) {
    const steps = m.matchChain || [{ stage: m.matchType || 'similarity', matched: true, score: m.similarity }];
    return `<span class="sim-chain" aria-label="Match chain">${steps.map((s, i) =>
      `${i ? '<span aria-hidden="true">→</span>' : ''}<span class="sim-step${s.matched ? ' hit' : ''}">${esc(STAGE_LABEL[s.stage] || s.stage)} ${s.matched ? '✓' : '✗'}${s.stage === 'similarity' && s.matched ? ` (${Math.round((s.score ?? m.similarity) * 100)}%)` : ''}</span>`
    ).join('')}</span>`;
  }

  function html(c) {
    const m = (c && c.similar) || [];
    const same = m.filter(x => x.sameScript).length;
    const head = m.length ? `Similar to ${m.length} earlier script${m.length > 1 ? 's' : ''}${same ? ` (${same} same script)` : ''}` : 'No similar earlier scripts';
    const on = packsEnabled();
    const packs = loadPacks();
    return `<section aria-labelledby="sim-h"><h3 id="sim-h">${esc(head)}</h3>
      <p class="muted">Matched in CheckMate order: 1) exact hash, 2) normalised text (case, whitespace, links, numbers, wallets, Unicode NFC and Bangla/Banglish spelling variants), 3) word 5-gram shingle &amp; MinHash similarity. Only a PII-stripped copy of each case (phones, emails, account numbers and names after greetings removed) is stored for matching. Shared wording links campaigns, not people.</p>
      ${m.length ? `<ul class="list">${m.map(x => {
        const badge = x.sameScript ? '<span class="w strong">same script</span>' : '<span class="w weak">related wording</span>';
        const src = x.source === 'pack'
          ? `Community pack: <b>${esc(x.packName)}</b>${x.packOrg ? ` (${esc(x.packOrg)})` : ''}`
          : `${x.at ? esc(new Date(x.at).toLocaleDateString()) : 'Local case'} · ${esc(x.verdict)}${x.platform ? ' · ' + esc(x.platform) : ''}`;
        return `<li>
          <div><b>${Math.round(x.similarity * 100)}%</b> ${badge} ${chainHtml(x)}</div>
          <div class="muted">${src}</div>
          <div>“${esc(x.snippet)}${x.snippet.length >= 140 ? '…' : ''}”</div>
        </li>`;
      }).join('')}</ul>` : ''}
      <div class="sim-packs" aria-labelledby="sim-packs-h">
        <div class="sim-packs-head">
          <label class="sim-packs-toggle" id="sim-packs-h">
            <input type="checkbox" data-sim-pack-toggle ${on ? 'checked' : ''}>
            <span>Community known-scam script packs (optional, off by default)</span>
          </label>
        </div>
        <p class="muted">Clubs and NGOs can share PII-stripped scam patterns as a JSON file without sharing personal data. Nothing is downloaded automatically; packs stay in this browser.</p>
        ${on ? `
          <div class="sim-packs-actions">
            <label class="ghost sm sim-file-label">Import JSON pack<input type="file" accept="application/json,.json" data-sim-pack-import class="sr-only"></label>
            <button type="button" class="ghost sm" data-sim-pack-export>Export local scam scripts (JSON)</button>
          </div>
          ${pendingExport ? `
            <div class="sim-export-preview" data-sim-export-preview>
              <div><b>Review exact export text before saving</b> (${pendingExport.count} script${pendingExport.count === 1 ? '' : 's'})</div>
              <p class="muted" style="margin:4px 0 0">Check that no personal names, numbers, or private details remain in the JSON below.</p>
              <textarea readonly class="sim-export-text" data-sim-export-text aria-label="Exact community pack JSON to export">${esc(pendingExport.json)}</textarea>
              <div class="sim-packs-actions">
                <button type="button" class="ghost sm" data-sim-export-confirm>Download JSON</button>
                <button type="button" class="ghost sm" data-sim-export-cancel>Cancel</button>
              </div>
            </div>
          ` : ''}
          ${packs.length ? `<ul class="list sim-packs-list">${packs.map(pk => {
            const p = pk.provenance || {};
            const link = safeHttpUrl(p.url) ? ` · <a style="color:var(--blue)" href="${esc(p.url)}" target="_blank" rel="noopener">Source ↗</a>` : '';
            return `<li><b>${esc(p.name || 'Community pack')}</b> · ${pk.entries.length} script${pk.entries.length === 1 ? '' : 's'} · ${esc(p.organization || 'Unspecified')} · ${esc(p.license || 'Unspecified')}${p.updatedAt ? ' · ' + esc(String(p.updatedAt).slice(0, 10)) : ''}${link} <button type="button" class="ghost sm" data-sim-pack-remove="${esc(pk.id)}">Remove</button></li>`;
          }).join('')}</ul>` : '<p class="muted" style="margin-top:8px">No community packs imported yet. Import a JSON pack file above, or export your local scam cases as a PII-stripped pack.</p>'}
        ` : ''}
      </div>
    </section>`;
  }

  window.ScamBunkerSimilar.html = html;

  // Delegated handlers for community pack controls inside #panel-claims.
  document.addEventListener('change', async e => {
    const toggle = e.target.closest('[data-sim-pack-toggle]');
    if (toggle) {
      if (!toggle.checked) pendingExport = null;
      setPacksEnabled(toggle.checked);
      if (SB.current) apply(SB.current);
      else document.dispatchEvent(new CustomEvent('sb:similar', { detail: SB.current }));
      SB.toast(toggle.checked ? 'Community script packs enabled' : 'Community script packs turned off');
      return;
    }
    const fileIn = e.target.closest('[data-sim-pack-import]');
    if (fileIn && fileIn.files && fileIn.files[0]) {
      try {
        const text = await fileIn.files[0].text();
        const parsed = JSON.parse(text);
        const res = validatePack(parsed);
        if (!res.ok) { SB.toast(res.error); return; }
        const list = loadPacks().filter(x => x.id !== res.pack.id);
        list.unshift(res.pack);
        if (!savePacks(list)) {
          SB.toast('Browser storage is full — could not save this pack. Remove an older pack or clear history first.');
          return;
        }
        SB.toast(`Imported “${res.pack.provenance.name}” (${res.pack.entries.length} PII-stripped scripts)`);
        if (SB.current) apply(SB.current);
      } catch {
        SB.toast('Could not read that JSON pack file');
      } finally {
        fileIn.value = '';
      }
    }
  });

  document.addEventListener('click', e => {
    const exp = e.target.closest('[data-sim-pack-export]');
    if (exp) {
      const items = [...loadTemplates()];
      if (SB.current) items.unshift(SB.current);
      const pack = exportPack(items, { name: 'Scam Bunker exported scripts', organization: 'Local browser export' });
      if (!pack.entries.length) { SB.toast('No local scam cases to export yet'); return; }
      pendingExport = { json: JSON.stringify(pack, null, 2), count: pack.entries.length };
      document.dispatchEvent(new CustomEvent('sb:similar', { detail: SB.current }));
      return;
    }
    if (e.target.closest('[data-sim-export-confirm]')) {
      if (!pendingExport) return;
      const { json, count } = pendingExport;
      const blob = new Blob([json], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `scam-bunker-scripts-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      pendingExport = null;
      document.dispatchEvent(new CustomEvent('sb:similar', { detail: SB.current }));
      SB.toast(`Exported ${count} PII-stripped scam script${count === 1 ? '' : 's'}`);
      return;
    }
    if (e.target.closest('[data-sim-export-cancel]')) {
      pendingExport = null;
      document.dispatchEvent(new CustomEvent('sb:similar', { detail: SB.current }));
      return;
    }
    const rem = e.target.closest('[data-sim-pack-remove]');
    if (rem) {
      const id = rem.getAttribute('data-sim-pack-remove');
      savePacks(loadPacks().filter(x => x.id !== id));
      SB.toast('Removed community script pack');
      if (SB.current) apply(SB.current);
      return;
    }
    if (e.target.closest('#history-clear')) {
      SB.store.set(STORE_TEMPLATES, []);
      return;
    }
    if (e.target.closest('#history-list .hist')) setTimeout(() => apply(SB.current), 0);
  });

  document.addEventListener('sb:case', e => apply(e.detail));
  document.addEventListener('sb:case-complete', e => apply(e.detail, { persist: true }));
  document.addEventListener('sb:case-open', e => apply(e.detail));
})();
