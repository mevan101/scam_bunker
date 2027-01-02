// Scam Bunker: how links are shown in the Investigator report. Duplicates (the same link in the text and the URL field)
// collapse to one, punycode hosts are decoded so the lookalike letters are visible, the `xn--` prefix does not count as
// "several hyphens", and a failed page fetch explains the real reason for that host. Display layer only: the detection
// rules stay in public/scam.js. Pure functions, unit-tested in node (test/link-view.test.js).
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;

  // RFC 3492 punycode decoding of one label (no dependencies; browsers keep xn-- in URL.hostname).
  function decodeLabel(label) {
    if (!/^xn--/i.test(label)) return label;
    const input = label.slice(4).toLowerCase(), base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    const adapt = (delta, n, first) => { delta = first ? Math.floor(delta / damp) : delta >> 1; delta += Math.floor(delta / n); let k = 0; while (delta > 455) { delta = Math.floor(delta / 35); k += base; } return k + Math.floor(36 * delta / (delta + skew)); };
    const d = input.lastIndexOf('-'), out = d > 0 ? [...input.slice(0, d)].map(ch => ch.codePointAt(0)) : [];
    let n = 128, bias = 72, i = 0;
    for (let p = d > 0 ? d + 1 : 0; p < input.length;) {
      const old = i;
      for (let w = 1, k = base; ; k += base) {
        if (p >= input.length) return label;
        const c = input.charCodeAt(p++), digit = c - 48 < 10 ? c - 22 : c - 97 < 26 ? c - 97 : base;
        if (digit >= base) return label;
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      bias = adapt(i - old, out.length + 1, old === 0);
      n += Math.floor(i / (out.length + 1)); i %= out.length + 1;
      out.splice(i++, 0, n);
    }
    try { return String.fromCodePoint(...out); } catch { return label; }
  }
  const decodeHost = host => String(host || '').split('.').map(decodeLabel).join('.');
  // Non-ASCII letters in a decoded host, with code points: what makes it a lookalike.
  const lookalikes = host => [...new Set([...decodeHost(host)].filter(ch => ch.codePointAt(0) > 127))].map(ch => `${ch} (U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')})`);

  const HYPHENS = /^Several hyphens/;
  const hyphensWithoutPunycode = host => (String(host || '').replace(/(^|\.)xn--/gi, '$1').match(/-/g) || []).length;

  function normUrl(u) {
    const s = String(u || '').trim().replace(/[)\].,;:!?'"»]+$/, '');
    try { const x = new URL(/^[a-z][\w+.-]*:\/\//i.test(s) ? s : 'http://' + s); return (x.hostname.replace(/^www\./, '') + x.pathname.replace(/\/+$/, '') + x.search).toLowerCase(); } catch { return s.toLowerCase().replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/\/+$/, ''); }
  }
  const normHost = h => String(h || '').toLowerCase().replace(/^www\./, '');

  // Returns a copy of the heuristics with display fixes; the input is not changed.
  function refine(h) {
    if (!h || !Array.isArray(h.links)) return h;
    const seen = new Map();
    for (const l of h.links) {
      const k = normUrl(l.url);
      if (seen.has(k)) { const a = seen.get(k); if ((l.risk || 0) > (a.risk || 0)) seen.set(k, l); continue; }
      seen.set(k, l);
    }
    const links = [...seen.values()].map(l => {
      const x = { ...l, flags: [...(l.flags || [])] };
      if (/(^|\.)xn--/i.test(x.host || '')) {
        x.decodedHost = decodeHost(x.host); x.lookalikes = lookalikes(x.host);
        if (x.flags.some(f => HYPHENS.test(f)) && hyphensWithoutPunycode(x.host) < 2) { x.flags = x.flags.filter(f => !HYPHENS.test(f)); x.risk = Math.max(0, (x.risk || 0) - 10); }
      }
      return x;
    });
    return { ...h, links };
  }
  // One entry per domain (for "Check the domain age of …").
  const uniqueHosts = links => [...new Map((links || []).filter(l => l.host).map(l => [normHost(l.host), l])).values()];

  const SHORTENERS = /(^|\.)(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|cutt\.ly|rb\.gy|buff\.ly|tiny\.cc|shorturl\.at|rebrand\.ly|s\.id)$/i;
  const SOCIAL = [[/(^|\.)(facebook\.com|fb\.com|fb\.me|fb\.watch)$/i, 'Facebook'], [/(^|\.)(instagram\.com|instagr\.am)$/i, 'Instagram'], [/(^|\.)(linkedin\.com|lnkd\.in)$/i, 'LinkedIn'], [/(^|\.)(x\.com|twitter\.com)$/i, 'X'], [/(^|\.)tiktok\.com$/i, 'TikTok']];
  function fetchFailHint(url) {
    let host = ''; try { host = new URL(/^[a-z]+:\/\//i.test(url) ? url : 'http://' + url).hostname.toLowerCase(); } catch { /* not a URL */ }
    if (SHORTENERS.test(host)) return `${host} is a link shortener that hides the real address. Ask the shortener for a preview of where it goes (for example add “+” to a bit.ly link or use preview.tinyurl.com) without opening it.`;
    const s = SOCIAL.find(([re]) => re.test(host));
    if (s) return `${s[1]} blocks anonymous fetches, so paste the post text instead.`;
    return 'The site may be down, slow, or refusing automated requests. Paste the text from the page instead.';
  }

  const api = { decodeLabel, decodeHost, lookalikes, refine, uniqueHosts, normUrl, fetchFailHint };
  root.ScamBunkerLinkView = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
