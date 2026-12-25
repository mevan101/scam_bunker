// Scam Bunker: who really sent an email, in one plain answer. Pure logic, browser and Node (window.ScamBunkerSender).
// It joins the email's own signature (checked with the domain's key), what the receiving mail service wrote, and what the
// sender's domain has published. Strengths are honest: only a valid signature proves which domain an email came through.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;
  const lc = s => String(s || '').toLowerCase().replace(/\.$/, '');
  // Letters that look alike on a screen are folded to one, so "examp1e" and "exarnple" meet "example".
  const FOLD = { а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', х: 'x', у: 'y', і: 'i', ј: 'j', ѕ: 's', ԁ: 'd', ո: 'n', α: 'a', ο: 'o', ν: 'v', ι: 'i', ρ: 'p', ı: 'i', 0: 'o', 1: 'l', 5: 's' };
  const fold = s => [...lc(s).normalize('NFKD').replace(/[\u0300-\u036f]/g, '')].map(c => FOLD[c] || c).join('').replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/i/g, 'l');
  // Edit distance with swaps. One slip only: two would join real names such as manchester and winchester.
  function near(a, b) {
    if (Math.abs(a.length - b.length) > 2) return 3; let p2 = [], p = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) { const q = [i]; for (let j = 1; j <= b.length; j++) { q[j] = Math.min(p[j] + 1, q[j - 1] + 1, p[j - 1] + (a[i - 1] !== b[j - 1])); if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) q[j] = Math.min(q[j], p2[j - 2] + 1); } p2 = p; p = q; }
    return p[b.length];
  }
  const NUMBERED = /\d/g;
  // Is `domain` made to look like `real`? → '' | 'letters' (letters that look the same) | 'close' (one letter apart, which honest names can be too) | 'ending' (same name, other ending) | 'added' (the name with a word added)
  function lookalike(domain, real) {
    const a = lc(domain), b = lc(real); if (!a || !b || a === b || a.length > 100 || b.length > 100) return '';
    const C = root.ScamBunkerContact, cut = d => { const r = C ? C.regDomain(d) : d.split('.').slice(-2).join('.'); return [r.split('.')[0], r.split('.').slice(1).join('.')]; };
    const [an, ae] = cut(a), [bn, be] = cut(b); if (an === bn) return ae === be ? '' : 'ending';
    if (bn.length < 4) return '';
    if (fold(an) === fold(bn)) return 'letters';
    const onlyNumbers = an.replace(NUMBERED, '') === bn.replace(NUMBERED, '') && an.length === bn.length; // branch1 and branch2 are not a trick
    if (!onlyNumbers && bn.length >= 6 && near(fold(an), fold(bn)) <= 1) return 'close';
    return bn.length >= 6 && new RegExp(`(?:^|-)${bn.replace(/[^\p{L}\p{N}-]/gu, '')}(?:-|$)`, 'u').test(an) ? 'added' : '';
  }
  // "v=DMARC1; p=reject" → reject | quarantine | none | '' (nothing published)
  const policy = txt => { const m = /^\s*v\s*=\s*DMARC1\b[\s\S]*?;\s*p\s*=\s*(none|quarantine|reject)\b/i.exec(String(txt || '')); return m ? m[1].toLowerCase() : ''; };

  // Input: { domain, free, froms, dkim: pass|other|fail|nokey|unsupported|none|error, dmarc: what the receiving service wrote,
  //          policy, mail: false when the domain cannot receive email, real: domains the letter itself names }
  // → { state: confirmed | free | forged | doubt | unknown, why: [ids], alike: { real, how } | null }
  function judge(x) {
    const why = [], alike = (x.real || []).map(real => ({ real, how: lookalike(x.domain, real) })).find(r => r.how) || null;
    if ((x.froms || 1) > 1) why.push('twoFrom');
    if (alike) why.push('alike');
    const signed = x.dkim === 'pass';
    if (x.mail === false) why.push('noMail');
    if (!signed) {
      if (x.dmarc === 'fail') why.push('serviceFail');
      if (['reject', 'quarantine'].includes(x.policy) && ['none', 'other', 'fail'].includes(x.dkim)) why.push('strict');
      if (x.policy === '' && x.dkim !== 'error') why.push('open');
    }
    // A copied or forwarded email loses its signature, so a missing one is a doubt; two From lines or a failed check by the service is more.
    const state = why.includes('twoFrom') || why.includes('serviceFail') && !signed ? 'forged' : alike ? 'doubt' : signed ? (x.free ? 'free' : 'confirmed') : why.includes('noMail') || why.includes('strict') ? 'doubt' : 'unknown';
    return { state, why, alike };
  }
  const api = { lookalike, fold, policy, judge };
  root.ScamBunkerSender = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
