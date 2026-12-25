// Scam Bunker: is a recruiting agency on the government's list? Pure logic, browser and Node (window.ScamBunkerAgency).
// The list (shared/agency-list.js) is a dated copy of https://www.oep.gov.bd/agencies: licence number, name and status.
// No phone numbers, addresses or people. A licence can change any day, so a status is always shown with its date, and
// is not shown at all once the copy is 60 days old. Refresh it with: node scripts/fetch-agencies.js
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;
  const STATUS = { A: 'active', E: 'expired', C: 'cancelled', S: 'suspended', L: 'locked' }, FRESH_DAYS = 60;
  const digits = s => String(s || '').replace(/[০-৯]/g, d => '০১২৩৪৫৬৭৮৯'.indexOf(d));
  const GENERIC = /^(?:ms|m|s|limited|ltd|pvt|private|plc|co|company|the|and|of|bd|bangladesh|overseas|over|seas|international|intl|int|trade|trading|services?|agency|agencies|air|recruiting|recruitment|enterprises?|travels?|tours?|tourism|employment|manpower|global|corporation|corp|associates?|human|resources?|aviation|business)$/;
  const words = s => digits(s).toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f'’.]/g, '').replace(/[^a-z0-9]+/g, ' ').trim().split(' ').filter(Boolean);
  const core = s => words(s).filter(w => !GENERIC.test(w));
  function near1(a, b) { // one slip apart, for words of 5 letters or more
    if (a === b) return true; if (Math.min(a.length, b.length) < 5 || Math.abs(a.length - b.length) > 1) return false;
    let i = 0; while (i < a.length && a[i] === b[i]) i++;
    const x = a.slice(i), y = b.slice(i); return x.slice(1) === y.slice(1) || x.slice(1) === y || x === y.slice(1) || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
  }
  let cache = null, from = null;
  function rows() {
    const L = root.ScamBunkerAgencyList; if (!L) return null; if (from === L) return cache;
    from = L; return cache = L.rows.split('\n').map(r => ({ no: r.slice(0, 4), status: STATUS[r[4]] || '', name: r.slice(5), w: words(r.slice(5)), c: core(r.slice(5)) }));
  }
  const listed = () => (root.ScamBunkerAgencyList || {}).date || '';
  const fresh = (now = Date.now()) => !!listed() && now - Date.parse(listed()) < FRESH_DAYS * 864e5;
  const out = (r, now) => ({ no: 'RL-' + r.no, name: r.name, status: fresh(now) ? r.status : '' });
  const byNumber = (n, now) => { const no = digits(n).replace(/\D/g, '').padStart(4, '0'), r = (rows() || []).find(x => x.no === no); return r ? out(r, now) : null; };

  // A licence number, or part of a name. → { exact: [], similar: [] }
  function search(q, now) {
    const s = digits(q).trim().slice(0, 120), num = /^(?:r\.?\s?l\.?|আরএল|আর এল)?[\s.:#-]{0,4}(\d{1,4})$/i.exec(s), all = rows() || [];
    if (num) { const r = byNumber(num[1], now); return { number: true, exact: r ? [r] : [], similar: [] }; }
    const w = words(s), c = core(s), use = c.length ? c : w; if (!use.length || use.join('').length < 2) return { exact: [], similar: [] };
    const full = w.join(' '), hit = (r, f) => use.every((t, i) => (c.length ? r.c : r.w).some(x => f(x, t, i === use.length - 1)));
    const exact = all.filter(r => hit(r, (x, t, last) => x === t || last && t.length > 2 && x.startsWith(t))), seen = new Set(exact);
    const rank = r => (r.w.join(' ') === full ? 0 : r.c.join(' ') === c.join(' ') ? 1 : r.w.join(' ').startsWith(full) ? 2 : 3);
    exact.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
    const similar = all.filter(r => !seen.has(r) && hit(r, near1) );
    return { exact: exact.map(r => out(r, now)), similar: similar.map(r => out(r, now)) };
  }

  // Licence numbers written in a message: "RL-1234", "R.L. No: 1234", "আরএল ১২৩৪", "Recruiting licence no 1234".
  const NUMBERS = /(?<![A-Za-z])(?:R\.?\s?L\.?|আর\.?\s?এল\.?|[Rr]ecruiting [Ll]icen[cs]e|রিক্রুটিং লাইসেন্স)(?:\s{0,2}(?:[Nn]o|NO|[Nn]umber|নং|নম্বর|নাম্বার))?[\s.:#–-]{0,4}(\d{3,4})(?!\d)/g;
  const COMPANY = /\b((?:[A-Z][\w&'’.-]{0,24}[ \t]+){1,4}(?:Overseas|International|Recruit(?:ing|ment)|Manpower|Travels?|Trad(?:e|ing)|Agency|Associates?|Employment|Enterprises?|Consultan(?:cy|ts?)))\b/g;
  const LABEL = /^(?:Government|Govt|Approved|Licensed|The|Our|Contact|Call|Visit|Dear|From|By|For|Bangladesh|Best|Top|Trusted|Apply|Job|Jobs|New|Foreign)$/i;
  // → [{ no, state, name, status, said }]. missing: not on the list. other: the message uses another agency's name.
  // inactive: on the list but not active on its date. same: the name matches. listed: no name to compare.
  function inText(text, now) {
    const t = digits(text).slice(0, 60000), res = []; if (!rows()) return res;
    const all = new Set(words(t)), said = [...t.matchAll(COMPANY)].map(m => m[1].trim().split(/\s+/).filter((w, i, a) => !(i === 0 && a.length > 2 && LABEL.test(w))).join(' ')).filter(n => core(n).some(w => !LABEL.test(w))).slice(0, 20);
    for (const no of [...new Set([...t.matchAll(NUMBERS)].map(m => m[1].padStart(4, '0')))].slice(0, 3)) {
      const r = byNumber(no, now); if (!r) { res.push({ no: 'RL-' + no, state: 'missing', name: '', status: '', said: '' }); continue; }
      const c = core(r.name), need = c.length ? c : words(r.name), same = need.every(w => all.has(w) || [...all].some(x => near1(x, w)));
      const other = !same && said.find(n => !core(n).some(w => need.some(x => near1(x, w)))) || '';
      res.push({ ...r, state: r.status && r.status !== 'active' ? 'inactive' : other ? 'other' : same ? 'same' : 'listed', said: other });
    }
    return res;
  }

  // The government page as HTML → rows for the list file. Used by scripts/fetch-agencies.js.
  function parse(html) {
    const code = Object.fromEntries(Object.entries({ Active: 'A', Renewed: 'A', Expired: 'E', Cancelled: 'C', Suspended: 'S', 'Server Locked': 'L' })), out = [];
    const clean = s => s.replace(/<[^>]{0,300}>/g, ' ').replace(/&amp;/g, '&').replace(/&#0?39;|&#x27;/gi, "'").replace(/&quot;/g, '"').replace(/&[a-z#0-9]{1,8};/gi, ' ').replace(/[\u0000-\u001f<>]/g, ' ').replace(/\s+/g, ' ').trim();
    for (const tr of String(html).split(/<tr\b/i).slice(1)) {
      const td = tr.split(/<td\b[^>]{0,300}>/i).slice(1).map(x => clean(x.split(/<\/td>/i)[0])), i = td.findIndex(x => /^RL-?\d{1,4}$/i.test(x)); if (i < 0 || !td[i + 1]) continue;
      out.push(td[i].replace(/\D/g, '').padStart(4, '0') + (code[td.slice(i + 2).find(x => x in code)] || '-') + td[i + 1].slice(0, 120));
    }
    return [...new Map(out.map(r => [r.slice(0, 4), r])).values()].sort();
  }
  const api = { STATUS, FRESH_DAYS, rows, listed, fresh, byNumber, search, inText, parse };
  root.ScamBunkerAgency = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
