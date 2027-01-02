// Scam Bunker: plain-language wording for a result (docs/PRODUCT.md, Simple mode). Pure functions, no DOM.
// Shared by the web app (public/simple.js renders it) and the Telegram bot (bots/telegram/), so both say exactly the
// same thing. Loaded after public/i18n.js and public/scam.js, in the browser and in a vm context in Node.
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;

  // All visible words come from public/locales/<lang>.json through public/i18n.js (English is the source of truth).
  const I18N = () => root.ScamBunkerI18n || { t: k => k, tx: (k, f) => f, has: () => false, lang: () => 'en' };
  const t = (k, vars) => I18N().t(k, vars), tx = (k, f, vars) => I18N().tx(k, f, vars), lang = () => I18N().lang();
  const has = (k, l) => I18N().has(k, l);
  const slug = s => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

  // Verdict → tone + sentence (key "verdict.<slug>"). Tone always ships with an icon and words, never colour alone.
  const VERDICTS = Object.fromEntries(Object.entries({
    'Scam': 'danger', 'Likely scam': 'danger', 'Suspicious': 'warn', 'Misleading / manipulated': 'warn', 'Coordinated / inauthentic': 'warn',
    'AI-generated content': 'warn', 'Edited image': 'warn', 'Warning sign': 'warn', 'Likely legitimate': 'none', 'No strong red flags': 'none', 'Insufficient evidence': 'info',
  }).map(([v, tone]) => [v, { tone, key: `verdict.${slug(v)}`, get title() { return t(this.key); } }]));
  // 'none' = no known pattern matched: a neutral tone, never a green "safe" one.
  const toneWord = tone => t(`tone.${tone}`);

  // Rule categories (public/scam.js) → what the scheme is ("scheme.<slug>") and why it matters ("why.<slug>").
  const scheme = cat => cat && has(`scheme.${slug(cat)}`, 'en') ? t(`scheme.${slug(cat)}`) : '';
  const why = cat => cat && has(`why.${slug(cat)}`, 'en') ? t(`why.${slug(cat)}`) : '';

  // Per-rule plain sentences ("plain.<rule-id>"). In English a hit's own `plain` field wins; in other languages a
  // translated sentence for the rule, then for its category, wins over the English `plain`.
  const ALIAS = { 'bn-urgency': 'urgency', 'bn-prize': 'prize', 'bn-prize-fee': 'release-fee', 'bn-otp': 'otp' };
  function plainFor(x) {
    const id = String(x.id || ''), keys = [id, id.replace(/^(bn|i18n)-/, ''), ALIAS[id]].filter(Boolean).map(k => `plain.${k}`);
    const cat = `why.${slug(x.category)}`;
    if (lang() !== 'en') {
      const k = keys.find(k => has(k)); if (k) return t(k);
      if (lang() === 'bn' && x.plainBn) return x.plainBn; // the rule's own sentence is more use than the general one for its category
      if (has(cat)) return t(cat);
    }
    if (x.plain) return x.plain;
    const k = keys.find(k => has(k, 'en')) || (x.category && has(cat, 'en') ? cat : null);
    return k ? t(k) : `${x.label}.`;
  }
  let ctxIds = null;
  const contextIds = () => ctxIds || (ctxIds = new Set((root.DeduceHeuristics?.RULES || []).filter(r => r.context).map(r => r.id)));

  // Link flags (scam.js analyzeUrl) → plain sentences ("link.<name>"). First match wins; order = most telling first.
  const LINK_FLAGS = [
    [/Uses brand name "([^"]+)"/, 'brand'], [/Look-alike spelling of "([^"]+)"/, 'lookalike'], [/One letter away from "([^"]+)"/, 'typo'],
    [/Punycode/, 'punycode'], [/"@" trick/, 'at'], [/Raw IP address/, 'ip'], [/Deep subdomain chain/, 'subdomain'],
    [/High-abuse top-level domain \(([^)]+)\)/, 'tld'], [/shortener/i, 'shortener'], [/Several hyphens/, 'hyphens'],
    [/Credential\/claim keywords/, 'keywords'], [/Not encrypted/, 'http'],
    [/brand name on a free hosting/, 'freeBrand'], [/words on a free hosting/, 'freeWords'], [/Free website-builder/, 'free'], [/Random-looking/, 'random'],
    [/IPFS content/, 'ipfs'], [/Security \/ login words/, 'hostWords'], [/short link named after/, 'shortName'], [/system folders/, 'hacked'],
    [/email address is already/, 'email'], [/Login \/ verification page/, 'loginPath'], [/brand name in the path/, 'brandPath'], [/Many digits/, 'digits'],
    [/Very long site name/, 'long'], [/"([^"]+)\.com" used as the start/, 'brandStart'], [/look-alike combined/, 'brandLogin'], [/Malformed/, 'malformed'],
  ];
  const plainLinkFlag = flag => { for (const [re, k] of LINK_FLAGS) { const m = String(flag || '').match(re); if (m) return t(`link.${k}`, { x: m[1] || '' }); } return flag ? `${flag}.` : ''; };

  const RISK_WORDS = [[70, 'Very high'], [50, 'High'], [25, 'Medium'], [0, 'Low']];
  const riskWord = n => (RISK_WORDS.find(([th]) => (+n || 0) >= th) || RISK_WORDS[3])[1];
  const riskLabel = w => t(`risk.${slug(w)}`);
  const weightWord = w => has(`weight.${w}`, 'en') ? t(`weight.${w}`) : w;
  const RANK = { proof: 0, strong: 1, moderate: 2, info: 3, weak: 4, ok: 5 };
  const short = (s, n = 70) => {
    s = String(s || '').replace(/\s+/g, ' ').trim();
    if (s.length <= n) return s;
    const cut = n - 1;
    // Never slice in the middle of a URL: cut cleanly before it, or keep the URL intact if it starts the quote.
    for (const m of s.matchAll(/https?:\/\/\S+/gi)) {
      const start = m.index, end = start + m[0].length;
      if (start < cut && end > cut) {
        if (start > 0) return s.slice(0, start).trimEnd() + '…';
        return m[0] + (end < s.length ? '…' : '');
      }
    }
    return s.slice(0, cut) + '…';
  };

  // The reassuring headline is only allowed when every reason is ok/info (docs/COMPETITORS.md §4 item 1): even a weak
  // rule match is a warning sign, never "no known pattern".
  const ALARMING = ['proof', 'strong', 'moderate', 'weak'];
  const WARNING_SIGN = { tone: 'warn', title: 'We found a warning sign, but not enough to call it a scam', sub: 'Check it through a channel you trust before you pay, click or reply.', risk: 25 };
  // 'image' or 'video' when a file was checked with no words pasted next to it, so the advice fits what the person gave us.
  const mediaOnly = c => !c || String(c.text || '').trim() || c.url ? '' : c.video ? 'video' : c.forensics ? 'image' : '';
  // Only a link was given (typed, or read from a QR code), so all we could judge is the address, never the page behind it.
  // About one phishing address in five has nothing wrong with it, so a clean one must not read as "low risk".
  const linkOnly = c => !!c && !!(c.url || c.heuristics?.links?.length) && !/[\p{L}\p{N}]/u.test((c.heuristics?.entities?.urls || []).reduce((s, u) => s.replace(u, ' '), String(c.text || '')).replace(/https?:\/\/\S*/gi, ' '));
  // Say exactly what was looked at: public/feeds.js may also have compared the link with public phishing lists.
  const linkChecked = c => {
    const done = (c.feeds?.lists || []).filter(l => l.state === 'ok' || l.state === 'stale').length;
    return c.feeds?.status === 'run' ? t('reason.none.link.running') : done ? t(done === 1 ? 'reason.none.link.list' : 'reason.none.link.lists', { n: done }) : t('reason.none.link');
  };
  function verdictCopy(v, c) {
    if (VERDICTS[v.verdict]?.tone === 'none' && c && plainReasons(c).some(r => ALARMING.includes(r.weight))) {
      const risk = Math.max(+v.risk || 0, WARNING_SIGN.risk), rw = riskWord(risk);
      return { tone: WARNING_SIGN.tone, toneWord: toneWord(WARNING_SIGN.tone), title: t('verdict.warning-sign'), sub: t('sub.warningSign'), risk, riskWord: rw, riskLabel: riskLabel(rw) };
    }
    if (VERDICTS[v.verdict]?.tone === 'none' && linkOnly(c)) return { tone: 'info', toneWord: toneWord('info'), title: t('verdict.link-only'), sub: t('sub.linkOnly'), risk: +v.risk || 0, riskWord: 'Unknown', riskLabel: t('risk.unknown') };
    const base = VERDICTS[v.verdict] || { tone: 'info', title: v.verdict || t('verdict.checked') };
    const sch = scheme(v.category) || scheme(c?.heuristics?.category);
    const sub = {
      danger: (sch ? t('sub.matches', { scheme: sch }) + ' ' : '') + t('sub.danger'),
      warn: v.verdict === 'Suspicious' ? (sch ? t('sub.signsOf', { scheme: sch }) + ' ' : '') + t('sub.suspicious')
        : v.verdict === 'Misleading / manipulated' ? t('sub.misleading')
        : v.verdict === 'Coordinated / inauthentic' ? t('sub.coordinated')
        : v.verdict === 'AI-generated content' ? t('sub.ai')
        : v.verdict === 'Edited image' ? t('sub.edited')
        : v.verdict === 'Warning sign' ? t('sub.warningSign')
        : t('sub.warn'),
      none: t('sub.none'),
      info: v.category === 'Picture could not be read' ? t('sub.unreadable') : t('sub.info'),
    }[base.tone];
    // "Not sure" has no honest risk level: show "Not known" with no bars lit, not a reassuring "Low".
    if (base.tone === 'info') return { tone: base.tone, toneWord: toneWord(base.tone), title: base.title, sub: mediaOnly(c) === 'video' && v.category !== 'Picture could not be read' ? t('sub.video') : sub, risk: +v.risk || 0, riskWord: 'Unknown', riskLabel: t('risk.unknown') };
    // No match is not a measured low risk: most scams worded in a way the rules have not seen match nothing (docs/ROADMAP.md).
    if (base.tone === 'none') return { tone: base.tone, toneWord: toneWord(base.tone), title: base.title, sub, risk: +v.risk || 0, riskWord: 'Unknown', riskLabel: t('risk.unknown') };
    const rw = riskWord(v.risk);
    return { tone: base.tone, toneWord: toneWord(base.tone), title: base.title, sub, risk: +v.risk || 0, riskWord: rw, riskLabel: riskLabel(rw) };
  }

  // Plain reasons, strongest first, each quoting the exact words or detail it is about.
  function plainReasons(c) {
    const out = [], h = c.heuristics || { hits: [], links: [], entities: {}, coordination: [] }, f = c.forensics;
    (c.offenders || []).forEach(o => out.push({ weight: o.cases.some(p => ['Scam', 'Likely scam', 'Suspicious', 'Coordinated / inauthentic'].includes(p.verdict)) ? 'strong' : 'moderate', quote: o.label, text: t(o.cases.length > 1 ? 'reason.offender.other' : 'reason.offender.one', { type: tx(`offender.type.${o.type}`, o.type), n: o.cases.length }), source: 'offenders' }));
    const seen = new Set(), hits = (h.hits || []).slice().sort((a, b) => b.weight - a.weight);
    hits.forEach(x => {
      const key = x.id || x.label; if (seen.has(key)) return; seen.add(key);
      if ((x.context || contextIds().has(x.id)) && hits.length > 2) return; // broad context signals only matter when little else fired
      const w = x.weight >= 20 ? 'strong' : x.weight >= 14 ? 'moderate' : 'weak';
      out.push({ weight: w, quote: short(x.match, 60), text: plainFor(x), source: 'rules', category: x.category });
    });
    (h.links || []).filter(l => l.risk >= 15 && l.flags?.length).forEach(l => out.push({ weight: l.risk >= 35 ? 'strong' : 'moderate', quote: l.host || l.url, text: plainLinkFlag(l.flags[0]), source: 'links' }));
    (h.entities?.wallets || []).forEach(w => out.push({ weight: 'strong', quote: `${w.addr.slice(0, 10)}…`, text: t('reason.wallet', { chain: w.chain }), source: 'wallets' }));
    if ((h.coordination || []).length) out.push({ weight: 'moderate', quote: short(h.coordination[0], 60), text: t('reason.coordination'), source: 'coordination' });
    if (f) {
      if (['confirmed', 'likely'].includes(f.ai?.verdict)) out.push({ weight: f.ai.verdict === 'confirmed' ? 'proof' : 'strong', quote: f.ai.generators?.[0] || '', text: t(f.ai.verdict === 'confirmed' ? 'reason.ai.confirmed' : 'reason.ai.likely'), source: 'image' });
      else if (f.ai?.verdict === 'possible') out.push({ weight: 'weak', quote: '', text: t('reason.ai.possible'), source: 'image' });
      if (f.editors?.length) out.push({ weight: 'moderate', quote: f.editors[0], text: t('reason.edited'), source: 'image' });
      if (f.earliest) out.push({ weight: 'info', quote: String(f.earliest.when).replace('T', ' ').slice(0, 16), text: t('reason.taken'), source: 'image' });
      else if (f.exif && !Object.keys(f.exif).length) out.push({ weight: 'info', quote: '', text: t('reason.stripped'), source: 'image' });
    }
    (c.simpleReasons || []).forEach(r => out.push({ weight: r.weight || 'moderate', quote: r.quote || '', text: r.key ? tx(r.key, r.text, r.vars) : r.text, source: r.source || 'module' }));
    if (!out.length) out.push(linkOnly(c) ? { weight: 'info', quote: '', text: linkChecked(c), source: 'links' } : mediaOnly(c) ? { weight: 'info', quote: '', text: t('reason.none.media'), source: 'rules' } : { weight: 'info', quote: '', text: t('reason.none'), source: 'rules' });
    // One reason per distinct finding: the same sentence about the same quote (e.g. a link flag that also fired as a rule) shows once.
    const uniq = [], keys = new Set();
    // Two rules can share one translated sentence (common in Bangla): show it once, with the strongest quote.
    // A link warning that applies to several destinations keeps every destination (joined in the quote).
    out.sort((a, b) => (RANK[a.weight] ?? 9) - (RANK[b.weight] ?? 9)).forEach(r => {
      const k = r.text; if (!keys.has(k)) { keys.add(k); uniq.push({ ...r }); return; }
      const first = uniq.find(x => x.text === k);
      if (r.source === 'links' && r.quote && first.quote && !first.quote.split(' · ').includes(r.quote)) first.quote += ' · ' + r.quote;
    });
    return uniq.slice(0, 5);
  }

  // What to do now, tailored to the verdict and scheme. Rule hits may carry an `advice` key into DeduceHeuristics.ADVICE;
  // a translation under "advice.<key>" (and "advice.<key>.label") wins in other languages.
  // Links that appear as links, not only as the domain after an @ in an email address. `links` and
  // `entities.urls` are in the same order (scam.js analyzes urls.slice(0, 15)).
  function realLinks(c, h) {
    // Same digit normalisation as the extractor (scam.js BN_DIGITS), so a link written with Bangla digits is found.
    const text = String(c.text || '').replace(/[০-৯]/g, d => String(d.charCodeAt(0) - 0x09E6)), urls = h.entities?.urls || [];
    return (h.links || []).filter((l, i) => {
      const u = urls[i]; if (!u || (c.url && u === c.url)) return true;
      for (let k = text.indexOf(u); k >= 0; k = text.indexOf(u, k + 1)) if (text[k - 1] !== '@') return true;
      return text.indexOf(u) < 0;
    });
  }
  // A module's step: its text and link label in the visitor's language when the module gave keys for them.
  const actOf = a => [a.key ? tx(a.key, a.text, a.vars) : a.text, a.href, a.labelKey ? tx(a.labelKey, a.label, a.vars) : a.label];
  function plainActions(c, v) {
    const h = c.heuristics || { hits: [], links: [], entities: {} }, cat = v.category || h.category || '';
    const where = !c.platform ? t('act.where.app') : /Email|SMS/i.test(c.platform) ? t('act.where.email') : t('act.where.on', { platform: c.platform });
    const acts = [], add = (text, href, label) => { if (!acts.some(a => a.text === text || (href && a.href === href))) acts.push({ text, href, label }); }; // one step per destination
    const ADV = root.DeduceHeuristics?.ADVICE;
    // "Don't tap the link" only for real links. A phone number has none, and the domain of an email address
    // (support@pay-bill.top) is sender evidence, not a link to tap.
    const links = realLinks(c, h), hasLink = !!(c.url || links.length);
    if (['Scam', 'Likely scam', 'Suspicious'].includes(v.verdict)) add(tx('act.noMoney', 'Don’t send money, gift cards or crypto, and never share codes, PINs or passwords.'));
    if (ADV) (h.hits || []).forEach(x => { const a = x.advice && ADV[x.advice]; if (!a) return; if (x.advice === 'dont_click' && !hasLink) return; const k = `advice.${x.advice}`; typeof a === 'string' ? add(tx(k, a)) : add(tx(k, a.text), a.href, a.label && tx(`${k}.label`, a.label)); });
    const scammy = ['Scam', 'Likely scam', 'Suspicious'].includes(v.verdict);
    if (scammy) {
      add(t('act.noMoney'));
      (c.simpleActions || []).filter(a => a.first).forEach(a => add(...actOf(a)));
      // One "don't open the link" step: a rule's own link advice already says it.
      if (hasLink && !(h.hits || []).some(x => x.advice === 'dont_click')) add(t('act.noLink'));
      if (/Phishing|Impersonation/.test(cat)) add(t('act.phishing'));
      if (/Job/.test(cat)) add(t('act.job'));
      if (/Investment|Romance/.test(cat)) add(t('act.investment'));
      if (/Mobile-money/.test(cat)) add(t('act.mfs'));
      if (/Family/.test(cat)) add(t('act.family'));
      if (/Recovery/.test(cat)) add(t('act.recovery'));
      if (/Extortion/.test(cat)) add(t('act.extortion'));
      if (/Tech support/.test(cat)) add(t('act.tech'));
      if (/Giveaway|Advance-fee/.test(cat)) add(t('act.prize'));
      add(t('act.block', { where }));
      add(t('act.paid'), ...(c.reportCountry ? [] : ['https://www.econsumer.gov/', t('act.paid.label')]));
      if (links.some(l => l.risk >= 25)) add(t('act.reportSite'), 'https://safebrowsing.google.com/safebrowsing/report_phish/', t('act.reportSite.label'));
    } else if (v.verdict === 'Misleading / manipulated') {
      add(t('act.misleading.1')); add(t('act.misleading.2')); add(t('act.misleading.3'));
    } else if (v.verdict === 'Coordinated / inauthentic') {
      add(t('act.coordinated.1')); add(t('act.coordinated.2', { where }));
    } else if (['AI-generated content', 'Edited image'].includes(v.verdict)) {
      add(t('act.image.1')); add(t('act.image.2')); add(t('act.image.3'));
    } else if (v.verdict === 'Insufficient evidence') {
      add(t({ image: 'act.insufficient.image', video: 'act.insufficient.video' }[mediaOnly(c)] || 'act.insufficient'));
    } else {
      add(t('act.ok.1'));
      add(t('act.ok.2'));
    }
    (c.simpleActions || []).forEach(a => add(...actOf(a)));
    return acts;
  }

  // One-click ways to check it yourself (they teach the method).
  function selfChecks(c, v) {
    const out = [], h = c.heuristics || { links: [], entities: {} }, f = c.forensics;
    const add = (label, href, how) => { if (/^https?:\/\//i.test(href) && out.length < 8 && !out.some(o => o.href === href)) out.push({ label, href, how }); };
    (f?.reverse || []).slice(0, 3).forEach(r => add(t('check.image', { name: r.name }), r.url, tx(`check.how.${slug(r.name)}`, r.how || '')));
    const BIG = /(^|\.)(facebook|instagram|linkedin|twitter|x|tiktok|youtube|google|whatsapp|telegram|lnkd|bit|t)\.(com|ly|me|in|co)$/i;
    (h.links || []).filter(l => l.host && !BIG.test(l.host)).slice(0, 2).forEach(l => {
      const host = l.host.replace(/^www\./, '');
      add(t('check.whois', { host }), `https://who.is/whois/${encodeURIComponent(host)}`, t('check.whois.how'));
      add(t('check.safe', { host }), `https://transparencyreport.google.com/safe-browsing/search?url=${encodeURIComponent(host)}`, t('check.safe.how'));
    });
    (h.entities?.phones || []).slice(0, 1).forEach(p => add(t('check.phone', { phone: p }), `https://www.google.com/search?q=${encodeURIComponent(`"${p}" scam`)}`, t('check.phone.how')));
    (h.entities?.wallets || []).slice(0, 1).forEach(w => add(t('check.wallet'), w.explorer, t('check.wallet.how')));
    (h.entities?.handles || []).slice(0, 1).forEach(x => add(t('check.handle', { handle: x }), `https://www.google.com/search?q=${encodeURIComponent(`"${x}" scam`)}`, t('check.handle.how')));
    const minWords = root.DeduceHeuristics?.SHORT_INPUT_WORDS || 6, words = root.DeduceHeuristics?.wordCount || (s => String(s).split(/\s+/).filter(Boolean).length);
    const claim = String(c.text || '').replace(/https?:\S+/g, '').replace(/[#@]\w+/g, '').replace(/\s+/g, ' ').trim().split(/(?<=[.!?।])\s/).filter(x => words(x) >= minWords).sort((a, b) => b.length - a.length)[0];
    if (claim && (v.verdict === 'Misleading / manipulated' || !['Scam', 'Likely scam'].includes(v.verdict))) add(t('check.factcheck'), `https://toolbox.google.com/factcheck/explorer/search/${encodeURIComponent(short(claim, 90).replace(/…$/, ''))};hl=${lang()}`, t('check.factcheck.how'));
    return out;
  }

  // "Hidden in this file", in plain words ("hidden.<name>").
  function plainHidden(hidden) {
    const map = [
      [/^GPS location: (.+)$/, 'gps'], [/^Camera serial number: (.+)$/, 'serial'], [/^Camera owner name: (.+)$/, 'owner'],
      [/^(?:Artist field|XMP creator|Copyright): (.+)$/, 'name'], [/^Location in XMP: (.+)$/, 'place'], [/^Device: (.+)$/, 'device'],
      [/AI prompt/, 'prompt'], [/^Original document ID/, 'docid'],
    ];
    return (hidden || []).map(x => { for (const [re, k] of map) { const m = String(x).match(re); if (m) return t(`hidden.${k}`, { x: m[1] || '' }); } return String(x); });
  }

  function summaryText(c, v, url) {
    const vc = verdictCopy(v, c), q = s => t('summary.quote', { quote: s });
    return [t('summary.head', { title: vc.title, risk: lang() === 'en' ? vc.riskLabel.toLowerCase() : vc.riskLabel }), vc.sub, '', t('summary.why'), ...plainReasons(c).map(r => `- ${r.quote ? `${q(r.quote)} ` : ''}${r.text}`), '', t('summary.do'), ...plainActions(c, v).map(a => `- ${a.text}`), '', url ? t('summary.footUrl', { url }) : t('summary.foot')].join('\n');
  }

  // Run fn with the wording in another language (the bot answers each user in theirs), then switch back.
  function withLang(l, fn) { const I = root.ScamBunkerI18n, prev = I && I.lang(); if (I) I.use(l); try { return fn(); } finally { if (I) I.use(prev); } }

  const api = { I18N, t, tx, lang, has, slug, VERDICTS, WARNING_SIGN, toneWord, scheme, why, plainFor, plainLinkFlag, riskWord, riskLabel, weightWord, RANK, short, verdictCopy, plainReasons, plainActions, selfChecks, plainHidden, summaryText, withLang, linkOnly };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.ScamBunkerPlain = api;
})();
