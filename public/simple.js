// Scam Bunker — Simple mode shell (docs/PRODUCT.md).
// One smart input → one plain answer → what to do → how to check it yourself.
// Adds to window.ScamBunker: mode(), setMode(), registerIntake(), addReasons(), addActions().
// Pure helpers (plain-language copy) are exported as window.ScamBunkerSimple for tests and other modules.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;

  // =====================================================================================
  // 1. Plain-language copy (pure functions, no DOM)
  // =====================================================================================

  // All visible words come from public/locales/<lang>.json through public/i18n.js (English is the source of truth).
  const I18N = () => root.ScamBunkerI18n || { t: k => k, tx: (k, f) => f, has: () => false, lang: () => 'en' };
  const t = (k, vars) => I18N().t(k, vars), tx = (k, f, vars) => I18N().tx(k, f, vars), lang = () => I18N().lang();
  const has = (k, l) => I18N().has(k, l);
  const slug = s => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

  // Verdict → tone + sentence (key "verdict.<slug>"). Tone always ships with an icon and words, never colour alone.
  const VERDICTS = Object.fromEntries(Object.entries({
    'Scam': 'danger', 'Likely scam': 'danger', 'Suspicious': 'warn', 'Misleading / manipulated': 'warn', 'Coordinated / inauthentic': 'warn',
    'AI-generated content': 'warn', 'Edited image': 'warn', 'Likely legitimate': 'none', 'No strong red flags': 'none', 'Insufficient evidence': 'info',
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
    if (lang() !== 'en') { const k = keys.find(k => has(k)) || (has(cat) ? cat : null); if (k) return t(k); }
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
  ];
  const plainLinkFlag = flag => { for (const [re, k] of LINK_FLAGS) { const m = String(flag || '').match(re); if (m) return t(`link.${k}`, { x: m[1] || '' }); } return flag ? `${flag}.` : ''; };

  const RISK_WORDS = [[70, 'Very high'], [50, 'High'], [25, 'Medium'], [0, 'Low']];
  const riskWord = n => (RISK_WORDS.find(([th]) => (+n || 0) >= th) || RISK_WORDS[3])[1];
  const riskLabel = w => t(`risk.${slug(w)}`);
  const weightWord = w => has(`weight.${w}`, 'en') ? t(`weight.${w}`) : w;
  const RANK = { proof: 0, strong: 1, moderate: 2, info: 3, weak: 4, ok: 5 };
  const short = (s, n = 70) => { s = String(s || '').replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

  // The reassuring headline is only allowed when every reason is ok/info (docs/COMPETITORS.md §4 item 1).
  const ALARMING = ['proof', 'strong', 'moderate'];
  const WARNING_SIGN = { tone: 'warn', title: 'We found a warning sign, but not enough to call it a scam', sub: 'Check it through a channel you trust before you pay, click or reply.', risk: 25 };
  function verdictCopy(v, c) {
    if (VERDICTS[v.verdict]?.tone === 'none' && c && plainReasons(c).some(r => ALARMING.includes(r.weight))) {
      const risk = Math.max(+v.risk || 0, WARNING_SIGN.risk), rw = riskWord(risk);
      return { tone: WARNING_SIGN.tone, toneWord: toneWord(WARNING_SIGN.tone), title: t('verdict.warning-sign'), sub: t('sub.warningSign'), risk, riskWord: rw, riskLabel: riskLabel(rw) };
    }
    const base = VERDICTS[v.verdict] || { tone: 'info', title: v.verdict || t('verdict.checked') };
    const sch = scheme(v.category) || scheme(c?.heuristics?.category);
    const sub = {
      danger: (sch ? t('sub.matches', { scheme: sch }) + ' ' : '') + t('sub.danger'),
      warn: v.verdict === 'Suspicious' ? (sch ? t('sub.signsOf', { scheme: sch }) + ' ' : '') + t('sub.suspicious')
        : v.verdict === 'Misleading / manipulated' ? t('sub.misleading')
        : v.verdict === 'Coordinated / inauthentic' ? t('sub.coordinated')
        : v.verdict === 'AI-generated content' ? t('sub.ai')
        : v.verdict === 'Edited image' ? t('sub.edited')
        : t('sub.warn'),
      none: t('sub.none'),
      info: t('sub.info'),
    }[base.tone];
    const rw = riskWord(v.risk);
    return { tone: base.tone, toneWord: toneWord(base.tone), title: base.title, sub, risk: +v.risk || 0, riskWord: rw, riskLabel: riskLabel(rw) };
  }

  // Plain reasons, strongest first, each quoting the exact words or detail it is about.
  function plainReasons(c) {
    const out = [], h = c.heuristics || { hits: [], links: [], entities: {}, coordination: [] }, f = c.forensics;
    (c.offenders || []).forEach(o => out.push({ weight: 'strong', quote: o.label, text: t(o.cases.length > 1 ? 'reason.offender.other' : 'reason.offender.one', { type: tx(`offender.type.${o.type}`, o.type), n: o.cases.length }), source: 'offenders' }));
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
    if (!out.length) out.push({ weight: 'ok', quote: '', text: t('reason.none'), source: 'rules' });
    // One reason per distinct finding: the same sentence about the same quote (e.g. a link flag that also fired as a rule) shows once.
    const uniq = [], keys = new Set();
    out.sort((a, b) => (RANK[a.weight] ?? 9) - (RANK[b.weight] ?? 9)).forEach(r => { const k = `${r.text}|${r.quote}`; if (!keys.has(k)) { keys.add(k); uniq.push(r); } });
    return uniq.slice(0, 5);
  }

  // What to do now, tailored to the verdict and scheme. Rule hits may carry an `advice` key into DeduceHeuristics.ADVICE;
  // a translation under "advice.<key>" (and "advice.<key>.label") wins in other languages.
  function plainActions(c, v) {
    const h = c.heuristics || { hits: [], links: [], entities: {} }, cat = v.category || h.category || '';
    const where = !c.platform ? t('act.where.app') : /Email|SMS/i.test(c.platform) ? t('act.where.email') : t('act.where.on', { platform: c.platform });
    const acts = [], add = (text, href, label) => { if (!acts.some(a => a.text === text || (href && a.href === href))) acts.push({ text, href, label }); }; // one step per destination
    const ADV = root.DeduceHeuristics?.ADVICE;
    if (['Scam', 'Likely scam', 'Suspicious'].includes(v.verdict)) add(tx('act.noMoney', 'Don’t send money, gift cards or crypto, and never share codes, PINs or passwords.'));
    if (ADV) (h.hits || []).forEach(x => { const a = x.advice && ADV[x.advice]; if (!a) return; const k = `advice.${x.advice}`; typeof a === 'string' ? add(tx(k, a)) : add(tx(k, a.text), a.href, a.label && tx(`${k}.label`, a.label)); });
    const scammy = ['Scam', 'Likely scam', 'Suspicious'].includes(v.verdict);
    if (scammy) {
      add(t('act.noMoney'));
      (c.simpleActions || []).filter(a => a.first).forEach(a => add(a.key ? tx(a.key, a.text, a.vars) : a.text, a.href, a.label));
      if ((h.links || []).length) add(t('act.noLink'));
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
      if ((h.links || []).some(l => l.risk >= 25)) add(t('act.reportSite'), 'https://safebrowsing.google.com/safebrowsing/report_phish/', t('act.reportSite.label'));
    } else if (v.verdict === 'Misleading / manipulated') {
      add(t('act.misleading.1')); add(t('act.misleading.2')); add(t('act.misleading.3'));
    } else if (v.verdict === 'Coordinated / inauthentic') {
      add(t('act.coordinated.1')); add(t('act.coordinated.2', { where }));
    } else if (['AI-generated content', 'Edited image'].includes(v.verdict)) {
      add(t('act.image.1')); add(t('act.image.2')); add(t('act.image.3'));
    } else if (v.verdict === 'Insufficient evidence') {
      add(t('act.insufficient'));
    } else {
      add(t('act.ok.1'));
      add(t('act.ok.2'));
    }
    (c.simpleActions || []).forEach(a => add(a.key ? tx(a.key, a.text, a.vars) : a.text, a.href, a.label));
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

  // Built-in intake adapters. Others (OCR, QR, email headers, phone) register through ScamBunker.registerIntake;
  // their label is translated when the locale has "intake.<id>".
  const isVideoFile = f => !!f && (/^video\//.test(f.type) || /\.(mp4|m4v|mov|webm|mkv)$/i.test(f.name || ''));
  const isImageFile = f => !!f && (/^image\//.test(f.type) || /\.(heic|heif|avif|webp|jpe?g|png|gif)$/i.test(f.name || ''));
  const URL_ONLY = /^(https?:\/\/\S+|(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?)$/i;
  const BUILTIN_INTAKES = [
    { id: 'video', label: 'Video', detect: i => isVideoFile(i.file) ? 1 : 0, async extract(i) { return { text: i.text || '', attachments: [i.file], notes: [t('intake.video.note')] }; } },
    { id: 'image', label: 'Photo or screenshot', detect: i => isImageFile(i.file) ? 0.9 : 0, async extract(i) { return { text: i.text || '', attachments: [i.file] }; } },
    { id: 'url', label: 'Link', detect: i => !i.file && URL_ONLY.test(String(i.text || '').trim()) ? 0.95 : 0, async extract(i) { const s = String(i.text).trim(); return { text: '', url: /^https?:/i.test(s) ? s : 'https://' + s }; } },
    { id: 'text', label: 'Message or post', detect: i => !i.file && String(i.text || '').trim() ? 0.6 : 0, async extract(i) { return { text: String(i.text || '').trim() }; } },
  ];
  const intakeLabel = a => { const l = tx(`intake.${a.id}`, a.label || a.id); return lang() === 'en' ? l.toLowerCase() : l; };
  function pickIntake(list, input) {
    let best = null, score = 0;
    for (const a of list) { let s = 0; try { s = +a.detect(input) || 0; } catch { } if (s > score) { best = a; score = s; } }
    return score > 0.5 ? best : null;
  }

  root.ScamBunkerSimple = { VERDICTS, WARNING_SIGN, slug, plainFor, riskWord, plainLinkFlag, verdictCopy, plainReasons, plainActions, selfChecks, plainHidden, summaryText, pickIntake, intakeLabel, BUILTIN_INTAKES };
  if (typeof document === 'undefined' || !root.ScamBunker) return; // tests / no app

  // =====================================================================================
  // 2. Shell (DOM)
  // =====================================================================================
  const SB = root.ScamBunker, esc = SB.esc, $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
  const html = document.documentElement;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');

  // ---------- Mode ----------
  const MODES = ['simple', 'investigator'];
  const readMode = () => { try { const m = localStorage.getItem('scambunker.mode'); return MODES.includes(m) ? m : 'simple'; } catch { return 'simple'; } };
  let mode = html.dataset.mode = MODES.includes(html.dataset.mode) ? html.dataset.mode : readMode();
  function setMode(m, { silent } = {}) {
    if (!MODES.includes(m)) return;
    const changed = m !== mode; mode = html.dataset.mode = m;
    try { localStorage.setItem('scambunker.mode', m); } catch { }
    $$('[data-mode-set]').forEach(b => b.setAttribute('aria-pressed', b.dataset.modeSet === m));
    if (m === 'simple' && SB.current) render(SB.current);
    if (changed && !silent) document.dispatchEvent(new CustomEvent('sb:mode', { detail: { mode: m } }));
  }
  $$('[data-mode-set]').forEach(b => b.addEventListener('click', () => setMode(b.dataset.modeSet)));
  setMode(mode, { silent: true });

  // ---------- Tour + guide ----------
  $('#btn-tour')?.addEventListener('click', () => document.dispatchEvent(new CustomEvent('sb:tour', { detail: { mode } })));
  // The guide page ships separately (public/guide.html); hide the link until it exists.
  const guide = $('a.top-link[href="guide.html"]');
  if (guide) fetch('guide.html', { method: 'HEAD', cache: 'no-store' }).then(r => { if (!r.ok) guide.hidden = true; }).catch(() => { guide.hidden = true; });

  // ---------- Intake ----------
  const intakes = [...BUILTIN_INTAKES];
  function registerIntake(a) {
    if (!a || !a.id || typeof a.detect !== 'function' || typeof a.extract !== 'function') throw new Error('registerIntake needs { id, label, detect(input), extract(input) }');
    const i = intakes.findIndex(x => x.id === a.id); if (i >= 0) intakes.splice(i, 1);
    intakes.unshift(a); // newest first: a specialised adapter wins ties against the built-ins
  }

  const form = $('#s-form'), ta = $('#s-text'), fileIn = $('#s-fileinput'), go = $('#s-go'), status = $('#s-status'), result = $('#s-result');
  let file = null, pendingIntake = null, runId = 0, awaiting = 0;

  function setFile(f) {
    file = f || null;
    const box = $('#s-file'); box.hidden = !file;
    if (file) {
      const thumb = $('#s-thumb');
      if (isImageFile(file)) { thumb.src = URL.createObjectURL(file); thumb.hidden = false; } else thumb.hidden = true;
      $('#s-file-name').textContent = t('file.meta', { name: file.name || t('file.pasted'), kb: Math.max(1, Math.round(file.size / 1024)) });
    } else fileIn.value = '';
  }
  fileIn.addEventListener('change', () => fileIn.files[0] && setFile(fileIn.files[0]));
  $('#s-file-remove').addEventListener('click', () => { setFile(null); ta.focus(); });
  ['dragenter', 'dragover'].forEach(e => form.addEventListener(e, ev => { ev.preventDefault(); form.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(e => form.addEventListener(e, ev => { ev.preventDefault(); form.classList.remove('over'); }));
  form.addEventListener('drop', ev => { const f = ev.dataTransfer?.files?.[0]; if (f) setFile(f); });
  // Pasting an image anywhere in Simple mode attaches it (app.js handles paste for Investigator mode).
  document.addEventListener('paste', e => { if (mode !== 'simple') return; const it = [...(e.clipboardData?.items || [])].find(i => i.kind === 'file'); if (it) { e.stopImmediatePropagation(); setFile(it.getAsFile()); } }, true);
  ta.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); e.stopPropagation(); form.requestSubmit(); } });

  // Hand the material to the investigator intake (app.js) and run the normal engines.
  function feedApp({ text, url, file: f }) {
    $('#text').value = text || ''; $('#url').value = url || ''; $('#platform').value = '';
    const fi = $('#file');
    if (f) { const dt = new DataTransfer(); dt.items.add(f); fi.files = dt.files; fi.dispatchEvent(new Event('change', { bubbles: true })); }
    else $('#clear-img').click();
  }
  function startChecking(label) {
    awaiting = ++runId; html.dataset.simpleState = 'checking';
    status.textContent = label || t('status.checking'); go.disabled = true; go.textContent = t('status.checking');
  }
  function stopChecking() { go.disabled = false; go.textContent = t('home.go'); status.textContent = ''; delete html.dataset.simpleState; }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const input = { text: ta.value, file };
    if (!input.text.trim() && !input.file) { showError(t('error.empty')); ta.focus(); return; }
    const adapter = pickIntake(intakes, input);
    if (!adapter) { showError(t('error.unsupported')); return; }
    startChecking(t('status.checkingAs', { what: intakeLabel(adapter) }));
    let out = {};
    try { out = (await adapter.extract(input)) || {}; }
    catch (err) { console.error(err); out = { notes: [t('intake.failed', { what: intakeLabel(adapter) })] }; }
    const text = [out.text !== undefined ? out.text : input.text].concat(out.text !== undefined && input.text.trim() && !String(out.text).includes(input.text.trim()) && adapter.id !== 'url' ? [input.text] : []).filter(Boolean).join('\n\n').trim();
    const att = (out.attachments || []).find(x => x && typeof x === 'object' && 'size' in x) || (out.attachments ? null : input.file);
    pendingIntake = { adapter: adapter.id, label: adapter.label || adapter.id, notes: out.notes || [], attachments: out.attachments || [] };
    if (!text && !out.url && !att) { stopChecking(); showError(t('error.nothing')); return; }
    feedApp({ text, url: out.url || '', file: att });
    $('#go').click();
  });

  // Example chips reuse app.js samples ([data-sample]); clear any attached file first, then mirror the text.
  document.addEventListener('click', e => {
    const chip = e.target.closest('#simple [data-sample]'); if (!chip) return;
    setFile(null); $('#clear-img').click(); pendingIntake = { adapter: 'example', label: 'Example', notes: [] };
    startChecking(t('status.example'));
  }, true);
  $$('#simple [data-sample]').forEach(b => b.addEventListener('click', () => { ta.value = $('#text').value; }));

  // If the run ends without a case (an error was toasted), never leave a spinner.
  new MutationObserver(() => { if (!$('#go').disabled) I18N().apply?.($('#go')); if (!$('#go').disabled && html.dataset.simpleState === 'checking') { stopChecking(); if (awaiting) showError(t('error.failed')); } }).observe($('#go'), { attributes: true, attributeFilter: ['disabled'] });

  document.addEventListener('sb:case', e => {
    const c = e.detail; if (!c) return;
    if (pendingIntake) { c.intake = pendingIntake; pendingIntake = null; }
    awaiting = 0; stopChecking(); render(c, { reveal: mode === 'simple' });
  });
  document.addEventListener('sb:case-complete', e => { if (e.detail === SB.current) render(e.detail); });
  document.addEventListener('sb:handoff', e => { if (e.detail?.case === SB.current) render(SB.current); });

  let lastError = null;
  function showError(msg) {
    lastError = Object.keys(I18N().dicts?.en || {}).find(k => k.startsWith('error.') && t(k) === msg) || null;
    result.hidden = false;
    result.innerHTML = `<div class="s-card s-error" role="alert"><h2 class="s-err-h">${esc(msg)}</h2></div>`;
  }

  // ---------- Module contracts ----------
  function addReasons(c, list) { if (!c) return; c.simpleReasons = [...(c.simpleReasons || []), ...(list || []).filter(r => r && r.text)]; if (c === SB.current) render(c); }
  function addActions(c, list) { if (!c) return; c.simpleActions = [...(c.simpleActions || []), ...(list || []).filter(a => a && a.text && (!a.href || /^https?:\/\//i.test(a.href)))]; if (c === SB.current) render(c); }

  // ---------- Render ----------
  const ICON = {
    danger: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8.3 2.5h7.4l5.3 5.3v7.4l-5.3 5.3H8.3L3 15.2V7.8z"/><path d="M12 7.5v5.5M12 16.4v.1"/></svg>',
    warn: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.2 22 20.5H2z"/><path d="M12 9.5v5M12 17.6v.1"/></svg>',
    none: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M8 12h8"/></svg>',
    info: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M12 11v6M12 7.6v.1"/></svg>',
    ext: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M6 3.5H3.5v9h9V10M9 3h4v4M13 3 7.5 8.5"/></svg>',
    eye: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  };
  const BAR_N = { 'Low': 1, 'Medium': 2, 'High': 3, 'Very high': 4 };

  function render(c, { reveal } = {}) {
    if (!c) return;
    const v = c.final || c.local; if (!v) return;
    const vc = verdictCopy(v, c), reasons = plainReasons(c), acts = plainActions(c, v), checks = selfChecks(c, v), hidden = plainHidden(v.hidden_info || c.forensics?.hidden);
    const srv = SB.server(), agents = esc(srv.ai ? t('foot.agents', { provider: srv.provider || 'on' }) : t('foot.askClaude'));
    const intakeNote = c.intake && c.intake.adapter !== 'example' ? [esc(t('foot.checkedAs', { what: intakeLabel({ id: c.intake.adapter, label: c.intake.label }) })), ...(c.intake.notes || []).map(esc)].join(' ') : '';
    const n = BAR_N[vc.riskWord];
    result.hidden = false;
    result.innerHTML = `
      <article class="s-card s-verdict tone-${vc.tone}" data-tour="verdict" aria-labelledby="s-verdict-h">
        <div class="s-v-top"><span class="s-v-icon">${ICON[vc.tone]}</span><span class="s-v-word">${esc(vc.toneWord)}</span></div>
        <h2 id="s-verdict-h" tabindex="-1">${esc(vc.title)}</h2>
        <p class="s-v-sub">${esc(vc.sub)}</p>
        <div class="s-risk" title="${esc(t('result.riskTitle', { n: vc.risk }))}">
          <span class="s-risk-label">${esc(t('result.risk'))}</span>
          <span class="s-risk-bars" aria-hidden="true">${[1, 2, 3, 4].map(i => `<i class="${i <= n ? 'on' : ''}"></i>`).join('')}</span>
          <b class="s-risk-word">${esc(vc.riskLabel)}</b>
        </div>
      </article>

      <section class="s-card s-sec" data-tour="reasons" aria-labelledby="s-why-h">
        <h3 id="s-why-h">${esc(t('result.why'))}</h3>
        <ol class="s-reasons">${reasons.map(r => `<li class="w-${esc(r.weight)}"><span class="w ${esc(r.weight)}">${esc(weightWord(r.weight))}</span>${r.quote ? `<q>${esc(r.quote)}</q>` : ''}<p>${esc(r.text)}</p></li>`).join('')}</ol>
      </section>

      <section class="s-card s-sec" data-tour="actions" aria-labelledby="s-do-h">
        <h3 id="s-do-h">${esc(t('result.do'))}</h3>
        <ol class="s-actions">${acts.map(a => `<li><span class="s-tick" aria-hidden="true"></span><p>${esc(a.text)}${a.href ? ` <a href="${esc(a.href)}" target="_blank" rel="noopener noreferrer">${esc(a.label || new URL(a.href).hostname)}<span class="sr-only"> ${esc(t('a11y.newTab'))}</span></a>` : ''}</p></li>`).join('')}</ol>
      </section>

      ${checks.length ? `<section class="s-card s-sec" aria-labelledby="s-self-h">
        <h3 id="s-self-h">${esc(t('result.self'))}</h3>
        <p class="s-sec-lede">${esc(t('result.selfLede'))}</p>
        <ul class="s-tools">${checks.map(x => `<li><a class="s-tool" href="${esc(x.href)}" target="_blank" rel="noopener noreferrer"><span><b>${esc(x.label)}</b>${x.how ? `<small>${esc(x.how)}</small>` : ''}</span>${ICON.ext}<span class="sr-only"> ${esc(t('a11y.newTab'))}</span></a></li>`).join('')}</ul>
      </section>` : ''}

      ${hidden.length ? `<section class="s-card s-sec s-hidden" aria-labelledby="s-hid-h">
        <h3 id="s-hid-h"><span class="s-h-icon">${ICON.eye}</span>${esc(t('result.hidden'))}</h3>
        <ul class="s-hidden-list">${hidden.map(x => `<li>${esc(x)}</li>`).join('')}</ul>
      </section>` : ''}

      <footer class="s-foot">
        <div class="s-foot-actions">
          <button type="button" class="ghost s-btn" data-open-full>${esc(t('result.openFull'))}</button>
          <button type="button" class="ghost s-btn" data-copy-simple>${esc(t('result.copy'))}</button>
          <button type="button" class="ghost s-btn" data-handoff>${esc(t('result.handoff'))}</button>
        ${SB.aiFooter ? SB.aiFooter(c) : ''}
        </div>
        <p class="s-quiet">${esc(root.ScamBunkerHandoff?.wasSent(c) ? t(SB.isStatic() ? 'foot.browser.sent' : 'foot.device.sent') : t(SB.isStatic() ? 'foot.browser' : 'foot.device'))} ${agents}${intakeNote ? ` ${intakeNote}` : ''}</p>
      </footer>`;
    if (reveal) {
      const h = $('#s-verdict-h');
      result.scrollIntoView({ behavior: reduced.matches ? 'auto' : 'smooth', block: 'start' });
      h.focus({ preventScroll: true });
    }
  }

  result.addEventListener('click', async e => {
    if (e.target.closest('[data-open-full]')) {
      setMode('investigator'); SB.showTab('deduction');
      scrollTo(0, 0);
      const vt = $('#v-title'); if (vt && !$('#report').hidden) { vt.setAttribute('tabindex', '-1'); vt.focus({ preventScroll: true }); }
    }
    if (e.target.closest('[data-copy-simple]')) {
      const c = SB.current; if (!c) return;
      try { await navigator.clipboard.writeText(summaryText(c, c.final || c.local, location.origin + location.pathname)); SB.toast(t('toast.copied')); }
      catch { SB.toast(t('toast.copyBlocked')); }
    }
  });

  // Public API
  Object.assign(SB, { mode: () => mode, setMode, registerIntake, addReasons, addActions, intakes: () => intakes.map(a => ({ id: a.id, label: a.label })) });
  document.addEventListener('sb:ready', () => { if (mode === 'simple' && SB.current) render(SB.current); });
  // Re-render in the new language; keep an on-screen error or idle button text in step too.
  const relang = () => { if (html.dataset.simpleState !== 'checking') go.textContent = t('home.go'); if (SB.current && result.querySelector('.s-verdict')) render(SB.current); else if (lastError) showError(t(lastError)); };
  document.addEventListener('sb:lang', relang); document.addEventListener('sb:lang-ready', relang);
})();
