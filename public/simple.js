// Scam Bunker — Simple mode shell (docs/PRODUCT.md).
// One smart input → one plain answer → what to do → how to check it yourself.
// Adds to window.ScamBunker: mode(), setMode(), registerIntake(), addReasons(), addActions().
// Pure helpers (plain-language copy) are exported as window.ScamBunkerSimple for tests and other modules.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;

  // =====================================================================================
  // 1. Plain-language copy: public/shared/plain-words.js (shared with the Telegram bot in bots/telegram/)
  // =====================================================================================
  const { I18N, t, tx, lang, has, slug, VERDICTS, WARNING_SIGN, toneWord, scheme, why, plainFor, plainLinkFlag, riskWord, riskLabel, weightWord, RANK, short, verdictCopy, plainReasons, plainActions, selfChecks, plainHidden, summaryText } = root.ScamBunkerPlain;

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
    if (m === 'simple' && SB.current) {
      // The box must show the message the answer belongs to (a case opened or re-run in Investigator mode).
      const box = $('#s-text'), cur = SB.current, txt = cur.text || cur.url || '';
      if (box && txt && box.value !== txt) box.value = txt;
      render(SB.current);
    }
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
    if (!text && !out.url && !att) { stopChecking(); showError(out.error || t('error.nothing')); return; }
    feedApp({ text, url: out.url || '', file: att });
    $('#go').click();
  });

  // "What you can check" tiles: point the person at the right input.
  document.addEventListener('click', e => {
    const k = e.target.closest('#simple [data-kind]'); if (!k) return;
    const kind = k.dataset.kind;
    if (kind === 'screenshot' || kind === 'photo') { $('#s-fileinput').click(); return; }
    ta.placeholder = t(`cover.hint.${kind}`);
    ta.scrollIntoView({ behavior: reduced.matches ? 'auto' : 'smooth', block: 'center' });
    ta.focus({ preventScroll: true });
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

  // Folded parts. On a wide screen there is room, so they start open. On a phone "Check it yourself" starts open only
  // when the answer is not already a clear scam. What the person opened or closed survives a re-render of the same case.
  const wide = matchMedia('(min-width: 961px)');
  let folds = { id: null };
  const isOpen = (c, key, byDefault) => { if (folds.id !== c.id) folds = { id: c.id }; return folds[key] ?? byDefault; };
  result.addEventListener('click', e => { // the click comes before the fold changes, so the new state is the opposite one
    const d = e.target.closest('summary')?.parentElement; if (d?.dataset.fold) folds[d.dataset.fold] = !d.open;
  });

  function render(c, { reveal } = {}) {
    if (!c) return;
    const v = c.final || c.local; if (!v) return;
    const vc = verdictCopy(v, c), reasons = plainReasons(c), acts = plainActions(c, v), checks = selfChecks(c, v), hidden = plainHidden(v.hidden_info || c.forensics?.hidden);
    const srv = SB.server(), agents = esc(srv.ai ? t('foot.agents', { provider: srv.provider || 'on' }) : t('foot.askClaude'));
    const intakeNote = c.intake && c.intake.adapter !== 'example' ? [esc(t('foot.checkedAs', { what: intakeLabel({ id: c.intake.adapter, label: c.intake.label }) })), ...(c.intake.notes || []).map(esc)].join(' ') : '';
    const n = BAR_N[vc.riskWord];
    // A re-render (the full analysis arriving, a module adding reasons) must not drop keyboard or screen-reader focus.
    const FOC = 'a[href],button,textarea,input,select,[tabindex]', prev = document.activeElement;
    const had = prev && prev !== document.body && result.contains(prev) ? { id: prev.id, i: [...result.querySelectorAll(FOC)].indexOf(prev) } : null;
    result.hidden = false;
    const { html: ev, marked } = evidenceHtml(c, reasons), MAX_ACTS = 4;
    const clear = ['Scam', 'Likely scam'].includes(v.verdict), selfOpen = isOpen(c, 'self', wide.matches || !clear), moreOpen = isOpen(c, 'more', wide.matches);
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

      <div class="s-cols">
      <section class="s-card s-sec s-do" data-tour="actions" aria-labelledby="s-do-h">
        <h3 id="s-do-h">${esc(t('result.do'))}</h3>
        <ol class="s-actions${acts.length > MAX_ACTS ? ' is-clipped' : ''}">${acts.map((a, i) => `<li${i >= MAX_ACTS ? ' class="s-more"' : ''}><span class="s-tick" aria-hidden="true"></span><p>${esc(a.text)}${a.href ? ` <a href="${esc(a.href)}" target="_blank" rel="noopener noreferrer">${esc(a.label || new URL(a.href).hostname)}<span class="sr-only"> ${esc(t('a11y.newTab'))}</span></a>` : ''}</p></li>`).join('')}</ol>
        ${acts.length > MAX_ACTS ? `<button type="button" class="link s-more-btn" data-more-acts aria-expanded="false">${esc(tx('result.moreSteps', 'Show {n} more steps', { n: acts.length - MAX_ACTS }))}</button>` : ''}
      </section>

      <div class="s-main">
      <section class="s-card s-sec" data-tour="reasons" aria-labelledby="s-why-h">
        <h3 id="s-why-h">${esc(t('result.why'))}</h3>
        ${ev ? `<p class="s-ev-text">${ev}</p>` : ''}
        <ol class="s-reasons">${reasons.map((r, i) => `<li class="w-${esc(r.weight)}"><span class="s-r-n" aria-hidden="true">${i + 1}</span><div><span class="w ${esc(r.weight)}">${esc(weightWord(r.weight))}</span>${r.quote ? `<q${marked.has(i + 1) ? ' class="sr-only"' : ''}>${esc(r.quote)}</q>` : ''}<p>${esc(r.text)}</p></div></li>`).join('')}</ol>
      </section>

      ${checks.length ? `<details class="s-card s-sec s-fold" data-fold="self" data-self-checks${selfOpen ? ' open' : ''}>
        <summary><h3 id="s-self-h">${esc(t('result.self'))}</h3></summary>
        <p class="s-sec-lede">${esc(t('result.selfLede'))}</p>
        <ul class="s-tools">${checks.map(x => `<li><a class="s-tool" href="${esc(x.href)}" target="_blank" rel="noopener noreferrer"><span><b>${esc(x.label)}</b>${x.how ? `<small>${esc(x.how)}</small>` : ''}</span>${ICON.ext}<span class="sr-only"> ${esc(t('a11y.newTab'))}</span></a></li>`).join('')}</ul>
      </details>` : ''}

      ${hidden.length ? `<section class="s-card s-sec s-hidden" aria-labelledby="s-hid-h">
        <h3 id="s-hid-h"><span class="s-h-icon">${ICON.eye}</span>${esc(t('result.hidden'))}</h3>
        <ul class="s-hidden-list">${hidden.map(x => `<li>${esc(x)}</li>`).join('')}</ul>
      </section>` : ''}
      </div>

      <footer class="s-foot">
        <div class="s-foot-actions">
          <button type="button" class="primary s-btn s-btn-main" data-copy-simple>${esc(t('result.copy'))}</button>
        </div>
        <details class="s-fold s-more-fold" data-fold="more"${moreOpen ? ' open' : ''}>
          <summary>${esc(tx('result.more', 'More options'))}</summary>
          <div class="s-foot-actions">
            <button type="button" class="ghost s-btn" data-open-full>${esc(t('result.openFull'))}</button>
            <button type="button" class="ghost s-btn" data-handoff>${esc(t('result.handoff'))}</button>
            ${SB.aiFooter ? SB.aiFooter(c) : ''}
          </div>
        </details>
        <p class="s-quiet">${esc(root.ScamBunkerHandoff?.wasSent(c) ? t(SB.isStatic() ? 'foot.browser.sent' : 'foot.device.sent') : t(SB.isStatic() ? 'foot.browser' : 'foot.device'))} ${agents}${intakeNote ? ` ${intakeNote}` : ''}</p>
      </footer>
      </div>`;
    if (had && !reveal) {
      const el = (had.id && document.getElementById(had.id)) || [...result.querySelectorAll(FOC)][had.i] || $('#s-verdict-h');
      if (el) el.focus({ preventScroll: true });
    }
    if (reveal) {
      const h = $('#s-verdict-h');
      result.scrollIntoView({ behavior: reduced.matches ? 'auto' : 'smooth', block: 'start' });
      h.focus({ preventScroll: true });
    }
  }

  // The marked-up message: each reason's quote is highlighted where it occurs and numbered like the reason.
  // Lowercased, whitespace-collapsed copy of `s` plus, for each of its characters, the index it came from in `s`.
  function foldText(s) {
    let out = '', map = [], sp = false;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (/\s/.test(ch)) { if (!sp) { out += ' '; map.push(i); } sp = true; continue; }
      sp = false;
      const lo = ch.toLowerCase(); // can be longer than one character (İ → i̇)
      for (const x of lo) { out += x; map.push(i); }
    }
    return { out, map };
  }
  const isWordCh = ch => !!ch && /[\p{L}\p{N}]/u.test(ch);

  function evidenceHtml(c, reasons) {
    const text = String(c.text || '').slice(0, 1500); if (!text.trim()) return { html: '', marked: new Set() };
    const { out: low, map } = foldText(text), spans = [];
    reasons.forEach((r, i) => {
      const raw = String(r.quote || ''), cut = /…\s*$/.test(raw);
      const q = foldText(raw.replace(/^[“"']+|[”"'…]+$/g, '').trim()).out; if (q.length < 3) return;
      // Prefer an occurrence that starts on a word boundary and, unless the quote was cut short, also ends on one,
      // so "training fee" marks the fee and not the word "feedback" before it.
      let best = -1;
      for (let at = low.indexOf(q); at >= 0; at = low.indexOf(q, at + 1)) {
        const okA = !isWordCh(low[at - 1]) || !isWordCh(q[0]), okB = cut || !isWordCh(low[at + q.length]) || !isWordCh(q[q.length - 1]);
        if (okA && okB) { best = at; break; }
        if (best < 0) best = at;
      }
      if (best < 0) return;
      const a = map[best]; let b = map[best + q.length - 1] + 1;
      while (b < text.length && isWordCh(text[b])) b++; // a cut-off quote ends at a whole word
      spans.push({ a, b, ns: [i + 1], w: r.weight });
    });
    if (!spans.length) return { html: '', marked: new Set() };
    const marked = new Set(spans.flatMap(s => s.ns)); // these reasons need no visible quote: their number is on the words
    spans.sort((x, y) => x.a - y.a || y.b - x.b);
    // Overlapping quotes share one mark that carries every reason number, so no reason loses its badge.
    const groups = [];
    spans.forEach(sp => {
      const g = groups[groups.length - 1];
      if (g && sp.a < g.b) { g.b = Math.max(g.b, sp.b); g.ns.push(...sp.ns); if ((RANK[sp.w] ?? 9) < (RANK[g.w] ?? 9)) g.w = sp.w; }
      else groups.push({ ...sp, ns: [...sp.ns] });
    });
    let html = '', pos = 0;
    groups.forEach(g => {
      html += esc(text.slice(pos, g.a)) + `<mark class="s-mark m-${esc(g.w)}"><span class="s-mark-ns" aria-hidden="true">${g.ns.sort((x, y) => x - y).map(n => `<span class="s-mark-n">${n}</span>`).join('')}</span>${esc(text.slice(g.a, g.b))}</mark>`;
      pos = g.b;
    });
    return { html: html + esc(text.slice(pos)) + (String(c.text).length > 1500 ? '…' : ''), marked };
  }

  result.addEventListener('click', async e => {
    const more = e.target.closest('[data-more-acts]');
    if (more) { const ol = more.previousElementSibling, open = ol.classList.toggle('is-open'); more.setAttribute('aria-expanded', String(open)); more.hidden = open; ol.querySelector('.s-more a, .s-more')?.setAttribute('tabindex', '-1'); ol.querySelector('.s-more')?.focus(); return; }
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
