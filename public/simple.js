// Scam Bunker — Simple mode shell (docs/PRODUCT.md).
// One smart input → one plain answer → what to do → how to check it yourself.
// Adds to window.ScamBunker: mode(), setMode(), registerIntake(), addReasons(), addActions().
// Pure helpers (plain-language copy) are exported as window.ScamBunkerSimple for tests and other modules.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;

  // =====================================================================================
  // 1. Plain-language copy: public/shared/plain-words.js (shared with the Telegram bot in bots/telegram/)
  // =====================================================================================
  const { VERDICTS, SCHEME, WHY, PLAIN, WEIGHT_WORD, plainFor, riskWord, plainLinkFlag, verdictCopy, plainReasons, plainActions, selfChecks, plainHidden, summaryText } = root.ScamBunkerPlain;

  // Built-in intake adapters. Others (OCR, QR, email headers, phone) register through ScamBunker.registerIntake.
  const isVideoFile = f => !!f && (/^video\//.test(f.type) || /\.(mp4|m4v|mov|webm|mkv)$/i.test(f.name || ''));
  const isImageFile = f => !!f && (/^image\//.test(f.type) || /\.(heic|heif|avif|webp|jpe?g|png|gif)$/i.test(f.name || ''));
  const URL_ONLY = /^(https?:\/\/\S+|(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?)$/i;
  const BUILTIN_INTAKES = [
    { id: 'video', label: 'Video', detect: i => isVideoFile(i.file) ? 1 : 0, async extract(i) { return { text: i.text || '', attachments: [i.file], notes: ['We read the video file on your device.'] }; } },
    { id: 'image', label: 'Photo or screenshot', detect: i => isImageFile(i.file) ? 0.9 : 0, async extract(i) { return { text: i.text || '', attachments: [i.file] }; } },
    { id: 'url', label: 'Link', detect: i => !i.file && URL_ONLY.test(String(i.text || '').trim()) ? 0.95 : 0, async extract(i) { const t = String(i.text).trim(); return { text: '', url: /^https?:/i.test(t) ? t : 'https://' + t }; } },
    { id: 'text', label: 'Message or post', detect: i => !i.file && String(i.text || '').trim() ? 0.6 : 0, async extract(i) { return { text: String(i.text || '').trim() }; } },
  ];
  function pickIntake(list, input) {
    let best = null, score = 0;
    for (const a of list) { let s = 0; try { s = +a.detect(input) || 0; } catch { } if (s > score) { best = a; score = s; } }
    return score > 0.5 ? best : null;
  }

  root.ScamBunkerSimple = { VERDICTS, SCHEME, WHY, PLAIN, plainFor, riskWord, plainLinkFlag, verdictCopy, plainReasons, plainActions, selfChecks, plainHidden, summaryText, pickIntake, BUILTIN_INTAKES };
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
      $('#s-file-name').textContent = `${file.name || 'Pasted image'} · ${Math.max(1, Math.round(file.size / 1024))} KB`;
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
    status.textContent = label || 'Checking…'; go.disabled = true; go.textContent = 'Checking…';
  }
  function stopChecking() { go.disabled = false; go.textContent = 'Check it'; status.textContent = ''; delete html.dataset.simpleState; }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const input = { text: ta.value, file };
    if (!input.text.trim() && !input.file) { showError('Paste a message, link, number or email, or add a screenshot first.'); ta.focus(); return; }
    const adapter = pickIntake(intakes, input);
    if (!adapter) { showError('We can’t read this kind of file yet. Try a screenshot or photo (JPG, PNG), a video, or paste the text.'); return; }
    startChecking(`Checking your ${adapter.label ? adapter.label.toLowerCase() : 'input'}…`);
    let out = {};
    try { out = (await adapter.extract(input)) || {}; }
    catch (err) { console.error(err); out = { notes: [`We couldn’t read it as ${adapter.label || adapter.id}; checking the rest.`] }; }
    const text = [out.text !== undefined ? out.text : input.text].concat(out.text !== undefined && input.text.trim() && !String(out.text).includes(input.text.trim()) && adapter.id !== 'url' ? [input.text] : []).filter(Boolean).join('\n\n').trim();
    const att = (out.attachments || []).find(x => x && typeof x === 'object' && 'size' in x) || (out.attachments ? null : input.file);
    pendingIntake = { adapter: adapter.id, label: adapter.label || adapter.id, notes: out.notes || [], attachments: out.attachments || [] };
    if (!text && !out.url && !att) { stopChecking(); showError('We couldn’t find anything to check in that. Try pasting the text instead.'); return; }
    feedApp({ text, url: out.url || '', file: att });
    $('#go').click();
  });

  // Example chips reuse app.js samples ([data-sample]); clear any attached file first, then mirror the text.
  document.addEventListener('click', e => {
    const chip = e.target.closest('#simple [data-sample]'); if (!chip) return;
    setFile(null); $('#clear-img').click(); pendingIntake = { adapter: 'example', label: 'Example', notes: [] };
    startChecking('Checking the example…');
  }, true);
  $$('#simple [data-sample]').forEach(b => b.addEventListener('click', () => { ta.value = $('#text').value; }));

  // If the run ends without a case (an error was toasted), never leave a spinner.
  new MutationObserver(() => { if (!$('#go').disabled && html.dataset.simpleState === 'checking') { stopChecking(); if (awaiting) showError('We couldn’t finish checking this. Please try again, or paste the text instead.'); } }).observe($('#go'), { attributes: true, attributeFilter: ['disabled'] });

  document.addEventListener('sb:case', e => {
    const c = e.detail; if (!c) return;
    if (pendingIntake) { c.intake = pendingIntake; pendingIntake = null; }
    awaiting = 0; stopChecking(); render(c, { reveal: mode === 'simple' });
  });
  document.addEventListener('sb:case-complete', e => { if (e.detail === SB.current) render(e.detail); });

  function showError(msg) {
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
    ok: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="m7.8 12.3 2.9 2.9 5.6-6"/></svg>',
    info: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M12 11v6M12 7.6v.1"/></svg>',
    ext: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M6 3.5H3.5v9h9V10M9 3h4v4M13 3 7.5 8.5"/></svg>',
    eye: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  };
  const BAR_N = { 'Low': 1, 'Medium': 2, 'High': 3, 'Very high': 4 };

  function render(c, { reveal } = {}) {
    if (!c) return;
    const v = c.final || c.local; if (!v) return;
    const vc = verdictCopy(v, c), reasons = plainReasons(c), acts = plainActions(c, v), checks = selfChecks(c, v), hidden = plainHidden(v.hidden_info || c.forensics?.hidden);
    const srv = SB.server(), agents = srv.ai ? `AI agents are reviewing it too (${esc(srv.provider || 'on')}).` : 'For a second opinion, ask Claude.';
    const intakeNote = c.intake && c.intake.adapter !== 'example' ? [`We checked it as: ${esc((c.intake.label || '').toLowerCase())}.`, ...(c.intake.notes || []).map(esc)].join(' ') : '';
    const n = BAR_N[vc.riskWord];
    result.hidden = false;
    result.innerHTML = `
      <article class="s-card s-verdict tone-${vc.tone}" data-tour="verdict" aria-labelledby="s-verdict-h">
        <div class="s-v-top"><span class="s-v-icon">${ICON[vc.tone]}</span><span class="s-v-word">${esc(vc.toneWord)}</span></div>
        <h2 id="s-verdict-h" tabindex="-1">${esc(vc.title)}</h2>
        <p class="s-v-sub">${esc(vc.sub)}</p>
        <div class="s-risk" title="Scam risk score: ${vc.risk} out of 100">
          <span class="s-risk-label">Scam risk</span>
          <span class="s-risk-bars" aria-hidden="true">${[1, 2, 3, 4].map(i => `<i class="${i <= n ? 'on' : ''}"></i>`).join('')}</span>
          <b class="s-risk-word">${esc(vc.riskWord)}</b>
        </div>
      </article>

      <section class="s-card s-sec" data-tour="reasons" aria-labelledby="s-why-h">
        <h3 id="s-why-h">Why we think so</h3>
        <ol class="s-reasons">${reasons.map(r => `<li class="w-${esc(r.weight)}"><span class="w ${esc(r.weight)}">${esc(WEIGHT_WORD[r.weight] || r.weight)}</span>${r.quote ? `<q>${esc(r.quote)}</q>` : ''}<p>${esc(r.text)}</p></li>`).join('')}</ol>
      </section>

      <section class="s-card s-sec" data-tour="actions" aria-labelledby="s-do-h">
        <h3 id="s-do-h">What to do now</h3>
        <ol class="s-actions">${acts.map(a => `<li><span class="s-tick" aria-hidden="true"></span><p>${esc(a.text)}${a.href ? ` <a href="${esc(a.href)}" target="_blank" rel="noopener noreferrer">${esc(a.label || 'Open')}<span class="sr-only"> (opens in a new tab)</span></a>` : ''}</p></li>`).join('')}</ol>
      </section>

      ${checks.length ? `<section class="s-card s-sec" aria-labelledby="s-self-h">
        <h3 id="s-self-h">Check it yourself</h3>
        <p class="s-sec-lede">Each button opens a free tool, so you can see the evidence with your own eyes.</p>
        <ul class="s-tools">${checks.map(x => `<li><a class="s-tool" href="${esc(x.href)}" target="_blank" rel="noopener noreferrer"><span><b>${esc(x.label)}</b>${x.how ? `<small>${esc(x.how)}</small>` : ''}</span>${ICON.ext}<span class="sr-only"> (opens in a new tab)</span></a></li>`).join('')}</ul>
      </section>` : ''}

      ${hidden.length ? `<section class="s-card s-sec s-hidden" aria-labelledby="s-hid-h">
        <h3 id="s-hid-h"><span class="s-h-icon">${ICON.eye}</span>Hidden in this file</h3>
        <ul class="s-hidden-list">${hidden.map(x => `<li>${esc(x)}</li>`).join('')}</ul>
      </section>` : ''}

      <footer class="s-foot">
        <div class="s-foot-actions">
          <button type="button" class="ghost s-btn" data-open-full>Open full investigation</button>
          <button type="button" class="ghost s-btn" data-copy-simple>Copy a summary to share</button>
          <button type="button" class="ghost s-btn" data-handoff>Ask Claude about this ↗</button>
        </div>
        <p class="s-quiet">${SB.isStatic() ? 'Checked in your browser. Nothing was uploaded.' : 'Checked on your device. Nothing was uploaded.'} ${agents}${intakeNote ? ` ${intakeNote}` : ''}</p>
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
      const t = $('#v-title'); if (t && !$('#report').hidden) { t.setAttribute('tabindex', '-1'); t.focus({ preventScroll: true }); }
    }
    if (e.target.closest('[data-copy-simple]')) {
      const c = SB.current; if (!c) return;
      try { await navigator.clipboard.writeText(summaryText(c, c.final || c.local, location.origin + location.pathname)); SB.toast('Summary copied. Paste it wherever you want to share it'); }
      catch { SB.toast('Your browser blocked copying. Select the text and copy it instead'); }
    }
  });

  // Public API
  Object.assign(SB, { mode: () => mode, setMode, registerIntake, addReasons, addActions, intakes: () => intakes.map(a => ({ id: a.id, label: a.label })) });
  document.addEventListener('sb:ready', () => { if (mode === 'simple' && SB.current) render(SB.current); });
})();
