// Scam Bunker — on-device AI providers (docs/PRODUCT.md "AI in the platform").
// Registers two providers with the AI registry (ScamBunker.ai, built in public/ai.js). If the registry is not there
// yet, registrations wait in a queue until it dispatches `sb:ai-ready` (detail: { ai }).
//  - local-classifier: a multilingual (English + Bangla) scam/phishing text classifier, run with transformers.js in a
//    Web Worker. Downloads only after the user turns it on; the size and "nothing is uploaded" are shown first.
//  - local-explainer (optional, WebGPU only): a small instruct model that rewrites the rule findings in 2-3 plain
//    sentences, always labelled as AI-written and possibly wrong. Hidden when WebGPU is unavailable.
// AI output is one graded signal, never proof: the rules stay the explanation of record and the verdict is untouched.
// Pure helpers are on window.ScamBunkerAILocal and unit-tested under node's vm (test/ai-local.test.js);
// accuracy is measured by test/bench/ai-local-bench.js.
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;

  const CLASSIFIER = {
    id: 'local-classifier', kind: 'classifier', name: 'phishing-scam-detector-base',
    repo: 'onnx-community/phishing-scam-detector-base-ONNX', dtype: 'q8', license: 'Apache-2.0',
    page: 'https://huggingface.co/onnx-community/phishing-scam-detector-base-ONNX',
    mb: 343 // model_quantized.onnx 308.5 MB + tokenizer.json 34.4 MB
  };
  const EXPLAINER = {
    id: 'local-explainer', kind: 'explainer', name: 'Qwen2.5-0.5B-Instruct',
    repo: 'onnx-community/Qwen2.5-0.5B-Instruct', dtype: 'q4f16', device: 'webgpu', license: 'Apache-2.0',
    page: 'https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct',
    mb: 495 // model_q4f16.onnx 483.0 MB + tokenizer files 11.5 MB
  };
  // Strength bands on P(fraud), fitted by `test/bench/ai-local-bench.js --fit` on the dev sets: the smallest threshold
  // whose false-alarm rate on genuine dev messages stays under 2% (strong), 8% (moderate) and 20% (weak).
  // Model scores are not calibrated probabilities, so the UI shows the band, never the number.
  const BANDS = { strong: 0.71, moderate: 0.66, weak: 0.47 };
  // Held-out results at the moderate band (test/bench/ai-local-bench.js): genuine bank / OTP / parcel notices.
  const MEASURED = { genuineFp: 16, genuineN: 130 }; // 1 of 28 invented (bn) + 15 of 102 real Turkish inbox (bulwark-bench-tr test)

  // Model output [{label, score}] -> the provider contract shape { scam, labels, model }.
  function scoreFrom(out, model = CLASSIFIER.repo) {
    const labels = {};
    for (const x of out || []) if (x && x.label) labels[String(x.label).toLowerCase()] = Math.round(x.score * 1000) / 1000;
    const scam = Math.min(1, Math.max(0, labels.fraud || 0)); // 'spam' is mostly advertising, not fraud: reported, not scored
    return { scam: Math.round(scam * 1000) / 1000, labels, model };
  }
  function band(scam) { return scam >= BANDS.strong ? 'strong' : scam >= BANDS.moderate ? 'moderate' : scam >= BANDS.weak ? 'weak' : 'none'; }
  const BAND_COPY = {
    strong: { title: 'An on-device AI model also found strong signs of a scam.', word: 'Strong signal' },
    moderate: { title: 'An on-device AI model also found some signs of a scam.', word: 'Moderate signal' },
    weak: { title: 'An on-device AI model found weak signs of a scam.', word: 'Weak signal' },
    none: { title: 'An on-device AI model found no clear signs of a scam. That does not make it safe.', word: 'No signal' }
  };
  function detectLang(text) { return /[\u0980-\u09FF]/.test(String(text || '')) ? 'bn' : 'en'; }
  const LANG_NAME = { bn: 'Bangla (বাংলা, Bengali script)', en: 'English' };

  // Chat messages for the explainer: only the rule findings, never a request to judge the message itself.
  function explainMessages(findings, lang) {
    const list = (findings || []).filter(f => f && f.text).slice(0, 6)
      .map(f => `- ${f.quote ? `"${String(f.quote).slice(0, 80)}": ` : ''}${f.text}`).join('\n') || '- No warning signs were found by the rules.';
    return [
      { role: 'system', content: `You help ordinary people understand a scam check. Write 2 or 3 short, plain sentences in ${LANG_NAME[lang] || 'English'}. Use only the findings you are given; do not add new facts, do not say anything is certain or proven, and do not mention AI. End by saying what the person should check themselves.` },
      { role: 'user', content: `The rule-based checker found:\n${list}\n\nExplain this to me simply.` }
    ];
  }
  function tidyExplanation(s) {
    const t = String(s || '').replace(/\s+/g, ' ').trim();
    const parts = t.match(/[^.!?।]+[.!?।]+/g) || (t ? [t] : []);
    return parts.slice(0, 3).map(p => p.trim()).join(' ');
  }

  // ----- registry handshake (shared with public/ai.js) -----
  const queue = [];
  function register(p) {
    const ai = root.ScamBunker && root.ScamBunker.ai;
    if (ai && typeof ai.register === 'function') ai.register(p); else queue.push(p);
  }
  function flush(ai) { if (!ai || typeof ai.register !== 'function') return; while (queue.length) ai.register(queue.shift()); }

  const api = { CLASSIFIER, EXPLAINER, BANDS, MEASURED, scoreFrom, band, BAND_COPY, detectLang, explainMessages, tidyExplanation, queue };
  root.ScamBunkerAILocal = api;
  if (typeof document === 'undefined') return;
  document.addEventListener('sb:ai-ready', e => flush((e.detail && e.detail.ai) || (root.ScamBunker && root.ScamBunker.ai)));

  // ----- worker + state -----
  const KEY = 'scambunker.aiLocal';
  const store = () => (root.ScamBunker && root.ScamBunker.store) || { get: (k, d) => d, set() {} };
  const prefs = () => ({ classifier: false, explainer: false, ...store().get(KEY, {}) });
  const setPref = (k, v) => store().set(KEY, { ...prefs(), [k]: v });
  const supported = typeof Worker === 'function' && typeof WebAssembly === 'object';
  const state = { classifier: 'off', explainer: 'off', progress: {}, error: {}, gpu: false };
  // One worker per model, so stopping a download (terminate) never unloads the other model.
  const workers = {}, waiting = new Map(), cachedBefore = {};
  let seq = 0;
  const scriptUrl = (document.currentScript && document.currentScript.src) || location.href;

  function getWorker(kind) {
    if (!workers[kind]) {
      const w = workers[kind] = new Worker(new URL('ai-local-worker.js', scriptUrl), { type: 'module', name: `scambunker-ai-local-${kind}` });
      w.onmessage = e => {
        const m = e.data || {};
        if (m.type === 'aborted') { if (w.onaborted) w.onaborted(); return; }
        if (workers[kind] !== w) return; // a stopped worker's late messages are ignored
        if (m.type === 'progress') { state.progress[m.kind] = { loaded: m.loaded, total: m.total }; paintProgress(m.kind); return; }
        const p = waiting.get(m.id); if (!p) return;
        waiting.delete(m.id); m.ok ? p.resolve(m.result) : p.reject(new Error(m.error));
      };
      w.onerror = e => { if (workers[kind] !== w) return; delete workers[kind]; rejectAll(kind, new Error(e.message || 'AI worker failed')); };
    }
    return workers[kind];
  }
  function rejectAll(kind, err) {
    for (const [id, p] of waiting) if (p.kind === kind) { waiting.delete(id); p.reject(err); }
  }
  function call(msg) {
    const kind = msg.kind || msg.spec.kind;
    return new Promise((resolve, reject) => { const id = ++seq; waiting.set(id, { kind, resolve, reject }); getWorker(kind).postMessage({ id, ...msg }); });
  }
  // Stop: abort the worker's fetches, end the worker, and drop a half-downloaded model from the Cache API.
  async function stopWorker(kind) {
    const w = workers[kind]; if (!w) return;
    delete workers[kind];
    rejectAll(kind, new Error('On-device AI was turned off'));
    // Wait (briefly) for the worker to confirm its fetches are aborted: terminate() alone can leave a Cache API write finishing.
    await new Promise(done => { const t = setTimeout(done, 2500); w.onaborted = () => { clearTimeout(t); done(); }; try { w.postMessage({ type: 'abort' }); } catch { done(); } });
    w.terminate();
  }
  async function clearPartial(spec) {
    try {
      if (typeof caches === 'undefined') return;
      const cache = await caches.open('transformers-cache');
      for (const req of await cache.keys()) if (String(req.url).includes(`/${spec.repo}/resolve/`)) await cache.delete(req);
    } catch {}
  }

  // True when the model is already in this browser's Cache API, so running it downloads nothing.
  async function cached(spec) {
    try {
      if (typeof caches === 'undefined') return false;
      const files = ['config.json', 'tokenizer.json', 'tokenizer_config.json', spec.kind === 'explainer' ? 'onnx/model_q4f16.onnx' : 'onnx/model_quantized.onnx'];
      const cache = await caches.open('transformers-cache');
      for (const f of files) if (!(await cache.match(`https://huggingface.co/${spec.repo}/resolve/main/${f}`))) return false;
      return true;
    } catch { return false; }
  }
  async function enable(kind) {
    const spec = kind === 'explainer' ? EXPLAINER : CLASSIFIER;
    if (state[kind] === 'ready') return true;
    setPref(kind, true);
    state[kind] = 'loading'; state.error[kind] = ''; paint();
    cachedBefore[kind] = cached(spec);
    try { await call({ type: 'load', kind, spec }); state[kind] = prefs()[kind] ? 'ready' : 'off'; }
    catch (err) { if (prefs()[kind]) { state[kind] = 'error'; state.error[kind] = err.message; } else state[kind] = 'off'; paint(); throw err; }
    paint();
    if (state[kind] !== 'ready') throw new Error('On-device AI was turned off');
    document.dispatchEvent(new CustomEvent('sb:ai-provider', { detail: { id: spec.id, available: true } }));
    return true;
  }
  async function disable(kind) {
    const spec = kind === 'explainer' ? EXPLAINER : CLASSIFIER, wasLoading = state[kind] === 'loading';
    setPref(kind, false); state[kind] = 'off'; delete state.progress[kind];
    await stopWorker(kind); paint();
    // Files this interrupted load fetched are dropped even if all of them landed; a model cached before the load is kept.
    if (wasLoading && !(await cachedBefore[kind])) await clearPartial(spec);
  }

  async function classify(text) {
    if (!prefs().classifier) throw new Error('On-device AI is turned off');
    await enable('classifier');
    return scoreFrom(await call({ type: 'classify', spec: CLASSIFIER, text: String(text || '') }));
  }
  async function generate(prompt, { system, maxTokens } = {}) {
    if (!prefs().explainer || !state.gpu) throw new Error('The on-device explainer is turned off');
    await enable('explainer');
    const messages = Array.isArray(prompt) ? prompt : [...(system ? [{ role: 'system', content: system }] : []), { role: 'user', content: String(prompt || '') }];
    return call({ type: 'generate', spec: EXPLAINER, messages, maxTokens });
  }
  Object.assign(api, { classify, generate, enable, disable, cached, state, classifierHtml: () => classifierHtml(), setCurrent: c => { current = c; } });

  register({ id: CLASSIFIER.id, label: `On-device scam classifier (${CLASSIFIER.name}, ${CLASSIFIER.mb} MB)`, kind: 'local', capabilities: ['classify'],
    available: async () => supported && prefs().classifier && state.classifier === 'ready', classify: (text) => classify(text) });

  // WebGPU with 16-bit shaders is required by the explainer build; without it the explainer is never offered.
  const gpuCheck = (async () => {
    try { const a = navigator.gpu && await navigator.gpu.requestAdapter(); state.gpu = !!(a && a.features && a.features.has('shader-f16')); }
    catch { state.gpu = false; }
    if (state.gpu) register({ id: EXPLAINER.id, label: `On-device explainer (${EXPLAINER.name}, ${EXPLAINER.mb} MB, WebGPU)`, kind: 'local', capabilities: ['explain'],
      available: async () => prefs().explainer && state.explainer === 'ready', generate });
    paint();
  })();

  // ----- UI: one card under the Simple result -----
  const SB = root.ScamBunker;
  if (!SB) return;
  const esc = SB.esc, tx = (k, en, vars) => (root.ScamBunkerI18n ? root.ScamBunkerI18n.tx(k, en, vars) : en);
  ['sb:lang', 'sb:lang-ready'].forEach(ev => document.addEventListener(ev, () => paint()));
  let current = null;

  function card() {
    let el = document.getElementById('ai-local');
    const result = document.getElementById('s-result');
    if (!el && result) {
      el = document.createElement('section');
      el.id = 'ai-local'; el.className = 's-card s-sec ai-local'; el.setAttribute('aria-labelledby', 'ail-h'); el.hidden = true;
      result.after(el);
      el.addEventListener('click', onClick);
    }
    return el;
  }
  function mbText(kind) {
    const p = state.progress[kind], spec = kind === 'explainer' ? EXPLAINER : CLASSIFIER;
    const total = p && p.total ? p.total / 1e6 : spec.mb, loaded = p ? p.loaded / 1e6 : 0;
    return { value: Math.min(100, Math.round(loaded / Math.max(total, 1) * 100)), text: `${Math.round(loaded)} of ${Math.round(total)} MB` };
  }
  function paintProgress(kind) {
    const bar = document.getElementById(`ail-${kind}-bar`), txt = document.getElementById(`ail-${kind}-txt`);
    if (!bar || !txt) return paint();
    const m = mbText(kind); bar.value = m.value; txt.textContent = `Downloading the model: ${m.text}. You can keep using Scam Bunker meanwhile.`;
  }
  function loadingHtml(kind) {
    const m = mbText(kind);
    return `<progress id="ail-${kind}-bar" max="100" value="${m.value}" aria-label="Model download"></progress>
      <p class="ail-meta" id="ail-${kind}-txt" role="status" aria-live="polite">Downloading the model: ${esc(m.text)}. You can keep using Scam Bunker meanwhile.</p>
      <div class="ail-row"><button type="button" class="ghost s-btn" data-ail="stop-${kind}">Stop download</button></div>`;
  }
  function offerHtml(spec, label, extra) {
    return `<p class="ail-privacy">${esc(tx('ail.privacy', 'Runs on this device, nothing is uploaded.'))}</p>
      <p class="ail-meta">${esc(tx('ail.meta', `One-time download of ${spec.mb} MB from Hugging Face, kept in this browser for next time.`, { mb: spec.mb }))} ${esc(tx('ail.model', 'Model:'))} <a href="${esc(spec.page)}" target="_blank" rel="noopener noreferrer">${esc(spec.name)}<span class="sr-only">${esc(tx('paid.ui.newTab', ' (opens in a new tab)'))}</span></a> (${esc(spec.license)}).${extra ? ' ' + extra : ''}</p>
      <div class="ail-row"><button type="button" class="primary s-btn" data-ail="on-${spec.kind}">${esc(label)}</button></div>`;
  }
  function classifierHtml() {
    const s = state.classifier, r = current && current.aiLocal;
    if (!supported) return '<p class="ail-meta">This browser cannot run the on-device AI model (it needs Web Workers and WebAssembly).</p>';
    if (s === 'loading') return loadingHtml('classifier'); // a download in progress can always be stopped, even from a link-only check
    if (current && !String(current.text || '').trim()) return '<p class="ail-meta">The deeper check reads message text. This check has no text to read.</p>';
    if (s === 'off' || (s === 'ready' && !current.aiLocalAsked && !r)) return `<p class="s-sec-lede">${esc(tx('ail.lede', 'A small AI model can read the message on your device as an extra check. It never decides the result on its own.'))}</p>${s === 'ready' ? `<div class="ail-row"><button type="button" class="primary s-btn" data-ail="on-classifier">${esc(tx('ail.go', 'Deeper check (runs on this device)'))}</button></div>` : offerHtml(CLASSIFIER, tx('ail.goDownload', `Deeper check (downloads ${CLASSIFIER.mb} MB once, runs on this device)`, { mb: CLASSIFIER.mb }))}`;
    if (s === 'loading' || (s === 'ready' && !r && !current.aiLocalError)) return s === 'loading' ? loadingHtml('classifier') : '<p class="ail-meta" role="status">The AI model is reading the message…</p>';
    if (s === 'error') return `<p class="ail-meta" role="alert">The model could not be loaded: ${esc(state.error.classifier || 'network error')}. The rule-based check above is complete without it.</p><div class="ail-row"><button type="button" class="ghost s-btn" data-ail="on-classifier">Try again</button></div>`;
    if (!r) return current && current.aiLocalError ? `<p class="ail-meta" role="alert">The AI model could not read this message: ${esc(current.aiLocalError)}.</p>` : '<p class="ail-meta">On-device AI is on. It will read the next message you check.</p>';
    const bd = band(r.scam), b = BAND_COPY[bd];
    return `<p class="ail-score"><span class="w ${bd === 'none' ? 'weak' : esc(bd)}">${esc(b.word)}</span> <b>${esc(b.title)}</b></p>
      <p class="ail-warn">AI can be wrong. It is one extra signal, not proof, and it never makes the result a scam on its own: the reasons above come from the rules.</p>
      <p class="ail-meta">In our tests it wrongly raised a moderate or strong signal on ${MEASURED.genuineFp} of ${MEASURED.genuineN} genuine bank, code and parcel messages (in English, Bangla and Turkish). Model: ${esc(CLASSIFIER.name)}, on this device.</p>`;
  }
  function explainerHtml() {
    if (!state.gpu) return '';
    const s = state.explainer, x = current && current.aiExplain;
    let body;
    if (s === 'off') body = offerHtml(EXPLAINER, 'Explain in plain words', 'Needs a graphics card (WebGPU).');
    else if (s === 'loading') body = loadingHtml('explainer');
    else if (s === 'error') body = `<p class="ail-meta" role="alert">The explainer could not be loaded: ${esc(state.error.explainer || 'error')}.</p><div class="ail-row"><button type="button" class="ghost s-btn" data-ail="on-explainer">Try again</button></div>`;
    else if (x && x.text) body = `<blockquote class="ail-explain" lang="${esc(x.lang)}"><p>${esc(x.text)}</p></blockquote><p class="ail-warn">Written by an AI on this device from the reasons above. It can be wrong: trust the reasons, not this summary.</p>`;
    else if (x && x.error) body = `<p class="ail-meta" role="alert">The explainer failed: ${esc(x.error)}.</p>`;
    else body = current ? `<p class="ail-meta">It only rewords the reasons above; it does not judge the message.</p><div class="ail-row"><button type="button" class="ghost s-btn" data-ail="explain">Explain the reasons in plain words</button></div>${x && x.busy ? '<p class="ail-meta" role="status">Writing…</p>' : ''}` : '';
    return `<hr><h4 class="s-sec-h4">Plain-words explanation (optional)</h4>${body}`;
  }
  function paint() {
    const el = card(); if (!el) return;
    // With no message text there is nothing for the model to read, so do not offer it (a running download stays visible).
    el.hidden = !current || (state.classifier === 'off' && state.explainer === 'off' && !String(current.text || '').trim());
    if (el.hidden) return;
    const anyOn = state.classifier === 'ready' || state.explainer === 'ready';
    // Until someone turns it on this is only an offer, so on a phone it is one line. Anything in progress stays in view.
    const offer = state.classifier === 'off' && state.explainer === 'off', was = el.querySelector('details');
    const open = !offer || (was ? was.open : matchMedia('(min-width: 961px)').matches);
    el.innerHTML = `<details class="s-fold"${open ? ' open' : ''}><summary><h3 id="ail-h">${esc(tx('ail.h', 'On-device AI check'))}</h3></summary>${classifierHtml()}${explainerHtml()}
      ${anyOn ? '<div class="ail-row"><button type="button" class="link" data-ail="off">Stop using on-device AI</button></div>' : ''}</details>`;
  }

  async function runClassifier(c) {
    if (!c || !prefs().classifier || !supported || !String(c.text || '').trim()) { paint(); return; }
    delete c.aiLocal; delete c.aiLocalError; c.aiLocalAsked = true; paint();
    try { c.aiLocal = await classify(c.text); document.dispatchEvent(new CustomEvent('sb:ai-local', { detail: { case: c, result: c.aiLocal } })); }
    catch (err) { c.aiLocalError = err.message; }
    if (c === current) paint();
  }
  async function runExplainer(c) {
    if (!c) return;
    c.aiExplain = { busy: true }; paint();
    const lang = detectLang(c.text);
    try {
      const reasons = root.ScamBunkerSimple ? root.ScamBunkerSimple.plainReasons(c) : [];
      c.aiExplain = { lang, text: tidyExplanation(await generate(explainMessages(reasons, lang), { maxTokens: 160 })) };
    } catch (err) { c.aiExplain = { error: err.message }; }
    if (c === current) paint();
  }
  async function onClick(e) {
    const b = e.target.closest('[data-ail]'); if (!b) return;
    const a = b.dataset.ail;
    if (a === 'off') { disable('classifier'); disable('explainer'); SB.toast && SB.toast('On-device AI is off. The downloaded model stays in this browser’s cache until you clear site data.'); return; }
    if (a === 'stop-classifier' || a === 'stop-explainer') { await disable(a.slice(5)); SB.toast && SB.toast('Download stopped. Nothing from it was kept.'); return; }
    if (a === 'on-classifier') { setPref('classifier', true); runClassifier(current); }
    if (a === 'on-explainer') { try { await enable('explainer'); } catch { return; } runExplainer(current); }
    if (a === 'explain') runExplainer(current);
  }
  // A new check reuses the model only if the user chose it before AND it is already loaded or cached: never a download.
  const onCase = async e => {
    current = e.detail || null; if (!current) return; current.aiExplain = null;
    const c = current;
    if (prefs().classifier && supported && (state.classifier === 'ready' || await cached(CLASSIFIER))) runClassifier(c); else paint();
  };
  document.addEventListener('sb:case', onCase);
  document.addEventListener('sb:case-open', onCase);
  gpuCheck.then(paint);
})();
