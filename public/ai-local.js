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
  // Thresholds were picked on test/fixtures/{scam,benign}-corpus.js; measured on the held-out set test/fixtures/ai-heldout.js.
  const FLAG = 0.5, UNSURE = 0.25;
  const MEASURED = { precision: 0.958, recall: 0.821, fpr: 0.036, n: 56 };

  // Model output [{label, score}] -> the provider contract shape { scam, labels, model }.
  function scoreFrom(out, model = CLASSIFIER.repo) {
    const labels = {};
    for (const x of out || []) if (x && x.label) labels[String(x.label).toLowerCase()] = Math.round(x.score * 1000) / 1000;
    const scam = Math.min(1, Math.max(0, labels.fraud || 0)); // 'spam' is mostly advertising, not fraud: reported, not scored
    return { scam: Math.round(scam * 1000) / 1000, labels, model };
  }
  function band(scam) { return scam >= FLAG ? 'high' : scam >= UNSURE ? 'unsure' : 'low'; }
  const BAND_COPY = {
    high: { title: 'The AI model says this looks like a scam', weight: 'moderate' },
    unsure: { title: 'The AI model is unsure about this one', weight: 'weak' },
    low: { title: 'The AI model says this looks like an ordinary message', weight: 'weak' }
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

  const api = { CLASSIFIER, EXPLAINER, FLAG, UNSURE, MEASURED, scoreFrom, band, BAND_COPY, detectLang, explainMessages, tidyExplanation, queue };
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
  let worker = null, seq = 0;
  const waiting = new Map();
  const scriptUrl = (document.currentScript && document.currentScript.src) || location.href;

  function getWorker() {
    if (!worker) {
      worker = new Worker(new URL('ai-local-worker.js', scriptUrl), { type: 'module', name: 'scambunker-ai-local' });
      worker.onmessage = e => {
        const m = e.data || {};
        if (m.type === 'progress') { state.progress[m.kind] = { loaded: m.loaded, total: m.total }; paintProgress(m.kind); return; }
        const w = waiting.get(m.id); if (!w) return;
        waiting.delete(m.id); m.ok ? w.resolve(m.result) : w.reject(new Error(m.error));
      };
      worker.onerror = e => { for (const w of waiting.values()) w.reject(new Error(e.message || 'AI worker failed')); waiting.clear(); worker = null; };
    }
    return worker;
  }
  function call(msg) { return new Promise((resolve, reject) => { const id = ++seq; waiting.set(id, { resolve, reject }); getWorker().postMessage({ id, ...msg }); }); }

  async function enable(kind) {
    const spec = kind === 'explainer' ? EXPLAINER : CLASSIFIER;
    if (state[kind] === 'ready') return true;
    setPref(kind, true);
    state[kind] = 'loading'; state.error[kind] = ''; paint();
    try { await call({ type: 'load', kind, spec }); state[kind] = 'ready'; }
    catch (err) { state[kind] = 'error'; state.error[kind] = err.message; paint(); throw err; }
    paint();
    document.dispatchEvent(new CustomEvent('sb:ai-provider', { detail: { id: spec.id, available: true } }));
    return true;
  }
  function disable(kind) { setPref(kind, false); if (state[kind] !== 'loading') state[kind] = 'off'; paint(); }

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
  Object.assign(api, { classify, generate, enable, disable, state });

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
  const esc = SB.esc;
  let current = null;
  const pct = x => Math.round(x * 100);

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
      <p class="ail-meta" id="ail-${kind}-txt" role="status" aria-live="polite">Downloading the model: ${esc(m.text)}. You can keep using Scam Bunker meanwhile.</p>`;
  }
  function offerHtml(spec, label, extra) {
    return `<p class="ail-privacy">Runs on this device, nothing is uploaded.</p>
      <p class="ail-meta">One-time download of ${spec.mb} MB from Hugging Face, kept in this browser for next time. Model: <a href="${esc(spec.page)}" target="_blank" rel="noopener noreferrer">${esc(spec.name)}<span class="sr-only"> (opens in a new tab)</span></a> (${esc(spec.license)}).${extra ? ' ' + extra : ''}</p>
      <div class="ail-row"><button type="button" class="primary s-btn" data-ail="on-${spec.kind}">${esc(label)} (${spec.mb} MB)</button></div>`;
  }
  function classifierHtml() {
    const s = state.classifier, r = current && current.aiLocal;
    if (!supported) return '<p class="ail-meta">This browser cannot run the on-device AI model (it needs Web Workers and WebAssembly).</p>';
    if (s === 'off') return `<p class="s-sec-lede">Get a second opinion from a small AI model that reads the message on your device.</p>${offerHtml(CLASSIFIER, 'Turn on on-device AI')}`;
    if (s === 'loading' || (s === 'ready' && current && !r && !current.aiLocalError)) return s === 'loading' ? loadingHtml('classifier') : '<p class="ail-meta" role="status">The AI model is reading the message…</p>';
    if (s === 'error') return `<p class="ail-meta" role="alert">The model could not be loaded: ${esc(state.error.classifier || 'network error')}. The rule-based check above is complete without it.</p><div class="ail-row"><button type="button" class="ghost s-btn" data-ail="on-classifier">Try again</button></div>`;
    if (!r) return current && current.aiLocalError ? `<p class="ail-meta" role="alert">The AI model could not read this message: ${esc(current.aiLocalError)}.</p>` : '<p class="ail-meta">On-device AI is on. It will read the next message you check.</p>';
    const b = BAND_COPY[band(r.scam)];
    return `<p class="ail-score"><span class="w ${esc(b.weight)}">${b.weight === 'moderate' ? 'Moderate signal' : 'Weak signal'}</span> <b>${esc(b.title)}</b> (scam score ${pct(r.scam)} out of 100).</p>
      <p class="ail-warn">AI can be wrong. This is one signal, not proof; the reasons above come from the rules and decide the result.</p>
      <p class="ail-meta">On our held-out test set of ${MEASURED.n} invented messages, at a score of ${pct(FLAG)} or more it caught ${pct(MEASURED.recall)}% of scams and wrongly flagged ${pct(MEASURED.fpr)}% of ordinary messages.</p>`;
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
    else body = current ? `<div class="ail-row"><button type="button" class="ghost s-btn" data-ail="explain">Explain the reasons in plain words</button></div>${x && x.busy ? '<p class="ail-meta" role="status">Writing…</p>' : ''}` : '';
    return `<hr><h4 class="s-sec-h4">Plain-words explanation (optional)</h4>${body}`;
  }
  function paint() {
    const el = card(); if (!el) return;
    el.hidden = !current;
    if (!current) return;
    const anyOn = state.classifier === 'ready' || state.explainer === 'ready';
    el.innerHTML = `<h3 id="ail-h">On-device AI check</h3>${classifierHtml()}${explainerHtml()}
      ${anyOn ? '<div class="ail-row"><button type="button" class="link" data-ail="off">Turn off on-device AI</button></div>' : ''}`;
  }

  async function runClassifier(c) {
    if (!c || !prefs().classifier || !supported || !String(c.text || '').trim()) { paint(); return; }
    delete c.aiLocal; delete c.aiLocalError; paint();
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
    if (a === 'on-classifier') { try { await enable('classifier'); } catch { return; } runClassifier(current); }
    if (a === 'on-explainer') { try { await enable('explainer'); } catch { return; } runExplainer(current); }
    if (a === 'explain') runExplainer(current);
  }
  const onCase = e => { current = e.detail || null; if (!current) return; current.aiExplain = null; runClassifier(current); };
  document.addEventListener('sb:case', onCase);
  document.addEventListener('sb:case-open', onCase);
  gpuCheck.then(paint);
})();
