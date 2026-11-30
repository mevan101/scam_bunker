// Zero-dependency tests for the on-device AI providers (public/ai-local.js). The model itself is not loaded here:
// these check the provider contract, the sb:ai-ready queue and that nothing downloads without consent.
// Accuracy is measured separately by test/bench/ai-local-bench.js. Run: npm test
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const SRC = fs.readFileSync(path.join(__dirname, '../public/ai-local.js'), 'utf8');
const WORKER = fs.readFileSync(path.join(__dirname, '../public/ai-local-worker.js'), 'utf8');

let failed = 0;
function test(name, fn) { return Promise.resolve().then(fn).then(() => console.log(`✓ ${name}`), e => { failed++; console.log(`✗ ${name}\n    ${e.stack.split('\n').slice(0, 3).join('\n    ')}`); }); }

function load({ withDocument = true, sb = null } = {}) {
  const listeners = {}, workers = [];
  const ctx = { console, URL, Promise, Map, WebAssembly: {}, setTimeout, clearTimeout };
  ctx.Worker = function (url, opts) { const w = { url: String(url), opts, sent: [], terminated: false }; workers.push(w); this.postMessage = m => { w.sent.push(m); if (m.type === 'abort') setTimeout(() => this.onmessage({ data: { type: 'aborted' } }), 0); }; this.terminate = () => { w.terminated = true; }; };
  if (withDocument) {
    ctx.CustomEvent = class { constructor(type, init) { this.type = type; this.detail = init && init.detail; } };
    ctx.location = { href: 'https://example.test/scam_bunker/index.html' };
    ctx.document = {
      currentScript: null, getElementById: () => null,
      addEventListener: (t, f) => (listeners[t] = listeners[t] || []).push(f),
      dispatchEvent: e => (listeners[e.type] || []).forEach(f => f(e))
    };
  }
  ctx.window = ctx; ctx.globalThis = ctx;
  if (sb) ctx.ScamBunker = sb;
  vm.createContext(ctx);
  vm.runInContext(SRC, ctx);
  return { L: ctx.ScamBunkerAILocal, ctx, workers, fire: (type, detail) => ctx.document.dispatchEvent(new ctx.CustomEvent(type, { detail })) };
}
const fakeRegistry = () => { const list = []; return { list, register: p => list.push(p) }; };
const memStore = (init = {}) => { const m = { ...init }; return { get: (k, d) => (k in m ? m[k] : d), set: (k, v) => { m[k] = v; } }; };
const fakeSB = (extra = {}) => ({ esc: s => String(s), store: memStore(), toast() {}, ...extra });

(async () => {
  const { L } = load({ withDocument: false });

  await test('scoreFrom returns the PRODUCT.md classify shape, scam = fraud probability only', () => {
    const r = L.scoreFrom([{ label: 'fraud', score: 0.8123 }, { label: 'spam', score: 0.15 }, { label: 'legitimate', score: 0.0377 }]);
    assert.strictEqual(r.scam, 0.812);
    assert.strictEqual(JSON.stringify(r.labels), JSON.stringify({ fraud: 0.812, spam: 0.15, legitimate: 0.038 }));
    assert.strictEqual(r.model, L.CLASSIFIER.repo);
    assert.strictEqual(L.scoreFrom([{ label: 'spam', score: 0.99 }]).scam, 0, 'advertising spam is not scored as a scam');
    assert.strictEqual(L.scoreFrom(null).scam, 0);
  });

  await test('strength bands: strong > moderate > weak, copy never shows a number', () => {
    const B = L.BANDS;
    assert.ok(B.strong > B.moderate && B.moderate > B.weak && B.weak > 0);
    assert.strictEqual(L.band(B.strong), 'strong');
    assert.strictEqual(L.band(B.strong - 0.001), 'moderate');
    assert.strictEqual(L.band(B.moderate - 0.001), 'weak');
    assert.strictEqual(L.band(B.weak - 0.001), 'none');
    for (const b of Object.values(L.BAND_COPY)) assert.doesNotMatch(b.title, /\d|%/);
    assert.match(L.BAND_COPY.none.title, /does not make it safe/);
  });

  await test('detectLang picks Bangla for Bengali script, English otherwise', () => {
    assert.strictEqual(L.detectLang('আপনার একাউন্ট বন্ধ হয়ে যাবে'), 'bn');
    assert.strictEqual(L.detectLang('Bhai PIN ta bolen'), 'en');
    assert.strictEqual(L.detectLang(''), 'en');
  });

  await test('explainer prompt carries only the rule findings and the reply language', () => {
    const m = L.explainMessages([{ quote: 'send your OTP', text: 'It asks for your one-time code.' }, { text: '' }], 'bn');
    assert.strictEqual(m.length, 2);
    assert.match(m[0].content, /Bangla/);
    assert.match(m[0].content, /2 or 3 short/);
    assert.match(m[1].content, /"send your OTP": It asks for your one-time code\./);
    assert.match(L.explainMessages([], 'en')[1].content, /No warning signs/);
  });

  await test('tidyExplanation keeps at most 3 sentences (Bangla dari counts)', () => {
    assert.strictEqual(L.tidyExplanation('One. Two!  Three? Four.'), 'One. Two! Three?');
    assert.strictEqual(L.tidyExplanation('এক। দুই। তিন। চার।'), 'এক। দুই। তিন।');
    assert.strictEqual(L.tidyExplanation('no full stop'), 'no full stop');
  });

  await test('model choices: permissive licences, sizes disclosed, transformers.js pinned to an exact version on jsDelivr', () => {
    for (const s of [L.CLASSIFIER, L.EXPLAINER]) { assert.ok(['Apache-2.0', 'MIT'].includes(s.license)); assert.ok(s.mb > 0); assert.match(s.page, /^https:\/\/huggingface\.co\//); }
    assert.match(WORKER, /https:\/\/cdn\.jsdelivr\.net\/npm\/@huggingface\/transformers@\d+\.\d+\.\d+\/dist\//);
    assert.doesNotMatch(WORKER, /@latest|transformers@\^|transformers@~/);
  });

  await test('without the registry, providers wait in a queue and register on sb:ai-ready', () => {
    const { L, fire } = load();
    assert.strictEqual(L.queue.length, 1);
    assert.strictEqual(L.queue[0].id, 'local-classifier');
    const ai = fakeRegistry(); fire('sb:ai-ready', { ai });
    assert.strictEqual(L.queue.length, 0);
    const p = ai.list[0];
    assert.strictEqual(p.kind, 'local');
    assert.strictEqual(JSON.stringify(p.capabilities), '["classify"]');
    assert.strictEqual(typeof p.available, 'function');
    assert.strictEqual(typeof p.classify, 'function');
  });

  await test('with the registry already there, the provider registers at once', () => {
    const ai = fakeRegistry(); const { L } = load({ sb: fakeSB({ ai }) });
    assert.strictEqual(L.queue.length, 0);
    assert.strictEqual(ai.list.map(p => p.id).join(), 'local-classifier');
  });

  await test('the explainer is not offered without WebGPU', async () => {
    const ai = fakeRegistry(); load({ sb: fakeSB({ ai }) });
    await new Promise(r => setTimeout(r, 0));
    assert.ok(!ai.list.some(p => p.id === 'local-explainer'));
  });

  await test('nothing downloads before consent: no worker on load or on a check, classify refuses, available() is false', async () => {
    const ai = fakeRegistry(); const { L, fire, workers } = load({ sb: fakeSB({ ai }) });
    fire('sb:case', { id: 'c1', text: 'Your account is blocked, send the OTP now' });
    fire('sb:case-open', { id: 'c2', text: 'Hello' });
    await new Promise(r => setTimeout(r, 0));
    assert.strictEqual(workers.length, 0);
    assert.strictEqual(await ai.list[0].available(), false);
    await assert.rejects(() => L.classify('hi'), /turned off/);
    await assert.rejects(() => L.generate('hi'), /turned off/);
  });

  await test('a later check never downloads: with consent but no cached model it waits for the button', async () => {
    const { fire, workers } = load({ sb: fakeSB({ store: memStore({ 'scambunker.aiLocal': { classifier: true } }) }) });
    fire('sb:case', { id: 'c1', text: 'Your account is blocked, send the OTP now' });
    await new Promise(r => setTimeout(r, 0));
    assert.strictEqual(workers.length, 0);
  });

  await test('with consent and the model in the Cache API, a check reuses it via the module worker', async () => {
    const { fire, workers, ctx } = load({ sb: fakeSB({ store: memStore({ 'scambunker.aiLocal': { classifier: true } }) }) });
    const asked = [];
    ctx.caches = { open: async name => ({ match: async url => { asked.push(name + ' ' + url); return {}; } }) };
    fire('sb:case', { id: 'c1', text: 'Your account is blocked, send the OTP now' });
    for (let i = 0; i < 5; i++) await new Promise(r => setTimeout(r, 0));
    assert.deepStrictEqual(asked.slice(0, 4).map(a => a.split('/resolve/main/')[1]), ['config.json', 'tokenizer.json', 'tokenizer_config.json', 'onnx/model_quantized.onnx']);
    assert.ok(asked.every(a => a.startsWith('transformers-cache https://huggingface.co/onnx-community/phishing-scam-detector-base-ONNX/')));
    assert.strictEqual(workers.length, 1);
    assert.strictEqual(workers[0].url, 'https://example.test/scam_bunker/ai-local-worker.js');
    assert.strictEqual(workers[0].opts.type, 'module');
  });

  // Runs public/ai-local-worker.js with a fake transformers.js in place of the CDN import.
  function runWorker({ withCaches }) {
    const posted = [], seen = [];
    const fakeLib = { env: {}, pipeline: async (task, repo, opts) => { await fakeLib.env.fetch(`https://huggingface.co/${repo}/resolve/main/onnx/model_quantized.onnx`); return async () => [{ label: 'fraud', score: 0.9 }]; } };
    const ctx = { console, AbortController, Promise, String, Error, Array, Object, setTimeout };
    ctx.self = { postMessage: m => posted.push(m), __import: async () => fakeLib };
    ctx.fetch = (url, init) => { seen.push({ url, signal: init && init.signal }); return new Promise((res, rej) => init.signal.addEventListener('abort', () => rej(new Error('aborted')))); };
    if (withCaches) ctx.caches = {};
    vm.createContext(ctx);
    const src = WORKER.replace('await import(TRANSFORMERS)', 'await self.__import(TRANSFORMERS)');
    assert.notStrictEqual(src, WORKER);
    vm.runInContext(src, ctx);
    return { send: d => ctx.self.onmessage({ data: d }), posted, seen, lib: fakeLib };
  }
  const tick = async (n = 5) => { for (let i = 0; i < n; i++) await new Promise(r => setTimeout(r, 0)); };

  await test('worker: no Cache API (plain-http LAN address) runs uncached instead of failing', async () => {
    for (const withCaches of [false, true]) {
      const w = runWorker({ withCaches });
      w.send({ id: 1, type: 'load', kind: 'classifier', spec: { repo: 'r/m', dtype: 'q8' } }); await tick();
      assert.strictEqual(w.lib.env.useBrowserCache, withCaches);
    }
  });

  await test('worker: an abort message cancels the model download through its AbortController', async () => {
    const w = runWorker({ withCaches: true });
    w.send({ id: 1, type: 'load', kind: 'classifier', spec: { repo: 'r/m', dtype: 'q8' } }); await tick();
    assert.strictEqual(w.seen.length, 1); assert.strictEqual(w.seen[0].signal.aborted, false);
    w.send({ type: 'abort' }); await tick();
    assert.strictEqual(w.seen[0].signal.aborted, true);
    assert.deepStrictEqual(w.posted.map(m => m.type === 'aborted' ? 'aborted' : [m.id, m.ok]), [[1, false], 'aborted']);
  });

  await test('stop during a download: aborts and ends that worker, state goes off (not ready/error), partial cache removed', async () => {
    const store = memStore();
    const { L, ctx, workers } = load({ sb: fakeSB({ store }) });
    const urls = ['config.json', 'tokenizer.json'].map(f => `https://huggingface.co/${L.CLASSIFIER.repo}/resolve/main/${f}`).concat('https://huggingface.co/other/repo/resolve/main/config.json');
    const entries = new Set(urls);
    ctx.caches = { open: async () => ({ match: async u => entries.has(u) ? {} : undefined, keys: async () => [...entries].map(url => ({ url })), delete: async r => entries.delete(r.url) }) };
    L.setCurrent({ id: 'c1', text: 'Send the OTP now' });
    const p = L.enable('classifier'); let err = null; p.catch(e => { err = e; });
    assert.strictEqual(L.state.classifier, 'loading');
    assert.match(L.classifierHtml(), /data-ail="stop-classifier"[^>]*>Stop download</, 'a download in progress can be stopped'); assert.strictEqual(workers.length, 1);
    await L.disable('classifier'); await tick();
    assert.strictEqual(workers[0].terminated, true);
    assert.ok(workers[0].sent.some(m => m.type === 'abort'));
    assert.strictEqual(L.state.classifier, 'off');
    assert.match(String(err && err.message), /turned off/);
    assert.strictEqual(store.get('scambunker.aiLocal', {}).classifier, false);
    assert.deepStrictEqual([...entries], ['https://huggingface.co/other/repo/resolve/main/config.json']);
    L.enable('classifier').catch(() => {}); await tick(); assert.strictEqual(workers.length, 2, 'a new click starts a fresh worker');
  });

  await test('stop right after every file landed (model still initialising) removes them; a model cached before the load stays', async () => {
    const files = ['config.json', 'tokenizer.json', 'tokenizer_config.json', 'onnx/model_quantized.onnx'];
    for (const before of [false, true]) {
      const { L, ctx } = load({ sb: fakeSB() });
      const entries = new Set(before ? files.map(f => `https://huggingface.co/${L.CLASSIFIER.repo}/resolve/main/${f}`) : []);
      ctx.caches = { open: async () => ({ match: async u => entries.has(u) ? {} : undefined, keys: async () => [...entries].map(url => ({ url })), delete: async r => entries.delete(r.url) }) };
      L.enable('classifier').catch(() => {}); await tick();
      for (const f of files) entries.add(`https://huggingface.co/${L.CLASSIFIER.repo}/resolve/main/${f}`);
      await L.disable('classifier');
      assert.strictEqual(entries.size, before ? 4 : 0, before ? 'kept the earlier cached model' : 'dropped the files this load fetched');
    }
  });

  await test('a link-only check during a download still shows Stop download', () => {
    const { L } = load({ sb: fakeSB() });
    L.setCurrent({ id: 'c0', text: 'Send the OTP now' }); L.enable('classifier').catch(() => {});
    L.setCurrent({ id: 'c1', text: '', urls: ['https://example.test'] });
    assert.match(L.classifierHtml(), /data-ail="stop-classifier"/);
  });

  await test('a check without message text offers no Deeper check button', () => {
    const { L } = load({ sb: fakeSB() });
    L.setCurrent({ id: 'c1', text: '', urls: ['https://example.test'] });
    assert.doesNotMatch(L.classifierHtml(), /data-ail="on-classifier"/);
    assert.match(L.classifierHtml(), /no text to read/);
    L.setCurrent({ id: 'c2', text: 'Send the OTP now' });
    assert.match(L.classifierHtml(), /Deeper check \(downloads 343 MB once, runs on this device\)/);
  });

  await test('held-out set is labelled both ways in all three languages', () => {
    const H = require('./fixtures/ai-heldout.js');
    assert.ok(H.length >= 50);
    assert.ok(H.every(([y, t]) => (y === 0 || y === 1) && typeof t === 'string' && t.length > 5));
    for (const y of [0, 1]) { const t = H.filter(r => r[0] === y).map(r => r[1]); assert.ok(t.some(x => /[\u0980-\u09FF]/.test(x)), 'Bangla ' + y); }
  });

  if (failed) { console.log(`\n${failed} failed`); process.exit(1); }
})();
