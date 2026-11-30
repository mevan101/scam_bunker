// Scam Bunker — on-device AI worker (module worker started by public/ai-local.js).
// Loads transformers.js from jsDelivr (exact pinned version) only when the page asks for a model, i.e. after the user
// turned on-device AI on. Model files come from huggingface.co and stay in the browser Cache API ('transformers-cache'),
// so later checks work without downloading again. Inference runs here so the page never freezes.
// Nothing the user checks leaves this worker: it only fetches the library and the model weights.
const TRANSFORMERS = 'https://cdn.jsdelivr.net/npm/@huggingface/transformers@4.3.2/dist/transformers.min.js';
const MAX_CHARS = 4000;
let lib = null;
const aborter = new AbortController();
const pipes = {}; // kind -> Promise<pipeline>

async function library() {
  if (!lib) {
    lib = await import(TRANSFORMERS);
    lib.env.allowLocalModels = false;
    // Cache Storage only exists in secure contexts (https, localhost); on a plain-http LAN address run uncached.
    lib.env.useBrowserCache = typeof caches !== 'undefined';
    // Every model fetch carries this signal, so "Stop" aborts a download in progress.
    const base = lib.env.fetch || fetch.bind(self);
    lib.env.fetch = (url, init = {}) => base(url, { ...init, signal: aborter.signal });
  }
  return lib;
}

function load(kind, spec) {
  if (!pipes[kind]) {
    pipes[kind] = (async () => {
      const { pipeline } = await library();
      const task = kind === 'explainer' ? 'text-generation' : 'text-classification';
      return pipeline(task, spec.repo, {
        dtype: spec.dtype,
        ...(spec.device ? { device: spec.device } : {}),
        progress_callback: p => {
          if (p.status === 'progress_total') self.postMessage({ type: 'progress', kind, loaded: p.loaded, total: p.total });
        }
      });
    })();
    pipes[kind].catch(() => { delete pipes[kind]; }); // let a later click retry after a network error
  }
  return pipes[kind];
}

self.onmessage = async e => {
  const { id, type, kind, spec, text, messages, maxTokens } = e.data || {};
  try {
    let result = null;
    if (type === 'abort') {
      // Abort every fetch (an unfinished Cache API write then fails instead of storing the model), let the loads settle, then confirm.
      aborter.abort();
      await Promise.race([Promise.allSettled(Object.values(pipes)), new Promise(r => setTimeout(r, 1500))]);
      self.postMessage({ type: 'aborted' });
      return;
    }
    if (type === 'load') { await load(kind, spec); result = true; }
    else if (type === 'classify') {
      const clf = await load('classifier', spec);
      result = await clf(String(text || '').slice(0, MAX_CHARS), { top_k: null });
    } else if (type === 'generate') {
      const gen = await load('explainer', spec);
      const out = await gen(messages, { max_new_tokens: maxTokens || 160, do_sample: false });
      const g = out && out[0] && out[0].generated_text;
      result = Array.isArray(g) ? String((g[g.length - 1] || {}).content || '') : String(g || '');
    } else throw new Error('unknown request ' + type);
    self.postMessage({ id, ok: true, result });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String((err && err.message) || err) });
  }
};
