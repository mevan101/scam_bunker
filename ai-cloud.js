// Scam Bunker — cloud and local AI models with the user's OWN key (docs/PRODUCT.md "AI in the platform").
// Every preset is off until the user turns it on. Keys stay in this browser (localStorage) and go only to the
// provider itself, never to Scam Bunker. Also registers the local app's server provider (server.js llm()).
// Pure helpers (presets, request building, rate limiter, error copy) are exported as window.ScamBunkerAICloud.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;
  const P = () => root.ScamBunkerAIPrompt || (typeof require === 'function' ? require('./shared/ai-prompt.js') : null);

  // Checked against each provider's docs and a CORS preflight from https://mevan101.github.io on 2026-11-30.
  // status: ok (browser-direct) · server (local app only, via .env).
  // Order follows docs/LANDSCAPE.md: Groq (no retention by default), Cerebras, OpenRouter with the "no data
  // collection" filter, Gemini (with a plain warning), then Ollama on this computer. Cerebras, Mistral and Cloudflare
  // are local-app only (.env): a live browser test on 2026-12-01 showed Cerebras and Cloudflare responses without
  // Access-Control-Allow-Origin. GitHub Models was retired on 30 July 2026 and is not offered.
  const PRESETS = [
    { id: 'omniroute', label: 'OmniRoute (your own gateway)', base: 'http://localhost:20128/v1', model: 'auto', models: ['auto'], rpm: 30, keyUrl: 'http://localhost:20128/dashboard', keyLabel: 'Open your OmniRoute dashboard to create a key', editBase: true, listModels: true, json: true, status: 'ok', kind: 'cloud',
      limits: 'Free and self-hosted (MIT). With the model “auto” it moves to the next free tier you connected when one runs out.',
      policy: 'Your case goes to whichever provider OmniRoute picks. Build your combo from providers that don\'t train on prompts (e.g. Groq, Cerebras), and only use official API keys — don\'t route through connections that reuse a chat subscription or another tool\'s login.',
      note: 'To use it from this website: in OmniRoute open Dashboard → Security → CORS Allowed Origins and add https://mevan101.github.io (or start it with CORS_ALLOWED_ORIGINS=https://mevan101.github.io), then allow Chrome’s prompt to access devices on your local network. A remote OmniRoute must use an https:// address.',
      policyUrl: 'https://github.com/cheaper-inference/omniroute' },
    { id: 'groq', label: 'Groq', base: 'https://api.groq.com/openai/v1', model: 'openai/gpt-oss-20b', models: ['openai/gpt-oss-20b', 'openai/gpt-oss-120b', 'qwen/qwen3.8-27b'], rpm: 30, keyUrl: 'https://console.groq.com/keys', json: true, status: 'ok',
      limits: 'Free plan: 30 requests a minute and 1,000 a day for these models.',
      policy: 'Groq does not keep what you send by default, apart from logs kept up to 30 days to fix problems or stop abuse.', policyUrl: 'https://console.groq.com/docs/your-data' },
    { id: 'cerebras', label: 'Cerebras', base: 'https://api.cerebras.ai/v1', model: 'gpt-oss-120b', models: ['gpt-oss-120b', 'qwen-3.8-27b'], rpm: 5, keyUrl: 'https://cloud.cerebras.ai/', json: true, status: 'server',
      limits: 'Free trial: $5 of credits, then pay as you go; 5 requests a minute for gpt-oss-120b.',
      policy: 'Cerebras says it does not keep what you send or the answers.',
      note: 'Local app only for now (its answers do not allow web pages to read them): set LLM_BASE_URL=https://api.cerebras.ai/v1, LLM_API_KEY and LLM_MODEL=gpt-oss-120b in .env.', policyUrl: 'https://www.cerebras.ai/privacy-policy' },
    { id: 'openrouter', label: 'OpenRouter (free models)', base: 'https://openrouter.ai/api/v1', model: 'google/gemma-4-31b-it:free', models: ['google/gemma-4-31b-it:free', 'google/gemma-4-26b-a4b-it:free', 'nvidia/nemotron-3.5-lightning:free'], rpm: 20, keyUrl: 'https://openrouter.ai/settings/keys', json: true, status: 'ok', noTraining: true,
      limits: 'Models ending in “:free”: 20 requests a minute and 50 a day (1,000 a day once you have bought $10 of credits).',
      policy: 'OpenRouter keeps nothing unless you opt in, and Scam Bunker asks it to use only providers that do not store or train on what you send.',
      note: 'If a free model has no such provider, OpenRouter refuses the request; pick another free model.', policyUrl: 'https://openrouter.ai/docs/guides/privacy/data-collection' },
    { id: 'gemini', label: 'Google Gemini', base: 'https://generativelanguage.googleapis.com/v1beta/openai', model: 'gemini-3.5-flash-lite', models: ['gemini-3.5-flash-lite', 'gemini-3.6-flash', 'gemini-4-hydrogen'], rpm: 5, keyUrl: 'https://aistudio.google.com/apikey', json: true, status: 'ok', warn: true,
      limits: 'Free tier: a few requests a minute and a daily cap that depends on the model (see your limits in Google AI Studio).',
      policy: 'Warning: on the free tier Google may use what you send to train and improve its products, and human reviewers may read it, everywhere except the EEA, the UK and Switzerland (so this includes Bangladesh).', policyUrl: 'https://ai.google.dev/gemini-api/terms' },
    { id: 'ollama', label: 'Ollama (on your computer)', base: 'http://localhost:11434/v1', model: 'gemma3', models: ['gemma3', 'llama3.2', 'qwen3'], rpm: 60, noKey: true, editBase: true, json: true, status: 'ok', kind: 'local',
      limits: 'Free and unlimited: it runs on your own computer (install from ollama.com, then run “ollama pull gemma3”).',
      policy: 'Nothing leaves your computer.',
      note: 'The hosted site needs Ollama started with OLLAMA_ORIGINS=https://mevan101.github.io.', policyUrl: 'https://docs.ollama.com/faq' },
    { id: 'mistral', label: 'Mistral', base: 'https://api.mistral.ai/v1', model: 'mistral-small-latest', models: [], rpm: 10, status: 'server',
      limits: 'Mistral’s free mode no longer includes API use: requests fail until you add prepaid credits.',
      policy: 'In free mode Mistral may use what you send to train its models unless you opt out.',
      note: 'Local app only: set LLM_BASE_URL=https://api.mistral.ai/v1, LLM_API_KEY and LLM_MODEL in .env.', policyUrl: 'https://help.mistral.ai/en/articles/347617-do-you-use-my-user-data-to-train-your-artificial-intelligence-models' },
    { id: 'cloudflare', label: 'Cloudflare Workers AI', base: 'https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1', model: '@cf/meta/llama-3.1-8b-instruct', models: [], rpm: 30, status: 'server',
      limits: 'Free: 10,000 “neurons” of use a day.',
      policy: 'Cloudflare says it does not keep what you send after answering and does not train on it.',
      note: 'Local app only (its API does not accept requests from web pages): set LLM_BASE_URL=https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1, LLM_API_KEY and LLM_MODEL in .env.', policyUrl: 'https://developers.cloudflare.com/workers-ai/platform/data-usage/' },
  ];
  const usable = p => p.status === 'ok';

  // ---------- Request building (pure) ----------
  function buildRequest(preset, cfg, messages, opts = {}) {
    cfg = cfg || {};
    const base = String((preset.editBase && cfg.base) || preset.base).replace(/\/+$/, '').replace('{account}', encodeURIComponent(cfg.account || ''));
    if (!/^https?:\/\//i.test(base)) throw new Error(`${preset.label}: the address must start with http:// or https://`);
    if (preset.editBase) {
      let u; try { u = new URL(base); } catch { throw new Error(`${preset.label}: that address doesn’t look right. Check it in AI settings.`); }
      if (u.protocol === 'http:' && !/^(localhost|127\.0\.0\.1|\[::1\])$/i.test(u.hostname)) throw new Error(`${preset.label}: use an https:// address. Plain http:// only works for this computer (localhost).`);
    }
    const headers = { 'Content-Type': 'application/json' };
    if (!preset.noKey) { if (!cfg.key) throw new Error(`Add your ${preset.label} key in AI settings first.`); headers.Authorization = `Bearer ${cfg.key}`; }
    if (preset.id === 'openrouter') { headers['X-Title'] = 'Scam Bunker'; }
    const body = { model: cfg.model || preset.model, messages, max_tokens: opts.maxTokens || 800, temperature: opts.temperature ?? 0.1, stream: false };
    if (opts.json && preset.json) body.response_format = { type: 'json_object' };
    if (preset.noTraining) body.provider = { data_collection: 'deny' };
    return { url: `${base}/chat/completions`, init: { method: 'POST', headers, body: JSON.stringify(body), credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error' } };
  }

  // GET <base>/models with the same key: fills the model picker (OmniRoute lists its models and combos there).
  function modelsRequest(preset, cfg) {
    const { url, init } = buildRequest(preset, cfg, [], {});
    const { body, ...rest } = init, headers = { ...init.headers }; delete headers['Content-Type'];
    return { url: url.replace(/\/chat\/completions$/, '/models'), init: { ...rest, method: 'GET', headers } };
  }
  function parseModels(j) {
    const ids = (Array.isArray(j && j.data) ? j.data : []).map(m => (m && typeof m.id === 'string' ? m.id.trim() : '')).filter(Boolean);
    return [...new Set(['auto', ...ids])].slice(0, 300);
  }
  async function listModels(preset, cfg, deps = {}) {
    const doFetch = deps.fetch || root.fetch.bind(root), { url, init } = modelsRequest(preset, cfg);
    let r;
    try { r = await doFetch(url, { ...init, signal: AbortSignal.timeout(15000) }); }
    catch (e) { throw new Error(plainError(preset, /Timeout|Abort/.test(e?.name) ? { timeout: true } : { network: true })); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(plainError(preset, { status: r.status, message: j?.error?.message || '' }));
    return parseModels(j);
  }

  // Plain-language errors. Never a stack trace.
  function plainError(preset, { status, message, model, network, timeout } = {}) {
    const n = preset.label;
    if (timeout) return `${n} took too long to answer. Try again.`;
    if (network) return preset.id === 'ollama' ? `Couldn’t reach Ollama. Is it running on this computer? ${preset.note}` : `Couldn’t reach ${n} from this browser. Check your connection and try again.`;
    if (status === 401 || status === 403) return `${n} didn’t accept the key. Check it in AI settings.`;
    if (status === 402) return `${n} says this account has no free API use left. It asks for credits.`;
    if (status === 404) return `${n} doesn’t offer the model “${model}”. Pick another model in AI settings.`;
    if (status === 429) return `${n}’s free limit is used up for now. Wait a minute and try again.`;
    if (status >= 500) return `${n} had a problem on its side (error ${status}). Try again later.`;
    return `${n} refused the request (error ${status})${message ? `: ${String(message).slice(0, 140)}` : ''}.`;
  }

  // ---------- Rate limiter: requests to one provider are spaced to its free per-minute limit ----------
  function createLimiter(rpm, { now = () => Date.now(), sleep = ms => new Promise(r => setTimeout(r, ms)) } = {}) {
    const gap = Math.ceil(60000 / Math.max(1, rpm || 1)); let next = 0, chain = Promise.resolve();
    return function schedule(fn) {
      const run = chain.then(async () => { const wait = next - now(); if (wait > 0) await sleep(wait); next = now() + gap; return fn(); });
      chain = run.catch(() => { }); return run;
    };
  }

  async function chat(preset, cfg, messages, opts = {}, deps = {}) {
    const doFetch = deps.fetch || root.fetch.bind(root), sleep = deps.sleep || (ms => new Promise(r => setTimeout(r, ms)));
    const model = (cfg && cfg.model) || preset.model;
    let json = !!opts.json;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (deps.guard) deps.guard(); // re-checked before every send, including retries
      if (opts.signal?.aborted) throw Object.assign(new Error('Cancelled.'), { code: 'cancelled' });
      const { url, init } = buildRequest(preset, cfg, messages, { ...opts, json });
      const ts = AbortSignal.timeout(opts.timeoutMs || 90000);
      const sig = opts.signal && typeof AbortSignal.any === 'function' ? AbortSignal.any([ts, opts.signal]) : ts;
      let r;
      try { r = await doFetch(url, { ...init, signal: sig }); }
      catch (e) {
        if (opts.signal?.aborted) throw Object.assign(new Error('Cancelled.'), { code: 'cancelled' });
        if (/Timeout|Abort/.test(e?.name)) throw Object.assign(new Error(plainError(preset, { timeout: true })), { code: 'timeout' });
        throw new Error(plainError(preset, { network: true }));
      }
      const j = await r.json().catch(() => ({}));
      if (r.ok) { const t = j?.choices?.[0]?.message?.content; if (typeof t === 'string' && t.trim()) return t; throw new Error(`${preset.label} sent an empty answer. Try again or pick another model.`); }
      const msg = j?.error?.message || (typeof j?.error === 'string' ? j.error : '') || j?.message || '';
      if (r.status === 400 && json && /response_format|json/i.test(msg)) { json = false; continue; } // model can't do JSON mode: ask in plain text
      const retry = +(r.headers?.get?.('retry-after') || 0);
      if (r.status === 429 && attempt === 0 && retry > 0 && retry <= 20) { await sleep(retry * 1000); continue; }
      throw new Error(plainError(preset, { status: r.status, message: msg, model }));
    }
    throw new Error(plainError(preset, { status: 400, model }));
  }

  const onThisComputer = base => { try { return /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(new URL(base).hostname); } catch { return false; } };
  // A provider object for ScamBunker.ai.register.
  function makeProvider(preset, getCfg, deps = {}) {
    const limit = createLimiter(preset.rpm, deps);
    // Checked right before each request, so turning a provider off stops what is queued.
    const guard = () => { const c = getCfg(); if (!c.enabled || !usable(preset)) throw new Error(`${preset.label} is turned off, so nothing was sent.`); };
    return {
      // An address the person typed (Ollama on another machine) is a remote provider, so it needs consent like any cloud.
      id: `cloud:${preset.id}`, label: preset.label, kind: preset.kind || 'cloud', isLocal: () => preset.kind === 'local' && onThisComputer((preset.editBase && getCfg().base) || preset.base), capabilities: ['classify', 'explain'], preset: preset.id,
      model: () => getCfg().model || preset.model,
      available: async () => { const c = getCfg(); return usable(preset) && !!c.enabled && (preset.noKey || !!c.key) && (!preset.account || !!c.account); },
      async classify(text, o = {}) {
        const raw = await limit(() => guard() || chat(preset, getCfg(), P().classifyMessages(text, o), { json: true, maxTokens: 300, timeoutMs: o.timeoutMs || 30000, signal: o.signal }, { ...deps, guard }));
        const v = P().parseClassify(raw); if (!v) throw new Error(`${preset.label} did not answer in the expected format.`);
        return { ...v, model: getCfg().model || preset.model };
      },
      generate: (prompt, o = {}) => limit(() => guard() || chat(preset, getCfg(), [...(o.system ? [{ role: 'system', content: o.system }] : []), { role: 'user', content: prompt }], { maxTokens: o.maxTokens || 1200, temperature: 0.2, timeoutMs: o.timeoutMs || 90000, signal: o.signal }, { ...deps, guard })),
    };
  }

  // The hosted site shows only presets that work from a web page: nothing visible that only needs the local app.
  const shownPresets = isStatic => PRESETS.filter(p => !isStatic || p.status !== 'server');
  root.ScamBunkerAICloud = { PRESETS, shownPresets, buildRequest, modelsRequest, parseModels, listModels, plainError, createLimiter, chat, makeProvider, usable };
  const SB = root.ScamBunker;
  if (typeof document === 'undefined' || !SB || !SB.ai) return;

  // ---------- Settings (this browser only) ----------
  const KEY = 'scambunker.ai.cloud', esc = SB.esc, $ = s => document.querySelector(s);
  const all = () => SB.store.get(KEY, {}) || {};
  const cfgOf = id => all()[id] || {};
  const save = (id, patch) => { const a = all(); a[id] = { ...(a[id] || {}), ...patch }; SB.store.set(KEY, a); document.dispatchEvent(new CustomEvent('sb:ai-change')); };
  PRESETS.filter(usable).forEach(p => SB.ai.register(makeProvider(p, () => cfgOf(p.id))));

  // The local app's provider (server.js detectProvider / llm): available, but NOT consented until the user approves.
  document.addEventListener('sb:ready', () => {
    const s = SB.server(); if (SB.isStatic() || !s.ai) return;
    SB.ai.register({
      id: 'server',
      label: s.local ? 'an AI model on this computer' : `Local app (${s.provider})`,
      shortLabel: s.local ? 'an AI model on this computer' : s.provider,
      kind: s.local ? 'local' : 'cloud',
      via: 'server',
      needsConsent: true,
      consented: () => !!root.ScamBunkerAI?.isServerConsented?.(),
      setConsented: v => root.ScamBunkerAI?.setServerConsent?.(v),
      capabilities: ['classify', 'explain'],
      model: s.agentModel || '',
      available: async () => !SB.isStatic() && !!SB.server().ai,
      async classify(text, o = {}) { return SB.post('/api/ai/classify', { text, lang: o.lang }, { timeoutMs: o.timeoutMs || 30000, signal: o.signal }); },
      async generate(prompt, o = {}) { return (await SB.post('/api/ai/generate', { prompt, system: o.system, maxTokens: o.maxTokens }, { timeoutMs: o.timeoutMs || 90000, signal: o.signal })).text; },
    });
    refresh();
  });

  // Which provider the agent team and "Ask … about this" use: the chosen one if it is on, else the best available.
  async function teamProvider() { const pid = SB.ai.prefer(); const p = pid && SB.ai.get(pid); if (p && await p.available()) return p; return SB.ai.best('explain'); }
  let teamLabel = '';
  async function refresh() {
    const p = await teamProvider(); teamLabel = p ? p.label : '';
    document.querySelectorAll('[data-ai-team]').forEach(b => { if (!b.disabled) b.textContent = teamText(b); b.hidden = !teamLabel; });
    if (SB.mode?.() === 'simple' && SB.current) SB.renderAll();
  }
  const teamText = b => b.dataset.aiTeam === 'simple' ? `Ask ${teamLabel} about this` : `Run agent team with ${teamLabel}`;
  document.addEventListener('sb:ai-change', () => { refresh(); });

  // Simple result footer (public/simple.js calls ScamBunker.aiFooter).
  SB.aiFooter = () => `${teamLabel ? `<button type="button" class="ghost s-btn" data-ai-team="simple">${esc(`Ask ${teamLabel} about this`)}</button>` : ''}<button type="button" class="ghost s-btn" data-ai-settings>${esc(root.ScamBunkerI18n ? root.ScamBunkerI18n.tx('ai.settings', 'AI settings') : 'AI settings')}</button>`;

  // Investigator: AI settings in the tools bar, agent team in the report bar.
  const nav = $('.inv-bar .actions');
  if (nav) nav.insertAdjacentHTML('beforeend', '<button class="ghost" id="btn-ai" data-ai-settings aria-haspopup="dialog">AI settings</button>');
  const ra = $('#report .report-actions');
  if (ra) ra.insertAdjacentHTML('afterbegin', '<button class="ghost" data-ai-team="investigator" hidden></button>');

  let teamCtrl = null;
  document.addEventListener('click', async e => {
    if (e.target.closest('[data-ai-settings]')) { e.preventDefault(); openSettings(e.target.closest('[data-ai-settings]')); return; }
    if (e.target.closest('[data-ai-team-cancel]')) {
      e.preventDefault();
      if (teamCtrl) { try { teamCtrl.abort(); } catch { } }
      return;
    }
    const b = e.target.closest('[data-ai-team]'); if (!b || b.disabled) return;
    const c = SB.current; if (!c) return;
    const p = await teamProvider(); if (!p) { SB.toast('No AI model is turned on. Open AI settings to add one.'); return; }
    const ctrl = new AbortController();
    teamCtrl = ctrl;
    const buttons = [...document.querySelectorAll('[data-ai-team]')];
    buttons.forEach(x => {
      x.disabled = true;
      x.textContent = 'The agent team is working…';
      if (!x.nextElementSibling?.matches?.('[data-ai-team-cancel]')) {
        x.insertAdjacentHTML('afterend', '<button type="button" class="ghost sm" data-ai-team-cancel>Cancel</button>');
      }
    });
    try {
      const fresh = await SB.ai.runTeam(c, p, m => SB.toast(m), { signal: ctrl.signal });
      SB.toast(fresh ? `${p.label}’s agent team has given its verdict` : `${p.label} answered, but without a clear verdict. See the Agents section`);
    } catch (err) { SB.toast(err.message || 'The agent team could not finish. Please try again.'); }
    finally {
      if (teamCtrl === ctrl) teamCtrl = null;
      document.querySelectorAll('[data-ai-team-cancel]').forEach(x => x.remove());
      document.querySelectorAll('[data-ai-team]').forEach(x => { x.disabled = false; x.textContent = teamText(x); });
    }
  });

  // ---------- AI settings dialog ----------
  const css = document.createElement('style');
  css.textContent = `.ai-dlg form{gap:var(--s4)}.ai-dlg fieldset.box{display:grid;gap:var(--s2);margin:0}.ai-dlg legend{font-weight:600;padding:0 4px}.ai-dlg p{margin:0;font-size:var(--fs-md);line-height:1.5}.ai-dlg .ai-policy{color:var(--ink)}.ai-dlg .ai-limits,.ai-dlg .ai-note{color:var(--muted)}.ai-dlg .row{gap:var(--s2)}.ai-dlg .field{margin-bottom:0}.ai-dlg .ai-on{display:flex;gap:var(--s2);align-items:flex-start;font-size:var(--fs-md)}.ai-dlg .ai-on input{flex:none;margin-top:2px}.ai-dlg .ai-btns{display:flex;flex-wrap:wrap;gap:var(--s2);align-items:center}.ai-dlg .ai-st{font-size:var(--fs-md);color:var(--ink-2);min-height:1.2em}.ai-dlg .ai-warn{border-left:3px solid var(--amber);padding-left:var(--s2)}`;
  document.head.appendChild(css);

  let dlg = null, opener = null;
  function presetHtml(p) {
    const c = cfgOf(p.id), id = `ai-${p.id}`;
    const sends = `Sends the text of each message you check (typed or pasted, never text read from an image) and any link in it to ${p.label}. The agent team and “Ask … about this” also send the findings.`;
    const fields = !usable(p) ? '' : `
      <div class="row">
        ${p.noKey ? '' : `<label class="field grow"><span>${esc(p.label)} API key</span><input type="password" id="${id}-key" data-f="key" value="${esc(c.key || '')}" autocomplete="off" spellcheck="false"></label>`}
        ${p.account ? `<label class="field"><span>Account ID</span><input id="${id}-acct" data-f="account" value="${esc(c.account || '')}" autocomplete="off"></label>` : ''}
        ${p.editBase ? `<label class="field grow"><span>Address</span><input type="url" id="${id}-base" data-f="base" value="${esc(c.base || p.base)}" autocomplete="off"></label>` : ''}
        <label class="field"><span>Model</span><input id="${id}-model" data-f="model" list="${id}-models" value="${esc(c.model || p.model)}" autocomplete="off" spellcheck="false"></label>
        <datalist id="${id}-models">${p.models.map(m => `<option value="${esc(m)}"></option>`).join('')}</datalist>
      </div>
      <label class="ai-on"><input type="checkbox" data-f="enabled" ${c.enabled ? 'checked' : ''}><span><b>Use ${esc(p.label)}.</b> ${esc(sends)}</span></label>
      <div class="ai-btns">
        <button type="button" class="ghost sm" data-ai-test>Test the connection</button>
        ${p.listModels ? '<button type="button" class="ghost sm" data-ai-models>Load models and combos</button>' : ''}
        ${p.noKey ? '' : `<a href="${esc(p.keyUrl)}" target="_blank" rel="noopener noreferrer">${esc(p.keyLabel || 'Get a free key')}<span class="sr-only"> from ${esc(p.label)} (opens in a new tab)</span></a>`}
        ${c.key ? `<button type="button" class="link" data-ai-forget>Forget this key</button>` : ''}
      </div>
      <p class="ai-st" role="status" aria-live="polite"></p>`;
    return `<fieldset class="box" data-preset="${p.id}"><legend>${esc(p.label)}${p.status === 'server' ? ' (local app only)' : ''}</legend>
      <p class="ai-policy${p.warn ? ' ai-warn' : ''}"><b>Your data:</b> ${esc(p.policy)} <a href="${esc(p.policyUrl)}" target="_blank" rel="noopener noreferrer">Policy<span class="sr-only"> of ${esc(p.label)} (opens in a new tab)</span></a></p>
      <p class="ai-limits">${esc(p.limits)}</p>${p.note ? `<p class="ai-note">${esc(p.note)}</p>` : ''}${fields}</fieldset>`;
  }
  async function preferHtml() {
    const list = (await SB.ai.available('explain')), cur = SB.ai.prefer() || '';
    return `<label class="field"><span>Use for the agent team and “Ask … about this”</span><select id="ai-prefer"><option value="">Automatic (on-device first)</option>${list.map(p => `<option value="${esc(p.id)}" ${p.id === cur ? 'selected' : ''}>${esc(p.label)}</option>`).join('')}</select></label>`;
  }
  function serverPresetHtml() {
    const s = SB.server();
    if (SB.isStatic() || !s.ai) return '';
    const on = !!root.ScamBunkerAI?.isServerConsented?.();
    const whereTxt = s.local ? 'Runs on this computer (nothing leaves your computer).' : `Sends message text (with contacts removed) to ${s.provider} (leaves this device).`;
    return `<fieldset class="box" data-server-ai><legend>${esc(s.local ? `AI model on this computer (${s.provider})` : `${s.provider} (configured in .env)`)}</legend>
      <p class="ai-policy"><b>Your data:</b> ${esc(whereTxt)}</p>
      <label class="ai-on"><input type="checkbox" id="ai-server-consent" ${on ? 'checked' : ''}><span><b>Allow Scam Bunker to use ${esc(s.local ? 'the AI model on this computer' : s.provider)}.</b> Off by default until you approve it.</span></label>
    </fieldset>`;
  }
  async function render() {
    dlg.querySelector('#ai-body').innerHTML = `${await preferHtml()}${serverPresetHtml()}${shownPresets(SB.isStatic()).map(presetHtml).join('')}`;
  }
  async function openSettings(from) {
    opener = from || null;
    if (!dlg) {
      dlg = document.createElement('dialog'); dlg.id = 'dlg-ai'; dlg.className = 'drawer ai-dlg'; dlg.setAttribute('aria-labelledby', 'ai-h');
      dlg.innerHTML = `<form method="dialog"><header role="none"><h3 id="ai-h">AI settings</h3><button class="x" value="close" aria-label="Close">×</button></header>
        <p class="muted">Optional. Scam Bunker works without AI. You can add a free AI model with your own key for a second opinion and to run the agent team. Every model is off until you turn it on. Keys are kept only in this browser and are sent only to that provider, never to Scam Bunker.${SB.isStatic() ? '' : ' A provider configured in .env also stays off until you approve it.'}</p>
        <div id="ai-body"></div><footer role="none"><span></span><button class="primary sm" value="close">Done</button></footer></form>`;
      document.body.appendChild(dlg);
      dlg.addEventListener('close', () => { opener?.focus?.(); });
      dlg.addEventListener('change', e => {
        if (e.target.id === 'ai-prefer') { SB.ai.prefer(e.target.value || null); return; }
        if (e.target.id === 'ai-server-consent') { root.ScamBunkerAI?.setServerConsent?.(e.target.checked); return; }
        const fs = e.target.closest('[data-preset]'), f = e.target.dataset.f; if (!fs || !f) return;
        save(fs.dataset.preset, { [f]: f === 'enabled' ? e.target.checked : e.target.value.trim() });
        if (f === 'enabled' || f === 'key') render().then(() => dlg.querySelector(`[data-preset="${fs.dataset.preset}"] [data-f="${f}"]`)?.focus());
      });
      dlg.addEventListener('click', async e => {
        const fs = e.target.closest('[data-preset]'); if (!fs) return;
        const p = PRESETS.find(x => x.id === fs.dataset.preset), st = fs.querySelector('.ai-st');
        if (e.target.closest('[data-ai-forget]')) { save(p.id, { key: '', enabled: false }); await render(); dlg.querySelector(`[data-preset="${p.id}"] [data-f="key"]`)?.focus(); SB.toast(`${p.label} key removed from this browser`); return; }
        const mb = e.target.closest('[data-ai-models]');
        if (mb) {
          fs.querySelectorAll('[data-f]').forEach(i => { if (i.dataset.f !== 'enabled') save(p.id, { [i.dataset.f]: i.value.trim() }); });
          mb.disabled = true; st.textContent = `Asking ${p.label} for its models…`;
          try { const ids = await listModels(p, cfgOf(p.id)); fs.querySelector('datalist').innerHTML = ids.map(m => `<option value="${esc(m)}"></option>`).join(''); st.textContent = `${ids.length} models and combos loaded. Pick one in the Model box, or keep “auto”.`; }
          catch (err) { st.textContent = err.message; }
          finally { mb.disabled = false; }
          return;
        }
        const tb = e.target.closest('[data-ai-test]'); if (!tb) return;
        fs.querySelectorAll('[data-f]').forEach(i => { if (i.dataset.f !== 'enabled') save(p.id, { [i.dataset.f]: i.value.trim() }); });
        tb.disabled = true; st.textContent = `Asking ${p.label}…`;
        try { await chat(p, cfgOf(p.id), [{ role: 'user', content: 'Reply with the single word OK.' }], { maxTokens: 20, timeoutMs: 30000 }); st.textContent = `Connected to ${p.label}.${cfgOf(p.id).enabled ? '' : ' Tick “Use” to turn it on.'}`; }
        catch (err) { st.textContent = err.message; }
        finally { tb.disabled = false; }
      });
    }
    await render();
    if (!dlg.open) dlg.showModal();
  }
  SB.aiSettings = openSettings;
  refresh();
})();
