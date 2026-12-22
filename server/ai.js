// /api/ai/* — the local app's AI provider (server.js detectProvider / llm) as a ScamBunker.ai provider:
// generate (explain, agent team) and classify (strict JSON verdict, public/shared/ai-prompt.js). Rate-limited.
const P = require('../public/shared/ai-prompt');

function createLimiter(perMinute, now = () => Date.now()) {
  let hits = [];
  return () => { const t = now(); hits = hits.filter(x => t - x < 60000); if (hits.length >= perMinute) return false; hits.push(t); return true; };
}
const fail = (status, message, code) => Object.assign(new Error(message), { status, code });

const CLASSIFY_TIMEOUT_MS = () => Math.max(100, +process.env.AI_CLASSIFY_TIMEOUT_MS || 30000);
const AGENT_TIMEOUT_MS = () => Math.max(100, +process.env.AI_AGENT_TIMEOUT_MS || 90000);

// Map upstream AI provider HTTP/network/timeout errors to plain language (never raw "127.0.0.1 500" or "fetch failed").
function plainAiError({ status, err, label, local } = {}) {
  const who = local ? 'the AI model on this computer' : (label ? `the AI provider (${label})` : 'the AI provider');
  const name = err?.name || '', code = err?.cause?.code || err?.code || '';
  if (status === 504 || name === 'TimeoutError' || code === 'ABORT_ERR' || code === 'UND_ERR_HEADERS_TIMEOUT' || code === 'UND_ERR_BODY_TIMEOUT') {
    return fail(504, "The AI didn't answer in time. Your result above is from the built-in checks.", 'ai_timeout');
  }
  if (name === 'AbortError') return fail(499, 'AI request was cancelled.', 'ai_cancelled');
  if (err && !status) {
    if (local) return fail(502, "Couldn't reach the AI model on this computer. Check that it is running and try again.", 'ai_unreachable');
    return fail(502, `Couldn't reach ${who}. Check your connection and try again.`, 'ai_unreachable');
  }
  if (status === 401 || status === 403) return fail(502, `${who[0].toUpperCase() + who.slice(1)} didn't accept the API key. Check your .env settings.`, 'ai_auth');
  if (status === 402) return fail(502, `${who[0].toUpperCase() + who.slice(1)} says this account has no credits left.`, 'ai_credits');
  if (status === 404) return fail(502, `${who[0].toUpperCase() + who.slice(1)} couldn't find that model. Check the model name in .env.`, 'ai_model');
  if (status === 429) return fail(429, `${who[0].toUpperCase() + who.slice(1)} is busy or its rate limit was reached. Wait a minute and try again.`, 'ai_rate_limit');
  if (status >= 500) return fail(502, `${who[0].toUpperCase() + who.slice(1)} had a problem on its side. Try again in a moment.`, 'ai_upstream');
  if (status >= 400) return fail(502, `${who[0].toUpperCase() + who.slice(1)} couldn't handle that request. Try again.`, 'ai_bad_request');
  return fail(502, `${who[0].toUpperCase() + who.slice(1)} didn't return a usable answer. Try again.`, 'ai_error');
}

function create({ llm, provider, perMinute = +process.env.AI_RATE_PER_MIN || 30, now } = {}) {
  const allow = createLimiter(perMinute, now);
  const ready = () => {
    if (provider().kind === 'none') throw fail(400, 'No AI model is set up in the local app. Add one in AI settings, or set it up in .env.', 'no_provider');
    if (!allow()) throw fail(429, 'Too many AI requests in the last minute. Wait a moment and try again.', 'rate_limited');
  };
  const str = (v, n) => String(v == null ? '' : v).slice(0, n);
  return {
    createLimiter,
    routes: {
      async '/api/ai/generate'(body = {}, opts = {}) {
        ready();
        const prompt = str(body.prompt, 60000); if (!prompt.trim()) throw fail(400, 'Nothing to send to the AI.', 'empty');
        const maxTokens = Math.min(4000, Math.max(50, +body.maxTokens || 1200));
        const text = await llm({ system: str(body.system, 20000) || undefined, content: [{ type: 'text', text: prompt }], maxTokens, timeoutMs: AGENT_TIMEOUT_MS(), signal: opts.signal });
        return { text, model: provider().agentModel || '' };
      },
      async '/api/ai/classify'(body = {}, opts = {}) {
        ready();
        const [sys, user] = P.classifyMessages(str(body.text, P.MAX_TEXT), { lang: body.lang });
        const raw = await llm({ system: sys.content, content: [{ type: 'text', text: user.content }], maxTokens: 300, timeoutMs: CLASSIFY_TIMEOUT_MS(), signal: opts.signal });
        const v = P.parseClassify(raw);
        if (!v) throw fail(502, 'The AI did not answer in the expected format.', 'bad_answer');
        return { ...v, model: provider().agentModel || '' };
      },
    },
  };
}
// OmniRoute (self-hosted OpenAI-compatible gateway) is used only when OMNIROUTE_API_KEY is set: it is never probed
// or sent a case without a key.
function omniroute(env = process.env) {
  const key = env.OMNIROUTE_API_KEY; if (!key) return null;
  const base = (env.OMNIROUTE_URL || 'http://localhost:20128/v1').replace(/\/+$/, ''), m = env.OMNIROUTE_MODEL || 'auto';
  let u; try { u = new URL(base); } catch { u = null; }
  if (!u || !/^https?:$/.test(u.protocol) || (u.protocol === 'http:' && !/^(localhost|127\.0\.0\.1|\[::1\])$/i.test(u.hostname))) {
    console.warn('OMNIROUTE_URL must be https:// (plain http:// only for localhost); OmniRoute not used.'); return null;
  }
  return { kind: 'openai', label: `OmniRoute (${m})`, base, key, leadModel: env.DEDUCE_LEAD_MODEL || m, agentModel: m, vision: env.LLM_VISION === '1' };
}

module.exports = { create, createLimiter, omniroute, plainAiError, CLASSIFY_TIMEOUT_MS, AGENT_TIMEOUT_MS };
