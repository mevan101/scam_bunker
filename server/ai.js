// /api/ai/* — the local app's AI provider (server.js detectProvider / llm) as a ScamBunker.ai provider:
// generate (explain, agent team) and classify (strict JSON verdict, public/shared/ai-prompt.js). Rate-limited.
const P = require('../public/shared/ai-prompt');

function createLimiter(perMinute, now = () => Date.now()) {
  let hits = [];
  return () => { const t = now(); hits = hits.filter(x => t - x < 60000); if (hits.length >= perMinute) return false; hits.push(t); return true; };
}
const fail = (status, message, code) => Object.assign(new Error(message), { status, code });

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
      async '/api/ai/generate'(body = {}) {
        ready();
        const prompt = str(body.prompt, 60000); if (!prompt.trim()) throw fail(400, 'Nothing to send to the AI.', 'empty');
        const maxTokens = Math.min(4000, Math.max(50, +body.maxTokens || 1200));
        const text = await llm({ system: str(body.system, 20000) || undefined, content: [{ type: 'text', text: prompt }], maxTokens });
        return { text, model: provider().agentModel || '' };
      },
      async '/api/ai/classify'(body = {}) {
        ready();
        const [sys, user] = P.classifyMessages(str(body.text, P.MAX_TEXT), { lang: body.lang });
        const raw = await llm({ system: sys.content, content: [{ type: 'text', text: user.content }], maxTokens: 300 });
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

module.exports = { create, createLimiter, omniroute };
