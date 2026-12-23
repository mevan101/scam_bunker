// Scam Bunker — investigation server. Zero dependencies: `node server.js`
// AI provider (first match wins): ANTHROPIC_API_KEY · LLM_BASE_URL (+LLM_API_KEY, LLM_MODEL) for any OpenAI-compatible API
// (Groq, OpenRouter, LM Studio…) · a local Ollama, detected automatically. With none, the claude.ai handoff still works.
// Optional: FIRECRAWL_API_KEY (web fetch + corroboration search) · SERPAPI_API_KEY (automatic reverse image search)
// · ETHERSCAN_API_KEY · TRONGRID_API_KEY / TRONSCAN_API_KEY (optional, wallet lookups in server/osint.js)
const http = require('http');
const net = require('net');
const fs = require('fs');
const path = require('path');
const { guardedRequest, httpError } = require('./server/net-guard');
const html$ = require('./server/html-scan');
const provenance = require('./server/provenance');
const factcheck = require('./server/factcheck');
const corroborate = require('./server/corroborate');
const events = require('./server/events');
const osint = require('./server/osint');
const serverAi = require('./server/ai');
const feeds = require('./server/feeds');

const PORT = process.env.PORT || 4400;
const HOST = process.env.HOST || '127.0.0.1'; // localhost only by default, so others on your network can't spend your API key
const PUB = path.join(__dirname, 'public');
const ANTHROPIC_KEY = process.env.ANTHROPIC_API_KEY || '';
const ANTHROPIC_URL = (process.env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com').replace(/\/$/, '') + '/v1/messages';
const FIRECRAWL_KEY = process.env.FIRECRAWL_API_KEY || '';
const LLM_BASE_URL = (process.env.LLM_BASE_URL || '').replace(/\/$/, '');
const LLM_API_KEY = process.env.LLM_API_KEY || '';
const OLLAMA_URL = (process.env.OLLAMA_URL || 'http://127.0.0.1:11434').replace(/\/$/, '');

const isLocalHost = u => { try { return /^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|::1)$/i.test(new URL(u).hostname); } catch { return false; } };

// Resolved at startup by detectProvider()
const provider = { kind: 'none', label: 'none', leadModel: '', agentModel: '', vision: false, local: false };
async function detectProvider() {
  if (ANTHROPIC_KEY) {
    Object.assign(provider, { kind: 'anthropic', label: 'Claude API', vision: true, local: isLocalHost(ANTHROPIC_URL),
      leadModel: process.env.DEDUCE_LEAD_MODEL || 'claude-opus-5-5', agentModel: process.env.DEDUCE_AGENT_MODEL || 'claude-sonnet-5-5' });
  } else if (LLM_BASE_URL) {
    const m = process.env.LLM_MODEL || process.env.DEDUCE_AGENT_MODEL || '';
    const u = new URL(LLM_BASE_URL);
    const isGateway = u.port === '20128' || /omniroute/i.test(LLM_BASE_URL);
    Object.assign(provider, { kind: 'openai', label: isGateway ? `OmniRoute (${u.host})` : u.hostname, base: LLM_BASE_URL, key: LLM_API_KEY, local: !isGateway && isLocalHost(LLM_BASE_URL),
      leadModel: process.env.DEDUCE_LEAD_MODEL || m, agentModel: m, vision: process.env.LLM_VISION === '1' });
  } else if (serverAi.omniroute()) {
    Object.assign(provider, serverAi.omniroute(), { local: false });
  } else {
    try {
      const r = await fetch(`${OLLAMA_URL}/api/tags`, { signal: AbortSignal.timeout(1500) });
      const models = ((await r.json()).models || []).map(x => x.name);
      if (models.length) {
        const pref = process.env.OLLAMA_MODEL || models.find(n => /vision|llava|gemma3|qwen2\.5vl|minicpm-v|llama4/i.test(n)) || models[0];
        Object.assign(provider, { kind: 'openai', label: `Ollama (${pref})`, base: `${OLLAMA_URL}/v1`, key: 'ollama', local: isLocalHost(OLLAMA_URL),
          leadModel: pref, agentModel: pref, vision: /vision|llava|gemma3|vl|minicpm-v|llama4/i.test(pref) });
      }
    } catch { /* no local Ollama */ }
  }
}

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.json': 'application/json', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };

// ---------- Agent roster ----------
const { AGENTS, LEAD_BRIEF, caseFileText: sharedCaseFileText, buildHandoffPrompt } = require('./public/shared/prompt');


// ---------- Helpers ----------
// The page's own content policy is a <meta> tag in index.html, so the web version has it too; framing can only be refused here.
const SECURITY_HEADERS = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "frame-ancestors 'none'" };
const FIRECRAWL_TIMEOUT_MS = 30000;
function send(res, code, body, type = 'application/json', extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return;
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', ...SECURITY_HEADERS, ...extraHeaders });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
}
function readBody(req, limit = 12 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const declared = +req.headers['content-length'];
    if (Number.isFinite(declared) && declared > limit) {
      req.resume();
      return reject(httpError(413, 'Request body is too large.', 'body_too_large'));
    }
    let size = 0, settled = false;
    const chunks = [];
    const done = (err, val) => { if (settled) return; settled = true; err ? reject(err) : resolve(val); };
    req.on('data', c => {
      if (settled) return;
      size += c.length;
      if (size > limit) {
        chunks.length = 0;
        req.resume();
        return done(httpError(413, 'Request body is too large.', 'body_too_large'));
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (settled) return;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return done(null, {});
      let parsed;
      try { parsed = JSON.parse(raw); } catch { return done(httpError(400, 'Request body must be valid JSON.', 'invalid_json')); }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return done(httpError(400, 'Request body must be a JSON object.', 'invalid_body'));
      }
      done(null, parsed);
    });
    req.on('error', e => done(httpError(400, 'Could not read request body.', 'body_error')));
  });
}

function reqSignal(req, res) {
  const ac = new AbortController();
  res.on('close', () => { if (!res.writableEnded) ac.abort(); });
  return ac.signal;
}

function combinedSignal(timeoutMs, signal) {
  const ts = AbortSignal.timeout(timeoutMs);
  return signal && typeof AbortSignal.any === 'function' ? AbortSignal.any([ts, signal]) : ts;
}

async function readAiJson(r, signal) {
  try { return await r.json(); } catch (err) {
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError' || signal?.aborted || /timeout|abort/i.test(err?.cause?.code || err?.code || '')) {
      throw serverAi.plainAiError({ err, label: provider.label, local: provider.local });
    }
    return {};
  }
}

// One call shape for every provider. content: [{type:'text',text}|{type:'image',dataUrl}]
async function llm({ lead = false, system, content, maxTokens = 1800, timeoutMs, signal }) {
  const ms = timeoutMs || serverAi.AGENT_TIMEOUT_MS();
  const model = lead ? provider.leadModel : provider.agentModel;
  if (provider.kind === 'anthropic') return claude({ model, system, maxTokens, timeoutMs: ms, signal, content: content.map(c => {
    if (c.type !== 'image') return c;
    const m = /^data:(image\/[a-z+]+);base64,(.*)$/.exec(c.dataUrl);
    return { type: 'image', source: { type: 'base64', media_type: m[1], data: m[2] } };
  }) });
  if (provider.kind !== 'openai') throw httpError(400, 'No AI provider configured', 'no_provider');
  const call = async (withImages) => {
    const parts = content.filter(c => withImages || c.type !== 'image').map(c => c.type === 'image' ? { type: 'image_url', image_url: { url: c.dataUrl } } : { type: 'text', text: c.text });
    let r;
    try {
      r = await fetch(`${provider.base}/chat/completions`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...(provider.key ? { Authorization: `Bearer ${provider.key}` } : {}) },
        body: JSON.stringify({ model, max_tokens: maxTokens, temperature: 0.2, messages: [{ role: 'system', content: system }, { role: 'user', content: parts.length === 1 ? parts[0].text : parts }] }),
        signal: combinedSignal(ms, signal), redirect: 'error', // never follow a gateway's redirect to another address
      });
    } catch (err) {
      throw serverAi.plainAiError({ err, label: provider.label, local: provider.local });
    }
    const j = await readAiJson(r, signal);
    if (!r.ok) throw serverAi.plainAiError({ status: r.status, label: provider.label, local: provider.local });
    return j.choices?.[0]?.message?.content || '';
  };
  const hasImage = content.some(c => c.type === 'image');
  if (hasImage && provider.vision) { try { return await call(true); } catch (e) { if (e?.code === 'ai_timeout' || e?.code === 'ai_cancelled') throw e; /* model can't see images: fall back to text */ } }
  return call(false);
}

async function claude({ model, system, content, maxTokens = 1800, timeoutMs, signal }) {
  const ms = timeoutMs || serverAi.AGENT_TIMEOUT_MS();
  let r;
  try {
    r = await fetch(ANTHROPIC_URL, {
      method: 'POST',
      headers: { 'x-api-key': ANTHROPIC_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      body: JSON.stringify({ model, max_tokens: maxTokens, system, messages: [{ role: 'user', content }] }),
      signal: combinedSignal(ms, signal),
    });
  } catch (err) {
    throw serverAi.plainAiError({ err, label: provider.label, local: provider.local });
  }
  const j = await readAiJson(r, signal);
  if (!r.ok) throw serverAi.plainAiError({ status: r.status, label: provider.label, local: provider.local });
  return (j.content || []).filter(b => b.type === 'text').map(b => b.text).join('\n');
}

const caseFileText = (c) => sharedCaseFileText(c, factcheck.caseFileSections);
const ai = serverAi.create({ llm: (o) => llm(o), provider: () => provider });

// ---------- Routes ----------
async function handleAgent(req, res) {
  if (provider.kind === 'none') return send(res, 400, { error: 'No AI provider configured' });
  const body = await readBody(req);
  const agent = AGENTS[body.agent];
  if (!agent) return send(res, 400, { error: 'unknown agent' });
  const content = [];
  if (body.agent === 'forensics' && body.case?.imageData) {
    if (/^data:image\/[a-z+]+;base64,/.test(body.case.imageData)) content.push({ type: 'image', dataUrl: body.case.imageData });
  }
  content.push({ type: 'text', text: `CASE FILE\n\n${caseFileText(body.case || {})}\n\nWrite your specialist report: findings with evidence, confidence per finding, and open questions. Under 400 words. Plain text, short headed sections.` });
  const text = await llm({ system: agent.brief, content, maxTokens: 1400, timeoutMs: serverAi.AGENT_TIMEOUT_MS(), signal: reqSignal(req, res) });
  send(res, 200, { agent: body.agent, name: agent.name, report: text });
}

async function handleLead(req, res) {
  if (provider.kind === 'none') return send(res, 400, { error: 'No AI provider configured' });
  const body = await readBody(req);
  const reports = (Array.isArray(body.reports) ? body.reports : []).map(r => `=== ${r?.name} ===\n${r?.report}`).join('\n\n');
  const raw = await llm({
    lead: true, system: LEAD_BRIEF, maxTokens: 2500, timeoutMs: serverAi.AGENT_TIMEOUT_MS(), signal: reqSignal(req, res),
    content: [{ type: 'text', text: `CASE FILE\n\n${caseFileText(body.case || {})}\n\nSPECIALIST REPORTS\n\n${reports}` }],
  });
  let parsed = null;
  try { parsed = JSON.parse(raw.slice(raw.indexOf('{'), raw.lastIndexOf('}') + 1)); } catch { /* fall through */ }
  send(res, 200, parsed ? { verdict: parsed } : { raw });
}

// SSRF guard (guardedRequest: connect-time address check on every hop) lives in server/net-guard.js.

// Builds a single self-contained prompt that runs the whole agent team inside one chat (claude.ai, or any assistant).
async function handlePrompt(req, res) {
  const body = await readBody(req);
  send(res, 200, { prompt: buildHandoffPrompt(body, factcheck.caseFileSections) });
}

const FETCH_MAX_BYTES = 400 * 1024;
async function handleFetch(req, res) {
  const { url } = await readBody(req);
  if (!/^https?:\/\//i.test(url || '')) return send(res, 400, { error: 'invalid url' });
  if (FIRECRAWL_KEY) {
    const r = await fetch('https://api.firecrawl.dev/v2/scrape', {
      method: 'POST', headers: { Authorization: `Bearer ${FIRECRAWL_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, formats: ['markdown', 'links'], onlyMainContent: true }), signal: AbortSignal.timeout(FIRECRAWL_TIMEOUT_MS),
    }).catch(() => null);
    const j = r && await r.json().catch(() => null);
    if (r?.ok && j?.data) return send(res, 200, { via: 'firecrawl', title: j.data.metadata?.title, markdown: (j.data.markdown || '').slice(0, 20000), metadata: j.data.metadata, links: (j.data.links || []).slice(0, 80) });
  }
  // Plain fetch fallback. guardedRequest checks the address each socket connects to on every redirect hop (the chain
  // stays visible), caps the body and times out.
  const r = await guardedRequest(url, { maxRedirects: 7, anyStatus: true, decompress: true, truncate: true, maxBytes: FETCH_MAX_BYTES, timeoutMs: 12000,
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; DeduceInvestigator/1.0)' } });
  const html = r.buffer.toString('utf8'), status = r.status, chain = r.redirects;
  const meta = {};
  for (const tag of html$.tagsNamed(html, ['meta'])) { const a = html$.tagAttrs(tag); const k = a.property || a.name; if (k && 'content' in a) meta[k] = a.content; }
  const title = html$.firstElement(html, 'title') ?? undefined;
  const text = html$.htmlText(html, { skip: ['script', 'style'] }).replace(/\s+/g, ' ').slice(0, 15000);
  send(res, 200, { via: 'direct', title, status, redirects: chain, metadata: meta, markdown: text });
}

async function handleSearch(req, res) {
  if (!FIRECRAWL_KEY) return send(res, 400, { error: 'FIRECRAWL_API_KEY not set' });
  const { query } = await readBody(req);
  const r = await fetch('https://api.firecrawl.dev/v2/search', {
    method: 'POST', headers: { Authorization: `Bearer ${FIRECRAWL_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: String(query).slice(0, 300), limit: 6 }), signal: AbortSignal.timeout(FIRECRAWL_TIMEOUT_MS),
  }).catch(() => { throw httpError(504, 'The web search did not answer in time.', 'timeout'); });
  const j = await r.json().catch(() => null);
  const web = j?.data?.web || j?.data || [];
  send(res, 200, { results: (Array.isArray(web) ? web : []).map(w => ({ title: w.title, url: w.url, description: w.description })) });
}

// ---------- Dev mode (`npm run dev`): live reload ----------
// The browser holds an SSE connection; any change under public/ tells it to reload. `node --watch` restarts the
// server on server-side changes, and the page reloads when it reconnects to a server with a new boot id.
const DEV = process.argv.includes('--dev');
const BOOT_ID = Date.now().toString(36);
const devClients = new Set();
if (DEV) {
  let t = null;
  try {
    fs.watch(PUB, { recursive: true }, () => { clearTimeout(t); t = setTimeout(() => devClients.forEach(r => r.write('data: reload\n\n')), 80); });
  } catch (e) { console.warn('  Live reload: file watching unavailable (' + e.message + ')'); }
}
const DEV_SNIPPET = `<script>(function(){var boot=null;function c(){var es=new EventSource('/__dev/reload');es.addEventListener('boot',function(e){if(boot&&boot!==e.data)location.reload();boot=e.data});es.onmessage=function(){location.reload()};es.onerror=function(){es.close();setTimeout(c,500)}}c()})();</script>`;

// Local API gate: a page on another site must not be able to drive the API. DNS rebinding makes a foreign name resolve to
// 127.0.0.1, so the Host must be one of ours; cross-origin pages are refused by Origin; and every POST must be JSON so a
// browser has to send a CORS preflight, which this server never approves.
// HOST=0.0.0.0 (the user chose to serve the LAN): any IP address or a .local name on PORT is accepted, but still no
// other DNS names, because a rebinding page always arrives under the attacker's own domain name.
const ANY_HOST = process.env.HOST === '0.0.0.0';
function lanHost(host) {
  const m = /^(\[[0-9a-f:.]+\]|[^:\[\]]+)(?::(\d+))?$/.exec(host);
  if (!m || (m[2] || '80') !== String(PORT)) return false;
  const name = m[1].replace(/^\[|\]$/g, '');
  return net.isIP(name) !== 0 || name === 'localhost' || /^([a-z0-9-]+\.)+local\.?$/.test(name);
}
const OWN_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', HOST.includes(':') ? `[${HOST}]` : HOST].flatMap(h => [`${h}:${PORT}`, ...(+PORT === 80 ? [h] : [])]));
function apiGate(req, u) {
  const host = String(req.headers.host || '').toLowerCase();
  if (!host || !(OWN_HOSTS.has(host) || (ANY_HOST && lanHost(host)))) return [403, 'Host not allowed: open Scam Bunker at http://localhost:' + PORT];
  const origin = req.headers.origin;
  if (origin !== undefined && origin !== `http://${host}`) return [403, 'Cross-origin requests are not allowed'];
  if (req.method === 'POST' && u.pathname.startsWith('/api/') && String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase() !== 'application/json') return [415, 'Content-Type must be application/json'];
  return null;
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://x');
    if (u.pathname.startsWith('/api/') || u.pathname.startsWith('/__dev/')) {
      const refused = apiGate(req, u);
      if (refused) { req.resume(); return send(res, refused[0], { error: refused[1], code: 'request_refused' }); }
    }
    if (DEV && u.pathname === '/__dev/reload') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive' });
      res.write(`event: boot\ndata: ${BOOT_ID}\n\n`);
      devClients.add(res); req.on('close', () => devClients.delete(res));
      return;
    }
    if (u.pathname === '/api/status') return send(res, 200, { ai: provider.kind !== 'none', local: !!provider.local, provider: provider.label, vision: provider.vision, firecrawl: !!FIRECRAWL_KEY, reverseSearch: provenance.reverseAvailable(), leadModel: provider.leadModel, agentModel: provider.agentModel, agents: Object.entries(AGENTS).map(([id, a]) => ({ id, name: a.name })) });
    if (req.method === 'POST' && u.pathname === '/api/agent') return await handleAgent(req, res);
    if (req.method === 'POST' && u.pathname === '/api/lead') return await handleLead(req, res);
    if (req.method === 'POST' && u.pathname === '/api/prompt') return await handlePrompt(req, res);
    if (req.method === 'POST' && u.pathname === '/api/fetch') return await handleFetch(req, res);
    if (req.method === 'POST' && u.pathname === '/api/search') return await handleSearch(req, res);
    if (req.method === 'POST' && ai.routes[u.pathname]) return send(res, 200, await ai.routes[u.pathname](await readBody(req, 256 * 1024), { signal: reqSignal(req, res) }));
    if (req.method === 'POST' && osint.routes[u.pathname]) return await osint.routes[u.pathname](await readBody(req, 64 * 1024), res, send);
    if (req.method === 'POST' && factcheck.routes[u.pathname]) return send(res, 200, await factcheck.routes[u.pathname](await readBody(req)));
    if (req.method === 'POST' && u.pathname === '/api/events/extract') return send(res, 200, await events.extractFromUrl((await readBody(req)).url));
    if (req.method === 'POST' && provenance.routes[u.pathname]) return send(res, 200, await provenance.routes[u.pathname](await readBody(req)));
    if (req.method === 'POST' && feeds.routes[u.pathname]) return await feeds.routes[u.pathname](await readBody(req, 4096), res);
    if (req.method === 'POST' && corroborate.routes[u.pathname]) return send(res, 200, await corroborate.routes[u.pathname](await readBody(req)));
    let p = path.normalize(path.join(PUB, u.pathname === '/' ? 'index.html' : u.pathname));
    if (p !== PUB && !p.startsWith(PUB + path.sep)) return send(res, 403, 'forbidden', 'text/plain');
    fs.readFile(p, (err, data) => {
      if (err) return send(res, 404, 'not found', 'text/plain');
      const type = MIME[path.extname(p)] || 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': type, ...SECURITY_HEADERS, ...(DEV ? { 'Cache-Control': 'no-store' } : {}) });
      res.end(DEV && type.startsWith('text/html') ? data.toString().replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/, '').replace('</body>', DEV_SNIPPET + '</body>') : data);
    });
  } catch (e) {
    if (res.writableEnded || res.destroyed) return;
    if (e.status) {
      const extra = e.status === 413 ? { Connection: 'close' } : {};
      return send(res, e.status, { error: e.message, ...(e.code && typeof e.code === 'string' ? { code: e.code } : {}), ...(e.contentType ? { contentType: e.contentType } : {}) }, 'application/json', extra);
    }
    console.error('Server error:', e.message);
    send(res, 502, { error: 'Something went wrong while handling that request. Please try again.' });
  }
});

detectProvider().then(() => server.listen(PORT, HOST, () => {
  console.log(`Scam Bunker running → http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`);
  console.log(`  Agent team: ${provider.kind === 'none' ? 'off: install Ollama, or set ANTHROPIC_API_KEY / LLM_BASE_URL (claude.ai handoff still works)' : provider.label + (provider.vision ? ' · vision' : '')}`);
  if (DEV) console.log('  Dev mode: live reload on — edit files under public/ and the page refreshes itself');
  console.log(`  Firecrawl: ${FIRECRAWL_KEY ? 'ON' : 'off (optional)'}`);
  if (process.env.TELEGRAM_BOT_TOKEN) require('./bots/telegram').start(); // optional Telegram checker (outbound long polling only)
}));
