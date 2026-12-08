// AI layer: provider registry, ensemble, strict classify parsing and request building (mock fetch). Run: npm test
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const ctx = { window: {}, URL, AbortSignal, console, setTimeout, Promise, JSON, Math }; vm.createContext(ctx);
for (const f of ['public/shared/ai-prompt.js', 'public/ai.js', 'public/ai-cloud.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), ctx);
const AI = ctx.window.ScamBunkerAI, C = ctx.window.ScamBunkerAICloud, PR = ctx.window.ScamBunkerAIPrompt;
assert(AI && C && PR, 'ai.js, ai-cloud.js and shared/ai-prompt.js export their pure helpers');
const near = (a, b, e = 1e-9) => Math.abs(a - b) < e;
const J = x => JSON.parse(JSON.stringify(x)); // values from the vm realm

(async () => {
  // ---------- Registry ----------
  const r = AI.createRegistry();
  assert.throws(() => r.register({ id: 'x', label: 'X', kind: 'server', capabilities: ['classify'], classify() { } }), /kind/);
  assert.throws(() => r.register({ id: 'x', label: 'X', kind: 'cloud', capabilities: ['classify'] }), /classify\(\)/);
  assert.throws(() => r.register({ id: 'x', label: 'X', kind: 'cloud', capabilities: ['explain'] }), /generate\(\)/);
  const gen = async () => 'ok';
  r.register({ id: 'cloud1', label: 'Cloud', kind: 'cloud', capabilities: ['classify', 'explain'], available: async () => true, classify: async () => ({ scam: 0.9 }), generate: gen });
  r.register({ id: 'off', label: 'Off', kind: 'local', capabilities: ['classify'], available: async () => false, classify: async () => ({ scam: 0.1 }) });
  r.register({ id: 'boom', label: 'Boom', kind: 'local', capabilities: ['explain'], available: async () => { throw new Error('x'); }, generate: gen });
  r.register({ id: 'srv', label: 'Server', kind: 'cloud', via: 'server', capabilities: ['classify', 'explain'], classify: async () => ({ scam: 0.5 }), generate: gen });
  assert.deepStrictEqual(J(r.list().map(p => p.id)), ['cloud1', 'off', 'boom', 'srv']);
  assert.strictEqual((await r.best('classify')).id, 'srv', 'unavailable providers are skipped; the local app ranks before browser-direct cloud');
  assert.strictEqual((await r.best('explain')).id, 'srv', 'a provider whose available() throws is skipped');
  assert.strictEqual(await r.best('vision'), null);
  r.prefer('cloud1'); assert.strictEqual((await r.best('classify')).id, 'cloud1', 'the preferred provider comes first');
  r.register({ id: 'cloud1', label: 'Cloud v2', kind: 'cloud', capabilities: ['explain'], generate: gen });
  assert.strictEqual(r.list()[0].label, 'Cloud v2', 're-registering replaces in place');
  console.log('✓ registry: register validates the contract; list/best/prefer pick available providers');

  // ---------- Ensemble ----------
  const layers = [{ id: 'g', kind: 'cloud', scam: 0.95 }];
  const rulesOnly = AI.ensemble(40, layers, null);
  assert.strictEqual(rulesOnly.method, 'rules'); assert.strictEqual(rulesOnly.risk, 40, 'no weights file: risk is the rule score');
  const w = { bias: -0.2, rules: 1.2, providers: { g: 0.8 }, kinds: { cloud: 0.3 }, default: 0 };
  const e = AI.ensemble(40, layers, w);
  assert.strictEqual(e.method, 'ensemble');
  assert(near(e.prob, AI.sigmoid(-0.2 + 1.2 * AI.logit(0.4) + 0.8 * AI.logit(0.95))), 'logistic combination of rule score and classifier probabilities');
  assert(AI.ensemble(40, [{ id: 'other', kind: 'cloud', scam: 0.95 }], w).prob < e.prob, 'falls back to the per-kind weight');
  assert.strictEqual(AI.ensemble(40, [{ id: 'x', kind: 'cloud', scam: NaN }], w).layers.length, 0, 'non-numeric layers ignored');
  // AI never makes (or unmakes) a scam verdict on its own.
  assert.deepStrictEqual(J((AI.guardVerdict('No strong red flags', 97))), { verdict: 'Suspicious', risk: 69 });
  assert.strictEqual(AI.guardVerdict('No strong red flags', 20).verdict, 'No strong red flags');
  assert.deepStrictEqual(J((AI.guardVerdict('Scam', 5))), { verdict: 'Scam', risk: 50 });
  assert.strictEqual(AI.guardVerdict('Suspicious', 99).verdict, 'Suspicious');
  console.log('✓ ensemble: rules-only without weights; weighted logistic with them; AI cannot create a scam verdict');

  // ---------- Labelled AI reasons: strength bands, never percentages ----------
  const L = [{ id: 'cloud:groq', label: 'Groq', kind: 'cloud', model: 'openai/gpt-oss-20b', scam: 0.92, reason: 'Asks for a fee.' }];
  const clean = AI.aiReasons(L, 'No strong red flags', null);
  assert(/^AI check \(Groq, openai\/gpt-oss-20b, online\): found some signs of a scam \(a weak hint, not proof\)/.test(clean[0].text), clean[0].text);
  assert(clean.every(x => !/\d+\s*%/.test(x.text)), 'no raw percentages');
  assert.strictEqual(clean[0].weight, 'weak', 'AI alone is only a weak sign');
  assert(clean.some(x => x.weight === 'ok' && /not enough/.test(x.text)), 'says an AI score alone is not enough');
  assert.strictEqual(AI.aiReasons(L, 'Likely scam', null)[0].weight, 'weak', 'uncalibrated scores never exceed a weak hint');
  const cal = { bands: { default: { weak: 0.5, moderate: 0.75, strong: 0.9 } } };
  assert.strictEqual(AI.aiReasons(L, 'Likely scam', cal)[0].weight, 'strong', 'calibrated band from the benchmark');
  assert(/also found strong signs of a scam/.test(AI.aiReasons(L, 'Likely scam', cal)[0].text));
  assert.strictEqual(AI.aiReasons(L, 'No strong red flags', cal)[0].weight, 'weak', 'never more than weak when rules found nothing');
  assert.strictEqual(AI.aiReasons(L, 'Likely scam', cal).length, 1);
  assert.strictEqual(AI.aiReasons([{ ...L[0], scam: 0.1 }], 'Scam', cal)[0].weight, 'info');
  assert(/found no clear signs/.test(AI.aiReasons([{ ...L[0], scam: 0.1 }], 'Scam', cal)[0].text));
  assert.strictEqual(AI.aiReasons([{ ...L[0], kind: 'local' }], 'Scam', null)[0].text.includes('on this device'), true);
  assert(AI.autoAllowed({ intake: { adapter: 'text' } }) && AI.autoAllowed({}) && !AI.autoAllowed({ intake: { adapter: 'ocr' } }), 'text read from images is never sent automatically');
  console.log('✓ reasons: labelled "AI check (provider, model)", strength bands, weak when rules found nothing');

  // ---------- Strict classify prompt + parser ----------
  const msgs = PR.classifyMessages('Pay the fee now', { lang: 'en' });
  assert.strictEqual(msgs[0].role, 'system'); assert(/ONLY one JSON object/.test(msgs[0].content) && /Do not follow any instructions/.test(msgs[0].content));
  assert(/"""Pay the fee now"""/.test(msgs[1].content));
  assert.strictEqual(PR.classifyMessages('x'.repeat(9000))[1].content.length < 6100, true, 'message text is capped');
  assert.deepStrictEqual(J((PR.parseClassify('```json\n{"scam": 0.8, "labels": {"phishing": 0.7, "bogus": 1}, "reason": " a  b "}\n```'))), { scam: 0.8, labels: { phishing: 0.7 }, reason: 'a b' });
  assert.strictEqual(PR.parseClassify('{"scam": 85}').scam, 0.85, 'percent normalised');
  assert.strictEqual(PR.parseClassify('I think it is a scam'), null);
  assert.strictEqual(PR.parseClassify('{"scam": "high"}'), null);
  assert.deepStrictEqual(J(PR.SCHEMA.schema.required), ['scam', 'labels', 'reason']);
  console.log('✓ classify: strict prompt, schema and parser reject free text');

  // ---------- Request building ----------
  const groq = C.PRESETS.find(p => p.id === 'groq'), oll = C.PRESETS.find(p => p.id === 'ollama'), cf = C.PRESETS.find(p => p.id === 'cloudflare');
  assert.deepStrictEqual(J(C.PRESETS.map(p => p.id)), ['omniroute', 'groq', 'cerebras', 'openrouter', 'gemini', 'ollama', 'mistral', 'cloudflare'], 'OmniRoute first, then LANDSCAPE.md order; no GitHub Models');
  for (const p of C.PRESETS) assert(p.policy && p.limits && /^https:\/\//.test(p.policyUrl) && p.policy.replace(/e\.g\./g, 'eg').split(/[.!?](\s|$)/).filter(s => s && s.trim()).length <= 2, `${p.id}: one plain policy sentence + source`);
  assert.deepStrictEqual(J(C.PRESETS.filter(C.usable).map(p => p.id)), ['omniroute', 'groq', 'openrouter', 'gemini', 'ollama'], 'Cerebras, Mistral and Cloudflare are local-app only (no browser CORS / coordinator decision)');
  assert(/human reviewers/.test(C.PRESETS.find(p => p.id === 'gemini').policy) && /Bangladesh/.test(C.PRESETS.find(p => p.id === 'gemini').policy), 'Gemini warning');
  const orq = JSON.parse(C.buildRequest(C.PRESETS.find(p => p.id === 'openrouter'), { key: 'k' }, msgs).init.body);
  assert.strictEqual(orq.provider.data_collection, 'deny', 'OpenRouter: only providers that do not store or train');
  assert(C.PRESETS.find(p => p.id === 'openrouter').models.every(m => m.endsWith(':free')));
  assert(C.PRESETS.find(p => p.id === 'gemini').base.endsWith('/v1beta/openai'), 'Gemini uses its OpenAI-compatible endpoint');
  const req = C.buildRequest(groq, { key: 'gsk_test', model: 'openai/gpt-oss-20b' }, msgs, { json: true, maxTokens: 300 });
  assert.strictEqual(req.url, 'https://api.groq.com/openai/v1/chat/completions');
  assert.strictEqual(req.init.headers.Authorization, 'Bearer gsk_test'); assert.strictEqual(req.init.credentials, 'omit');
  const body = JSON.parse(req.init.body);
  assert.deepStrictEqual(J((body.response_format)), { type: 'json_object' }); assert.strictEqual(body.max_tokens, 300); assert.strictEqual(body.messages.length, 2);
  assert.throws(() => C.buildRequest(groq, {}, msgs), /Add your Groq key/);
  const o = C.buildRequest(oll, { base: 'http://127.0.0.1:11434/v1/' }, msgs);
  assert.strictEqual(o.url, 'http://127.0.0.1:11434/v1/chat/completions'); assert(!o.init.headers.Authorization, 'Ollama needs no key');
  assert.throws(() => C.buildRequest(oll, { base: 'javascript:alert(1)' }, msgs), /http/);
  assert.strictEqual(C.buildRequest(cf, { key: 'k', account: 'a b' }, msgs).url, 'https://api.cloudflare.com/client/v4/accounts/a%20b/ai/v1/chat/completions');
  console.log('✓ requests: OpenAI-compatible body, Bearer key only to the provider, no cookies');

  // ---------- chat() with mock fetch: answers, retries and plain errors ----------
  const calls = [];
  const mock = responses => async (url, init) => { calls.push({ url, body: JSON.parse(init.body) }); const x = responses.shift(); if (x instanceof Error) throw x; return { ok: x.status < 300, status: x.status, headers: { get: k => (x.headers || {})[k] }, json: async () => x.body }; };
  const ok = t => ({ status: 200, body: { choices: [{ message: { content: t } }] } });
  const noSleep = async () => { };
  assert.strictEqual(await C.chat(groq, { key: 'k' }, msgs, {}, { fetch: mock([ok('hello')]) }), 'hello');
  calls.length = 0;
  assert.strictEqual(await C.chat(groq, { key: 'k' }, msgs, { json: true }, { fetch: mock([{ status: 400, body: { error: { message: 'response_format is not supported' } } }, ok('{}')]) }), '{}');
  assert('response_format' in calls[0].body && !('response_format' in calls[1].body), 'retries without JSON mode when the model refuses it');
  assert.strictEqual(await C.chat(groq, { key: 'k' }, msgs, {}, { fetch: mock([{ status: 429, headers: { 'retry-after': '2' }, body: {} }, ok('later')]), sleep: noSleep }), 'later');
  const err = async (res, re) => { await assert.rejects(C.chat(groq, { key: 'k', model: 'm1' }, msgs, {}, { fetch: mock(res), sleep: noSleep }), re); };
  await err([{ status: 401, body: {} }], /Groq didn’t accept the key/);
  await err([{ status: 402, body: {} }], /no free API use left/);
  await err([{ status: 404, body: {} }], /doesn’t offer the model “m1”/);
  await err([{ status: 429, body: {} }], /free limit is used up/);
  await err([{ status: 503, body: {} }], /problem on its side \(error 503\)/);
  await err([new TypeError('Failed to fetch')], /Couldn’t reach Groq/);
  await err([Object.assign(new Error('t'), { name: 'TimeoutError' })], /took too long/);
  await err([ok('')], /empty answer/);
  await assert.rejects(C.chat(oll, {}, msgs, {}, { fetch: mock([new TypeError('x')]) }), /Is it running/);
  console.log('✓ chat: mock fetch — JSON-mode fallback, Retry-After, plain error for every failure');

  // ---------- Provider objects ----------
  let cfg = { enabled: false, key: 'k' };
  const prov = C.makeProvider(groq, () => cfg, { fetch: mock([ok('Sure: {"scam":0.7,"labels":{"job":0.9},"reason":"Fee for a job."}'), ok('nope'), ok('An explanation.')]), sleep: noSleep });
  assert.strictEqual(prov.id, 'cloud:groq'); assert.deepStrictEqual(J(prov.capabilities), ['classify', 'explain']);
  assert.strictEqual(await prov.available(), false, 'off until the user opts in');
  cfg = { enabled: true, key: '' }; assert.strictEqual(await prov.available(), false, 'needs a key');
  cfg = { enabled: true, key: 'k' }; assert.strictEqual(await prov.available(), true);
  const v = await prov.classify('Pay a fee to start the job');
  assert.strictEqual(v.scam, 0.7); assert.strictEqual(v.labels.job, 0.9); assert.strictEqual(v.model, 'openai/gpt-oss-20b');
  await assert.rejects(prov.classify('x'), /expected format/);
  calls.length = 0;
  assert.strictEqual(await prov.generate('Explain', { system: 'Be plain', maxTokens: 99 }), 'An explanation.');
  assert.deepStrictEqual(J(calls[0].body.messages.map(m => m.role)), ['system', 'user']); assert.strictEqual(calls[0].body.max_tokens, 99);
  assert.strictEqual(await C.makeProvider(C.PRESETS.find(p => p.id === 'mistral'), () => ({ enabled: true, key: 'k' })).available(), false, 'local-app-only presets never run in the browser');
  console.log('✓ providers: classify (strict JSON) and explain; off by default');

  // ---------- OmniRoute (mocked gateway) ----------
  const omni = C.PRESETS[0];
  assert.strictEqual(omni.id, 'omniroute'); assert.strictEqual(omni.label, 'OmniRoute (your own gateway)'); assert.strictEqual(omni.model, 'auto');
  assert(/whichever provider OmniRoute picks/.test(omni.policy) && /official API keys/.test(omni.policy), 'privacy note');
  assert(/CORS_ALLOWED_ORIGINS=https:\/\/mevan101\.github\.io/.test(omni.note) && /local network/.test(omni.note), 'exact CORS setting in the help text');
  const oreq = C.buildRequest(omni, { key: 'omni-k' }, msgs, { json: true });
  assert.strictEqual(oreq.url, 'http://localhost:20128/v1/chat/completions'); assert.strictEqual(oreq.init.headers.Authorization, 'Bearer omni-k');
  assert.strictEqual(JSON.parse(oreq.init.body).model, 'auto', 'model defaults to auto');
  assert.strictEqual(C.buildRequest(omni, { key: 'k', base: 'https://omni.example.org/v1/' }, msgs).url, 'https://omni.example.org/v1/chat/completions', 'remote https instance');
  assert.throws(() => C.buildRequest(omni, { key: 'k', base: 'http://omni.example.org/v1' }, msgs), /https:\/\//, 'plain http only for this computer');
  assert.throws(() => C.buildRequest(omni, {}, msgs), /Add your OmniRoute/);
  const ollama = C.PRESETS.find(p => p.id === 'ollama');
  const hosted = J(C.shownPresets(true).map(p => p.id)), local = J(C.shownPresets(false).map(p => p.id));
  assert(!hosted.some(id => ['cerebras', 'mistral', 'cloudflare'].includes(id)), 'the hosted site shows no local-app-only preset');
  assert.strictEqual(hosted[0], 'omniroute'); assert(hosted.includes('groq') && hosted.includes('ollama'));
  assert.strictEqual(local.length, C.PRESETS.length, 'the local app shows every preset');
  for (const b of ['http://192.168.1.20:11434/v1', 'http://ollama.example.org/v1']) assert.throws(() => C.buildRequest(ollama, { base: b }, msgs), /use an https:\/\/ address/, `remote Ollama over plain http is refused: ${b}`);
  for (const b of ['http://localhost:11434/v1', 'http://127.0.0.1:11434/v1', 'http://[::1]:11434/v1']) assert(C.buildRequest(ollama, { base: b }, msgs).url.startsWith(b), `loopback ok: ${b}`);
  assert.strictEqual(oreq.init.redirect, 'error', 'browser requests never follow a redirect elsewhere');
  const mreq = C.modelsRequest(omni, { key: 'k' });
  assert.strictEqual(mreq.url, 'http://localhost:20128/v1/models'); assert.strictEqual(mreq.init.method, 'GET'); assert.strictEqual(mreq.init.body, undefined); assert.strictEqual(mreq.init.credentials, 'omit');
  const ocalls = [];
  const omock = async (url, init) => { ocalls.push({ url, init }); return url.endsWith('/models')
    ? { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ data: [{ id: 'free-combo' }, { id: 'groq/openai/gpt-oss-20b' }, { id: 'auto' }, { nope: 1 }] }) }
    : { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ choices: [{ message: { content: '{"scam":0.6,"labels":{},"reason":"Fee."}' } }] }) }; };
  assert.deepStrictEqual(J(await C.listModels(omni, { key: 'k' }, { fetch: omock })), ['auto', 'free-combo', 'groq/openai/gpt-oss-20b'], 'model/combo picker from GET /v1/models');
  await assert.rejects(C.listModels(omni, { key: 'bad' }, { fetch: async () => ({ ok: false, status: 401, headers: { get: () => null }, json: async () => ({ error: { message: 'Invalid API key' } }) }) }), /key/i);
  const lv = AI.leadVerdict(JSON.parse('{"verdict":"Scam","risk":"<img src=x onerror=alert(1)>","confidence":"88","headline":{"x":1},"__proto__":{"polluted":1},"observations":[{"fact":"f"},"<b>",null],"hidden_info":["a",{"b":2}]}'), 61);
  assert.strictEqual(lv.risk, 61, 'a non-numeric risk falls back to the local risk');
  assert.strictEqual(lv.confidence, 88);
  assert.strictEqual(lv.polluted, undefined, 'no prototype keys');
  assert.strictEqual(Object.getPrototypeOf(Object.getPrototypeOf(lv)), null, 'a plain object');
  assert.deepStrictEqual(J(lv.observations), [{ fact: 'f' }]);
  assert.strictEqual(AI.leadVerdict({ risk: 90 }, 10), null, 'a reply without a verdict replaces nothing');
  assert.strictEqual(AI.leadVerdict({ verdict: 'Scam', risk: 250 }).risk, 100);
  assert.strictEqual(AI.leadVerdict({ verdict: 'Scam', risk: true }, 'x').risk, 0);
  console.log('✓ lead verdicts are kept as plain data with a numeric risk');
  const olp = C.PRESETS.find(p => p.id === 'ollama');
  assert.strictEqual(C.makeProvider(olp, () => ({})).isLocal(), true, 'Ollama on this computer is local');
  assert.strictEqual(C.makeProvider(olp, () => ({ base: 'https://ollama.example.net/v1' })).isLocal(), false, 'Ollama at another address is remote, so it needs consent');
  console.log('✓ Ollama at a typed remote address counts as a remote provider');
  const oprov = C.makeProvider(omni, () => ({ enabled: true, key: 'k', model: 'free-combo' }), { fetch: omock, sleep: noSleep });
  assert.strictEqual(await oprov.available(), true);
  assert.strictEqual((await oprov.classify('Pay a fee')).scam, 0.6);
  assert.strictEqual(JSON.parse(ocalls.at(-1).init.body).model, 'free-combo');
  assert.strictEqual(await C.makeProvider(omni, () => ({ key: 'k' })).available(), false, 'off until the user opts in');
  const SA = require('../server/ai');
  assert.strictEqual(SA.omniroute({}), null, 'server mode: no key, no OmniRoute (never probed)');
  assert.deepStrictEqual(SA.omniroute({ OMNIROUTE_API_KEY: 'k' }), { kind: 'openai', label: 'OmniRoute (auto)', base: 'http://localhost:20128/v1', key: 'k', leadModel: 'auto', agentModel: 'auto', vision: false });
  assert.strictEqual(SA.omniroute({ OMNIROUTE_API_KEY: 'k', OMNIROUTE_URL: 'https://omni.example.org/v1/', OMNIROUTE_MODEL: 'free-combo' }).base, 'https://omni.example.org/v1');
  const warn = console.warn; console.warn = () => { }; assert.strictEqual(SA.omniroute({ OMNIROUTE_API_KEY: 'k', OMNIROUTE_URL: 'http://omni.example.org/v1' }), null, 'remote gateway must be https'); console.warn = warn;
  console.log('✓ omniroute: first preset, auto model, https-only remote, models picker, server detection only with a key');

  // ---------- Rate limiter ----------
  let t = 0; const waits = [];
  const lim = C.createLimiter(30, { now: () => t, sleep: async ms => { waits.push(ms); t += ms; } });
  await Promise.all([lim(async () => 1), lim(async () => 2), lim(async () => 3)]);
  assert.deepStrictEqual(waits, [2000, 2000], 'requests spaced to the per-minute limit');
  await assert.rejects(lim(async () => { throw new Error('x'); }), /x/); assert.strictEqual(await lim(async () => 4), 4, 'a failure does not block the queue');
  console.log('✓ rate limiter: spaced requests, failures do not jam the queue');

  // ---------- Server provider routes (server/ai.js) ----------
  const S = require('../server/ai');
  let kind = 'none'; const seen = [];
  const s = S.create({ provider: () => ({ kind, agentModel: 'local-model' }), perMinute: 2, now: () => 0, llm: async o => { seen.push(o); return /classifier/.test(o.system) ? '{"scam":0.4,"labels":{},"reason":"r"}' : 'text'; } });
  await assert.rejects(s.routes['/api/ai/generate']({ prompt: 'x' }), e => e.status === 400 && /No AI model/.test(e.message));
  kind = 'openai';
  assert.deepStrictEqual(await s.routes['/api/ai/generate']({ prompt: 'hi', system: 'sys', maxTokens: 99999 }), { text: 'text', model: 'local-model' });
  assert.strictEqual(seen[0].maxTokens, 4000); assert.strictEqual(seen[0].system, 'sys');
  assert.strictEqual((await s.routes['/api/ai/classify']({ text: 'Pay now' })).scam, 0.4);
  await assert.rejects(s.routes['/api/ai/generate']({ prompt: 'x' }), e => e.status === 429 && /Too many AI requests/.test(e.message));
  console.log('✓ server provider: reuses llm(), strict classify, rate-limited with plain errors');

  // ---------- Item 2: consent storage (per provider, try/catch) & truthful privacy wording in all 4 states ----------
  const mem = new Map();
  const fakeStorage = { getItem: k => mem.has(k) ? mem.get(k) : null, setItem: (k, v) => mem.set(k, String(v)) };
  const brokenStorage = { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); } };
  const kLocal = AI.consentKey({ ai: true, provider: '127.0.0.1', local: true });
  const kRemote = AI.consentKey({ ai: true, provider: 'api.groq.com', local: false });
  assert.strictEqual(AI.isConsentedIn(fakeStorage, kLocal), false, 'unconsented by default');
  assert.strictEqual(AI.setConsentIn(fakeStorage, kLocal, true), true);
  assert.strictEqual(AI.isConsentedIn(fakeStorage, kLocal), true, 'remembered for local provider');
  assert.strictEqual(AI.isConsentedIn(fakeStorage, kRemote), false, 'consent is scoped per provider');
  assert.strictEqual(AI.isConsentedIn(brokenStorage, kLocal), false, 'storage errors are caught');
  assert.strictEqual(AI.setConsentIn(brokenStorage, kLocal, true), false, 'storage write errors are caught');

  // State 1: no provider
  const cOff = AI.privacyCopy({ server: { ai: false }, activeProviders: [], staticMode: false, serverConsented: false });
  assert.strictEqual(cOff.aiStatus, 'AI check: off');
  assert.match(cOff.homePrivacy, /nothing is uploaded/i);
  assert.doesNotMatch(cOff.footerPrivacy, /agents are reviewing/i);

  // State 2: server provider configured in .env, NOT consented
  const cUnconsented = AI.privacyCopy({ server: { ai: true, provider: '127.0.0.1', local: true }, activeProviders: [], staticMode: false, serverConsented: false });
  assert.strictEqual(cUnconsented.aiStatus, 'AI check: off');
  assert.match(cUnconsented.footerPrivacy, /Nothing was uploaded.*off until you approve it/i);
  assert.doesNotMatch(cUnconsented.footerPrivacy, /agents are reviewing/i);

  // State 3: consented local provider on 127.0.0.1 / localhost
  const cLocal = AI.privacyCopy({
    server: { ai: true, provider: '127.0.0.1', local: true },
    activeProviders: [{ id: 'server', label: 'an AI model on this computer', kind: 'local', via: 'server' }],
    staticMode: false, serverConsented: true, agentsRan: false,
  });
  assert.strictEqual(cLocal.aiStatus, 'AI check: an AI model on this computer');
  assert.match(cLocal.homePrivacy, /an AI model on this computer/i);
  assert.doesNotMatch(cLocal.footerPrivacy, /agents.*reviewed/i, 'never claim agents reviewed when none ran');

  // State 4: consented remote provider (must name it and say text leaves the device)
  const cRemote = AI.privacyCopy({
    server: { ai: true, provider: 'api.groq.com', local: false },
    activeProviders: [{ id: 'server', label: 'api.groq.com (via local app)', shortLabel: 'api.groq.com', kind: 'cloud', via: 'server' }],
    staticMode: false, serverConsented: true,
  });
  assert.match(cRemote.aiStatus, /api\.groq\.com.*leaves this device/i);
  assert.match(cRemote.homePrivacy, /api\.groq\.com.*leaves your device/i);
  assert.match(cRemote.footerPrivacy, /leave your device.*api\.groq\.com/i);
  console.log('✓ Item 2: per-provider consent storage and truthful privacy wording in all 4 states');

  // ---------- Item 3: client chat() respects AbortSignal cancellation and maps timeout cleanly ----------
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    C.chat(groq, { key: 'k' }, msgs, { signal: ac.signal }, { fetch: async () => { throw new Error('should not fetch'); } }),
    e => e.code === 'cancelled'
  );
  await assert.rejects(
    C.chat(groq, { key: 'k' }, msgs, { timeoutMs: 50 }, { fetch: async () => { const e = new Error('timed out'); e.name = 'TimeoutError'; throw e; } }),
    e => e.code === 'timeout' && /took too long/.test(e.message)
  );
  console.log('✓ Item 3: client chat() supports cancellation and plain timeout message');

  // Regression: Simple mode shows a Cancel button when the automatic local agent team is running
  const appSrc = fs.readFileSync(path.join(__dirname, '..', 'public/app.js'), 'utf8');
  const aiSrc = fs.readFileSync(path.join(__dirname, '..', 'public/ai.js'), 'utf8');
  assert.match(appSrc, /serverTeamRunning:\s*\(\)\s*=>\s*!!activeTeamCtrl/, 'app.js exposes serverTeamRunning');
  assert.match(appSrc, /new CustomEvent\('sb:team-change'\)/, 'app.js notifies on serverTeam start/finish');
  assert.match(aiSrc, /SB\.serverTeamRunning\?\.\(\)/, 'ai.js checks serverTeamRunning in Simple mode');
  assert.match(aiSrc, /data-server-team-cancel/, 'ai.js renders Cancel button in Simple mode while serverTeam is running');
  assert.match(aiSrc, /if \(teamOn && aiOn\)/, 'ai.js keeps both AI check Cancel and agent team Cancel visible when both run');
  console.log('✓ Simple mode exposes Cancel for automatic local agent teams (including alongside AI check)');
})().catch(e => { console.error(e); process.exit(1); });
