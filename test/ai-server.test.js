// Server mode with OmniRoute: case data never follows a gateway redirect, and plain http is refused unless loopback.
const http = require('http'), { spawn } = require('child_process'), path = require('path'), assert = require('assert');
const listen = h => new Promise(r => { const s = http.createServer(h).listen(0, '127.0.0.1', () => r(s)); });
(async () => {
  let internalHits = 0, gatewayHits = 0;
  const internal = await listen((q, s) => { internalHits++; s.end('{}'); });
  const gateway = await listen((q, s) => { gatewayHits++; s.writeHead(307, { Location: `http://127.0.0.1:${internal.address().port}/v1/chat/completions` }); s.end(); });
  const port = 4900 + Math.floor(Math.random() * 90);
  const env = { ...process.env, PORT: String(port), OMNIROUTE_API_KEY: 'test-key', OMNIROUTE_URL: `http://127.0.0.1:${gateway.address().port}/v1`, ANTHROPIC_API_KEY: '', LLM_BASE_URL: '' };
  const srv = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env, stdio: 'ignore' });
  try {
    let st = null;
    for (let i = 0; i < 50 && !st; i++) { await new Promise(r => setTimeout(r, 100)); st = await fetch(`http://localhost:${port}/api/status`).then(r => r.json()).catch(() => null); }
    assert(st, 'server started'); assert.strictEqual(st.provider, 'OmniRoute (auto)', 'OmniRoute picked up from OMNIROUTE_API_KEY');
    const r = await fetch(`http://localhost:${port}/api/ai/generate`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prompt: 'Case text' }) });
    assert(r.status >= 400, 'a redirecting gateway is an error');
    assert.strictEqual(gatewayHits, 1); assert.strictEqual(internalHits, 0, 'case data is not sent on to the redirect target');
    console.log('✓ server omniroute: gateway redirects are refused, nothing reaches the redirect target');
  } finally { srv.kill(); internal.close(); gateway.close(); }
  const S = require('../server/ai'), warn = console.warn; console.warn = () => { };
  for (const u of ['http://omni.example.org/v1', 'http://192.168.1.5:20128/v1', 'ftp://localhost/v1']) assert.strictEqual(S.omniroute({ OMNIROUTE_API_KEY: 'k', OMNIROUTE_URL: u }), null, u);
  for (const u of ['http://localhost:20128/v1', 'http://127.0.0.1:20128/v1', 'http://[::1]:20128/v1', 'https://omni.example.org/v1']) assert(S.omniroute({ OMNIROUTE_API_KEY: 'k', OMNIROUTE_URL: u }), u);
  console.warn = warn;
  console.log('✓ server omniroute: plain http only to loopback; remote gateways must be https');
})().catch(e => { console.error(e); process.exit(1); });
