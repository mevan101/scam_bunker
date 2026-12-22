// Regression tests for server QA fixes:
// - Item 3: short timeouts on /api/ai/*, /api/agent, /api/lead (hanging provider -> 504 plain message)
// - Item 4: oversized request bodies -> 413 JSON (never ECONNRESET)
// - Item 5: invalid JSON and null/non-object bodies -> 400 plain message (never 502 or internal error text)
// - Item 6: AI upstream 500 / unreachable -> plain language (never "127.0.0.1 500" or "fetch failed")
'use strict';
const assert = require('assert');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');

const ROOT = path.resolve(__dirname, '..');

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
    s.on('error', reject);
  });
}

async function waitUp(port, ms = 6000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/api/status`);
      if (r.ok) return await r.json();
    } catch { /* starting */ }
    await new Promise(r => setTimeout(r, 80));
  }
  throw new Error('server did not start');
}

function rawPost(port, reqPath, bodyBuf, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, path: reqPath, method: 'POST',
      headers: { Host: `127.0.0.1:${port}`, 'Content-Type': 'application/json', ...extraHeaders },
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null; try { json = JSON.parse(text); } catch { }
        resolve({ status: res.statusCode, text, json });
      });
    });
    req.on('error', reject);
    req.end(bodyBuf);
  });
}

async function main() {
  // Mock LLM provider: can return 500, hang forever, or be closed (refused).
  let mode = '500';
  const hangingRes = [];
  const mockLlm = http.createServer((req, res) => {
    req.resume();
    if (mode === 'hang') { hangingRes.push(res); return; }
    if (mode === '500') { res.writeHead(500, { 'Content-Type': 'application/json' }); res.end('{}'); return; }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ choices: [{ message: { content: '{"scam":0.1,"reason":"ok"}' } }] }));
  });
  await new Promise(r => mockLlm.listen(0, '127.0.0.1', r));
  const llmPort = mockLlm.address().port;

  const port = await freePort();
  const child = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      ANTHROPIC_API_KEY: '',
      OMNIROUTE_API_KEY: '',
      OLLAMA_URL: 'http://127.0.0.1:1',
      LLM_BASE_URL: `http://127.0.0.1:${llmPort}/v1`,
      LLM_MODEL: 'test-model',
      AI_CLASSIFY_TIMEOUT_MS: '350',
      AI_AGENT_TIMEOUT_MS: '450',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    const status = await waitUp(port);
    assert.strictEqual(status.ai, true, 'server reports configured provider');
    assert.strictEqual(status.local, true, '127.0.0.1 LLM_BASE_URL is detected as local');

    // Item 4: Oversized request body -> 413 JSON (not ECONNRESET), both with Content-Length and chunked
    const big = Buffer.from('{"username":"' + 'a'.repeat(80 * 1024) + '"}');
    const r413a = await rawPost(port, '/api/osint/username', big, { 'Content-Length': String(big.length) });
    assert.strictEqual(r413a.status, 413, `expected 413 with Content-Length, got ${r413a.status}`);
    assert.ok(r413a.json && /too large/i.test(r413a.json.error), `expected plain 413 JSON, got ${r413a.text}`);

    const r413b = await rawPost(port, '/api/osint/username', big, { 'Transfer-Encoding': 'chunked' });
    assert.strictEqual(r413b.status, 413, `expected 413 chunked, got ${r413b.status}`);
    assert.ok(r413b.json && /too large/i.test(r413b.json.error), `expected plain 413 JSON chunked, got ${r413b.text}`);
    console.log('✓ item 4: oversized request bodies return 413 JSON (no ECONNRESET)');

    // Item 5: Invalid JSON -> 400 plain message (never 502 or "Expected property name")
    const rBadJson = await rawPost(port, '/api/fetch', Buffer.from('{bad json'));
    assert.strictEqual(rBadJson.status, 400, `invalid JSON should return 400, got ${rBadJson.status}`);
    assert.ok(rBadJson.json && /valid json/i.test(rBadJson.json.error), `plain invalid JSON message: ${rBadJson.text}`);
    assert.strictEqual(/Expected property name|SyntaxError/i.test(rBadJson.text), false, 'must not leak V8 SyntaxError text');

    // Item 5: null body on /api/fetch, osint/username, events/extract, corroborate/weather -> 400 plain message
    for (const ep of ['/api/fetch', '/api/osint/username', '/api/events/extract', '/api/corroborate/weather']) {
      for (const payload of ['null', '[]', '"str"', '42']) {
        const r = await rawPost(port, ep, Buffer.from(payload));
        assert.strictEqual(r.status, 400, `${ep} with ${payload} should return 400, got ${r.status}`);
        assert.ok(r.json && /json object/i.test(r.json.error), `${ep} plain message: ${r.text}`);
        assert.strictEqual(/Cannot read properties of null|TypeError/i.test(r.text), false, `${ep} must not leak internal error`);
      }
    }
    console.log('✓ item 5: invalid JSON and null/non-object bodies return 400 with plain messages');

    // Item 6: AI 500 error -> plain language (never "127.0.0.1 500")
    mode = '500';
    const r500 = await rawPost(port, '/api/ai/classify', Buffer.from(JSON.stringify({ text: 'hello' })));
    assert.strictEqual(r500.status, 502);
    assert.strictEqual(/127\.0\.0\.1 500|fetch failed/i.test(r500.text), false, `must not leak raw status: ${r500.text}`);
    assert.ok(r500.json && /problem on its side/i.test(r500.json.error), `expected plain 500 message: ${r500.text}`);

    // Item 3: Hanging provider -> 504 plain timeout message quickly on /api/ai/classify and /api/agent
    mode = 'hang';
    const t0 = Date.now();
    const rTime1 = await rawPost(port, '/api/ai/classify', Buffer.from(JSON.stringify({ text: 'hello' })));
    assert.strictEqual(rTime1.status, 504, `classify timeout should be 504, got ${rTime1.status}`);
    assert.ok(rTime1.json && /didn't answer in time/i.test(rTime1.json.error), `plain timeout msg: ${rTime1.text}`);
    assert.ok(Date.now() - t0 < 3000, 'classify timeout should fire promptly');

    const t1 = Date.now();
    const rTime2 = await rawPost(port, '/api/agent', Buffer.from(JSON.stringify({ agent: 'scam', case: { text: 'hi' } })));
    assert.strictEqual(rTime2.status, 504, `agent timeout should be 504, got ${rTime2.status}`);
    assert.ok(rTime2.json && /didn't answer in time/i.test(rTime2.json.error), `plain timeout msg: ${rTime2.text}`);
    assert.ok(Date.now() - t1 < 3000, 'agent timeout should fire promptly');
    console.log('✓ item 3: hanging AI provider times out promptly with 504 plain message');

    // Item 6: Refused connection -> plain language (never "fetch failed")
    hangingRes.forEach(r => r.destroy());
    await new Promise(r => mockLlm.close(r));
    const rRefused = await rawPost(port, '/api/ai/classify', Buffer.from(JSON.stringify({ text: 'hello' })));
    assert.strictEqual(rRefused.status, 502);
    assert.strictEqual(/fetch failed|ECONNREFUSED|TypeError/i.test(rRefused.text), false, `must not leak fetch failed: ${rRefused.text}`);
    assert.ok(rRefused.json && /couldn't reach/i.test(rRefused.json.error), `expected plain unreachable msg: ${rRefused.text}`);
    console.log('✓ item 6: raw AI errors (500, fetch failed) mapped to plain language');
  } finally {
    hangingRes.forEach(r => { try { r.destroy(); } catch { } });
    try { mockLlm.close(); } catch { }
    if (!child.killed) child.kill('SIGTERM');
  }
}

main().catch(e => { console.error('✗ server-qa.test.js:', e.message); process.exit(1); });
