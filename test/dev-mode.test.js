// Regression test for item 1: `npm run dev` (scripts/dev.js) without .env
// Spawns dev mode in a temp copy without .env, edits a server file, confirms restart, confirms no orphan.
'use strict';
const assert = require('assert');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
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

function getBootId(port, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: '/__dev/reload', headers: { Host: `127.0.0.1:${port}` } }, res => {
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`HTTP ${res.statusCode}`)); }
      let buf = '';
      res.on('data', chunk => {
        buf += chunk.toString('utf8');
        const m = /event: boot\ndata: ([^\n]+)\n/.exec(buf);
        if (m) { clearTimeout(timer); req.destroy(); resolve(m[1]); }
      });
      res.on('error', () => { });
    });
    const timer = setTimeout(() => { req.destroy(); reject(new Error('timeout waiting for boot event')); }, timeoutMs);
    req.on('error', e => { clearTimeout(timer); reject(e); });
  });
}

async function waitForBoot(port, prevBoot = null, deadlineMs = 10000) {
  const end = Date.now() + deadlineMs;
  while (Date.now() < end) {
    try {
      const id = await getBootId(port, 1500);
      if (!prevBoot || id !== prevBoot) return id;
    } catch { /* restarting */ }
    await new Promise(r => setTimeout(r, 150));
  }
  throw new Error(prevBoot ? `server did not restart (still boot ${prevBoot})` : 'server did not start');
}

function isListening(port) {
  return new Promise(resolve => {
    const s = net.connect({ host: '127.0.0.1', port });
    s.once('connect', () => { s.destroy(); resolve(true); });
    s.once('error', () => resolve(false));
  });
}

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-dev-test-'));
  let child = null;
  try {
    // Copy minimal files needed to run scripts/dev.js without .env
    fs.copyFileSync(path.join(ROOT, 'server.js'), path.join(tmp, 'server.js'));
    fs.copyFileSync(path.join(ROOT, 'package.json'), path.join(tmp, 'package.json'));
    fs.mkdirSync(path.join(tmp, 'scripts'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'scripts', 'dev.js'), path.join(tmp, 'scripts', 'dev.js'));
    fs.cpSync(path.join(ROOT, 'server'), path.join(tmp, 'server'), { recursive: true });
    fs.symlinkSync(path.join(ROOT, 'public'), path.join(tmp, 'public'));
    if (fs.existsSync(path.join(ROOT, 'data'))) fs.symlinkSync(path.join(ROOT, 'data'), path.join(tmp, 'data'));
    assert.strictEqual(fs.existsSync(path.join(tmp, '.env')), false, 'temp clone must have no .env');

    const port = await freePort();
    let out = '', err = '';
    child = spawn(process.execPath, [path.join(tmp, 'scripts', 'dev.js')], {
      cwd: tmp,
      env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', ANTHROPIC_API_KEY: '', LLM_BASE_URL: '', OMNIROUTE_API_KEY: '', OLLAMA_URL: 'http://127.0.0.1:1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout.on('data', d => { out += d.toString(); });
    child.stderr.on('data', d => { err += d.toString(); });

    const boot1 = await waitForBoot(port);
    assert.ok(boot1, 'got initial boot id');
    assert.strictEqual(/ENOENT/.test(err), false, `unexpected ENOENT in stderr:\n${err}`);
    assert.strictEqual(/Error:/.test(err), false, `unexpected error stack trace in stderr:\n${err}`);

    // Edit a file under server/ and confirm node --watch restarts the server (new BOOT_ID)
    const target = path.join(tmp, 'server', 'ai.js');
    fs.appendFileSync(target, '\n// dev-watch-touch\n');
    const boot2 = await waitForBoot(port, boot1, 12000);
    assert.notStrictEqual(boot2, boot1, 'server should restart with a new boot id after editing server/ai.js');

    // Stop dev launcher and confirm no orphan server remains on the port
    const exited = new Promise(resolve => child.once('exit', (code, sig) => resolve({ code, sig })));
    child.kill('SIGTERM');
    await Promise.race([exited, new Promise((_, rej) => setTimeout(() => rej(new Error('dev launcher did not exit')), 5000))]);
    child = null;

    // Give OS a brief moment to close sockets, then verify port is no longer listening
    let stillUp = true;
    for (let i = 0; i < 20; i++) {
      stillUp = await isListening(port);
      if (!stillUp) break;
      await new Promise(r => setTimeout(r, 100));
    }
    assert.strictEqual(stillUp, false, 'no orphan server should remain listening after stopping dev mode');
    console.log('✓ dev mode without .env: starts cleanly, restarts on server/ edit, leaves no orphan');
  } finally {
    if (child && !child.killed) { try { child.kill('SIGKILL'); } catch { } }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

main().catch(e => { console.error('✗ dev-mode.test.js:', e.message); process.exit(1); });
