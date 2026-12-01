// The AI benchmark's bulwark-bench-tr download uses the guarded dataset fetcher (offline: the network is faked).
const assert = require('assert'), fs = require('fs'), path = require('path'), os = require('os');
process.env.BENCH_CACHE = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-ai-bench-'));
const ds = require('./bench/datasets.js');
const { bulwark, BULWARK } = require('./bench/ai-local-bench.js');
const log = console.log;

(async () => {
  const file = path.join(process.env.BENCH_CACHE, 'bulwark-real_sms.jsonl');
  const fake = routes => { const seen = []; ds._setRequest(async (url, opts) => {
    seen.push(url);
    assert.strictEqual(opts.followRedirects, false, 'every hop is checked by the caller');
    assert.ok(opts.maxBytes > 0 && opts.maxBytes <= 64 * 1024 * 1024, 'size cap');
    assert.ok(opts.timeoutMs > 0, 'timeout');
    const r = routes[url]; if (!r) throw new Error('unexpected ' + url);
    return { status: r.status || 200, location: r.location || null, headers: {}, buffer: Buffer.from(r.body || '') };
  }); return seen; };
  console.log = () => {};
  try {
    // A redirect off the allowlist is refused before it is contacted; nothing is stored.
    let seen = fake({ [BULWARK.url]: { status: 302, location: 'https://evil.example/real_sms.jsonl' } });
    assert.deepStrictEqual(await bulwark('test'), []);
    assert.deepStrictEqual(seen, [BULWARK.url]);
    assert.ok(!fs.existsSync(file));

    // Bytes that do not match the pinned SHA-256 are refused before they are written or parsed.
    fake({ [BULWARK.url]: { body: '{"eval_split":"test","label":"fraud","text":"tampered"}\n' } });
    assert.deepStrictEqual(await bulwark('test'), []);
    assert.ok(!fs.existsSync(file), 'a tampered file is never cached');

    // A matching file passes through an allowlisted Hugging Face CDN hop and is parsed.
    const body = '{"eval_split":"test","label":"fraud","text":"a"}\n{"eval_split":"test","label":"spam","text":"b"}\n{"eval_split":"dev","label":"legitimate","text":"c"}\n';
    const pinned = BULWARK.sha256; BULWARK.sha256 = ds.sha256(Buffer.from(body));
    try {
      seen = fake({ [BULWARK.url]: { status: 302, location: 'https://cas-bridge.xethub.hf.co/x' }, 'https://cas-bridge.xethub.hf.co/x': { body } });
      assert.deepStrictEqual(await bulwark('test'), [[1, 'a']]);
      assert.deepStrictEqual(seen, [BULWARK.url, 'https://cas-bridge.xethub.hf.co/x']);
      seen = fake({});
      assert.deepStrictEqual(await bulwark('dev'), [[0, 'c']], 'the verified cached copy is reused');
      assert.deepStrictEqual(seen, []);
    } finally { BULWARK.sha256 = pinned; }
  } finally { console.log = log; ds._setRequest(null); }
  console.log('ai-local bench download guard ok');
})().catch(e => { console.log = log; console.error(e); process.exit(1); });
