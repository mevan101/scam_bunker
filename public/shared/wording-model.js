// Scam Bunker — tiny wording model: a second reader that backs up the rules (docs/WORDING_MODEL.md).
// A hashed character-pattern logistic regression (64 KB of weights, public/shared/wording-model.data.js), trained by
// test/bench/train-wording-model.js. Runs in under a millisecond, offline, with nothing downloaded or uploaded.
// It never decides alone: public/scam.js only asks it when the rules already found a sign, and it can lift the result
// to "Suspicious" at most. Used in the browser, in the Telegram bot and benchmark (vm context) and by the trainer.
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;
  const MAX = 1200, SPLIT = /[^\p{L}\p{M}\p{N}<>]+/u;
  const hash = s => { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } h ^= h >>> 15; h = Math.imul(h, 0x85ebca6b) >>> 0; return (h ^ (h >>> 13)) >>> 0; };
  // Links become one token and every digit becomes 0, so the model learns wording, not particular numbers or sites.
  const prep = t => String(t || '').slice(0, 4 * MAX).toLowerCase().normalize('NFKC')
    .replace(/https?:\/\/\S+|\b[\w-]+\.(com|net|org|xyz|info|top|bd|co|ly|me|io)\S*/g, ' <u> ')
    .replace(/[০-৯]/g, '0').replace(/\d/g, '0').replace(/0{5,}/g, '00000').replace(/\s+/g, ' ').trim().slice(0, MAX);
  const wordKeys = (w, prev) => {
    const p = `_${w}_`, out = ['w' + w]; if (prev) out.push(`b${prev} ${w}`);
    for (let n = 2; n <= 5; n++) for (let i = 0; i + n <= p.length; i++) out.push(n + p.slice(i, i + n));
    return out;
  };
  function features(text, size) {
    const ws = prep(text).split(SPLIT).filter(Boolean), set = new Set();
    ws.forEach((w, i) => wordKeys(w, ws[i - 1]).forEach(k => set.add(hash(k) % size)));
    return [...set];
  }
  const sigmoid = z => 1 / (1 + Math.exp(-z));
  function score(m, text) {
    const x = features(text, m.weights.length); if (!x.length) return 0;
    let z = 0; for (const k of x) z += m.weights[k];
    return sigmoid(m.bias + z * m.scale / Math.sqrt(x.length));
  }
  // The run of words that pushed the score up most, exactly as written, so the reason can quote it.
  function telling(m, text, span = 6) {
    const words = [...String(text || '').slice(0, MAX).matchAll(/\S+/g)].map(x => ({ at: x.index, end: x.index + x[0].length, w: prep(x[0]).split(SPLIT).filter(Boolean) }));
    if (!words.length) return '';
    const gain = words.map(x => x.w.reduce((s, w) => s + wordKeys(w).reduce((a, k) => a + m.weights[hash(k) % m.weights.length], 0), 0));
    let best = 0, top = -Infinity;
    for (let i = 0; i + Math.min(span, words.length) <= words.length; i++) { const s = gain.slice(i, i + span).reduce((a, b) => a + b, 0); if (s > top) { top = s; best = i; } }
    return String(text).slice(words[best].at, words[Math.min(best + span, words.length) - 1].end);
  }
  const decode = b64 => { const s = typeof atob === 'function' ? atob(b64) : Buffer.from(b64, 'base64').toString('latin1'); return Int8Array.from(s, c => (c.charCodeAt(0) << 24) >> 24); };
  let model = null;
  const api = {
    hash, prep, features, score, telling, decode, sigmoid,
    load(d) { model = { ...d, weights: decode(d.weights) }; },
    // null when no model is loaded or the wording is not close enough to known scams.
    check(text) { if (!model) return null; const s = score(model, text); return s >= model.threshold ? { score: s, match: telling(model, text) } : null; },
    get model() { return model; },
  };
  root.ScamBunkerWording = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
