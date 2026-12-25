// Scam Bunker: checks the digital signature inside a PDF (CMS / PKCS#7, RFC 5652) on the device. Browser and Node.
// It answers two questions: was the signed part changed, and what name is in the signer's certificate? It does not check
// that the certificate comes from a trusted issuer, and the page must say so: anyone can make a certificate with any name.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;
  const HASH = { '1.3.14.3.2.26': 'SHA-1', '2.16.840.1.101.3.4.2.1': 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384', '2.16.840.1.101.3.4.2.3': 'SHA-512' };
  const RSA = { '1.2.840.113549.1.1.1': '', '1.2.840.113549.1.1.11': 'SHA-256', '1.2.840.113549.1.1.12': 'SHA-384', '1.2.840.113549.1.1.13': 'SHA-512' };
  const EC = { '1.2.840.10045.4.3.2': 'SHA-256', '1.2.840.10045.4.3.3': 'SHA-384', '1.2.840.10045.4.3.4': 'SHA-512' };
  const CURVE = { '1.2.840.10045.3.1.7': ['P-256', 32], '1.3.132.0.34': ['P-384', 48], '1.3.132.0.35': ['P-521', 66] };
  const fail = code => Object.assign(new Error(code), { code });

  // DER (and the indefinite lengths of BER): → { tag, from, head, to } with the value at head..to.
  function node(b, i, end) {
    if (i + 2 > end) throw fail('der'); const tag = b[i]; if ((tag & 31) === 31) throw fail('der');
    let n = b[i + 1], h = i + 2;
    if (n === 0x80) return { tag, from: i, head: h, to: -1, b, end };
    if (n > 0x80) { const c = n & 127; if (c > 4 || h + c > end) throw fail('der'); n = 0; for (let k = 0; k < c; k++) n = n * 256 + b[h++]; }
    if (h + n > end) throw fail('der'); return { tag, from: i, head: h, to: h + n, next: h + n, b };
  }
  function kids(x, budget = { n: 20000 }) {
    const out = [], lim = x.to < 0 ? x.end : x.to; let i = x.head;
    while (i < lim) {
      if (--budget.n < 0) throw fail('der');
      if (x.to < 0 && x.b[i] === 0 && x.b[i + 1] === 0) { x.to = i; x.next = i + 2; break; }
      const k = node(x.b, i, lim); if (k.to < 0) kids(k, budget); if (k.to < 0) throw fail('der'); out.push(k); i = k.next;
    }
    return out;
  }
  const val = x => x.b.subarray(x.head, x.to), whole = x => x.b.subarray(x.from, x.next), same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const oid = x => { const v = val(x), o = [Math.min(2, v[0] / 40 | 0)]; o.push(v[0] - o[0] * 40); let n = 0; for (let i = 1; i < v.length && i < 40; i++) { n = n * 128 + (v[i] & 127); if (!(v[i] & 128)) { o.push(n); n = 0; } } return o.join('.'); };
  const str = x => x.tag === 0x1e ? new TextDecoder('utf-16be').decode(val(x)) : new TextDecoder(x.tag === 0x0c ? 'utf-8' : 'latin1').decode(val(x));
  function name(x) { const o = {}; for (const set of kids(x)) for (const a of kids(set)) { const [k, v] = kids(a), id = oid(k); const f = { '2.5.4.3': 'cn', '2.5.4.10': 'org', '2.5.4.6': 'country' }[id]; if (f && !o[f]) o[f] = str(v).replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, 120); } return o; }
  const time = x => { const s = str(x), m = /^(\d{2})?(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?/.exec(x.tag === 0x17 ? (+s.slice(0, 2) < 50 ? '20' : '19') + s : s); return m ? `${m[1]}${m[2]}-${m[3]}-${m[4]}` : ''; };
  function cert(x) {
    const t = kids(kids(x)[0]); const i = t[0].tag === 0xa0 ? 1 : 0;
    return { serial: val(t[i]), issuerRaw: whole(t[i + 2]), issuer: name(t[i + 2]), until: time(kids(t[i + 3])[1]), subjectRaw: whole(t[i + 4]), subject: name(t[i + 4]), spki: t[i + 5] };
  }
  // An ECDSA signature is two numbers in DER; WebCrypto wants them side by side.
  function pair(sig, size) { const out = new Uint8Array(size * 2); kids(node(sig, 0, sig.length)).slice(0, 2).forEach((x, i) => { let v = val(x); while (v.length > size && v[0] === 0) v = v.subarray(1); if (v.length > size) throw fail('der'); out.set(v, size * (i + 1) - v.length); }); return out; }

  async function one(u8, r) {
    const [a, b, c, d] = r, len = u8.length; if (a !== 0 || c < b || c + d > len || u8[b] !== 0x3c || u8[c - 1] !== 0x3e || c - b > 400000) throw fail('range'); // the only gap allowed is the signature itself
    const hex = new TextDecoder('latin1').decode(u8.subarray(b + 1, c - 1)).replace(/\s+/g, ''); if (!hex || hex.length % 2 || /[^0-9a-f]/i.test(hex)) throw fail('range');
    const der = Uint8Array.from({ length: hex.length / 2 }, (_, i) => parseInt(hex.substr(i * 2, 2), 16));
    const top = node(der, 0, der.length), ci = kids(top); if (oid(ci[0]) !== '1.2.840.113549.1.7.2') throw fail('kind');
    const sd = kids(kids(ci[1])[0]), certs = sd.filter(x => x.tag === 0xa0).flatMap(x => kids(x)).filter(x => x.tag === 0x30).slice(0, 20), infos = kids(sd[sd.length - 1]); if (infos.length !== 1) throw fail('kind');
    if (kids(sd[2]).length > 1) throw fail('kind'); // the signed data is inside the signature, not the file
    const si = kids(infos[0]), sid = si[1], digest = HASH[oid(kids(si[2])[0])]; if (!digest) throw fail('kind');
    const attrs = si[3].tag === 0xa0 ? si[3] : null, alg = si[attrs ? 4 : 3], sig = val(si[attrs ? 5 : 4]);
    let mine = null; for (const x of certs) { try { const k = cert(x); if (sid.tag === 0x30) { const [iss, ser] = kids(sid); if (same(whole(iss), k.issuerRaw) && same(val(ser), k.serial)) mine = k; } else if (certs.length === 1) mine = k; } catch { } }
    if (!mine) throw fail('kind');
    const out = { signer: mine.subject.cn || mine.subject.org || '', org: mine.subject.org || '', issuer: mine.issuer.cn || mine.issuer.org || '', self: same(mine.issuerRaw, mine.subjectRaw), date: '', whole: !u8.subarray(c + d).some(v => v > 32) };
    const body = new Uint8Array(b + d); body.set(u8.subarray(0, b)); body.set(u8.subarray(c, c + d), b);
    const sum = new Uint8Array(await crypto.subtle.digest(digest, body)); let signed = body;
    if (attrs) {
      let md = null; for (const x of kids(attrs)) { const [k, set] = kids(x), id = oid(k); if (id === '1.2.840.113549.1.9.4') md = val(kids(set)[0]); if (id === '1.2.840.113549.1.9.5') out.date = time(kids(set)[0]); }
      if (!md || !same(md, sum)) return { ...out, state: 'changed' };
      signed = whole(attrs).slice(); signed[0] = 0x31;
    }
    if (digest === 'SHA-1') throw Object.assign(fail('kind'), { out }); // too old to rely on
    const ao = oid(kids(alg)[0]), spki = whole(mine.spki); let ok;
    if (ao in RSA) { const h = RSA[ao] || digest, k = await crypto.subtle.importKey('spki', spki, { name: 'RSASSA-PKCS1-v1_5', hash: h }, false, ['verify']); if (k.algorithm.modulusLength < 2048) throw Object.assign(fail('kind'), { out }); ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', k, sig, signed); }
    else if (ao in EC) { const cv = CURVE[oid(kids(kids(mine.spki)[0])[1])]; if (!cv) throw Object.assign(fail('kind'), { out }); const k = await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: cv[0] }, false, ['verify']); ok = await crypto.subtle.verify({ name: 'ECDSA', hash: EC[ao] }, k, pair(sig, cv[1]), signed); }
    else throw Object.assign(fail('kind'), { out });
    return { ...out, state: ok ? 'valid' : 'changed' };
  }
  // → [{ state, signer, org, issuer, self, date, whole }]. state: valid | changed | unknown (a kind we cannot check).
  // whole: nothing was added to the file after this signature. A later signature also adds to the file.
  async function verify(u8) {
    const s = new TextDecoder('latin1').decode(u8), out = [];
    for (const m of [...s.matchAll(/\/ByteRange\s{0,10}\[\s{0,10}(\d{1,10})\s{1,10}(\d{1,10})\s{1,10}(\d{1,10})\s{1,10}(\d{1,10})\s{0,200}\]/g)].slice(0, 5)) {
      try { out.push(await one(u8, m.slice(1).map(Number))); } catch (e) { out.push({ signer: '', org: '', issuer: '', self: false, date: '', whole: false, ...(e && e.out), state: 'unknown' }); }
    }
    return out;
  }
  const api = { verify };
  root.ScamBunkerPdfSign = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
