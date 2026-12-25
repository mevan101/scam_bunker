// Scam Bunker: reads PDF and Word (.docx) files on the device, with no library: text, links, who made the file and when,
// how often it was saved, and scanned pages (as JPEG, for the text reader). Pure: works in the browser and in Node.
// Files are untrusted. Every loop is bounded, sizes are capped, and nothing in a file is ever run.
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;
  const MAX = { file: 20e6, stream: 12e6, total: 60e6, objects: 60000, pages: 30, ops: 400000, text: 60000, images: 3, ranges: 300000, ms: 10000 };

  const latin = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 32768) s += String.fromCharCode.apply(null, u8.subarray(i, i + 32768)); return s; };
  const bytes = s => { const u = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i); return u; };
  const fail = (code, msg) => Object.assign(new Error(msg || code), { code });

  // Inflates with a size limit, and keeps what it got when the data is cut short.
  async function inflate(u8, format, budget) {
    const limit = Math.min(MAX.stream, budget ? budget.left : MAX.stream), out = []; let n = 0;
    const ds = new DecompressionStream(format), w = ds.writable.getWriter(), r = ds.readable.getReader();
    w.write(u8).catch(() => { }); w.close().catch(() => { });
    try { for (;;) { const { value, done } = await r.read(); if (done) break; n += value.length; if (n > limit) { r.cancel().catch(() => { }); throw fail('too-big'); } out.push(value); } }
    catch (e) { if (e.code === 'too-big' || !n) throw e; }
    if (budget) budget.left -= n;
    const all = new Uint8Array(n); let p = 0; for (const c of out) { all.set(c, p); p += c.length; }
    return all;
  }

  // ======================= PDF: syntax =======================
  class Name { constructor(n) { this.n = n; } }
  class Ref { constructor(r) { this.r = r; } }
  class Str { constructor(s) { this.s = s; } }
  class Op { constructor(o) { this.o = o; } }
  const WS = '\0\t\n\f\r ', DELIM = '()<>[]{}/%';
  const ESC = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' };
  class Lexer {
    constructor(s, pos = 0, end = s.length) { this.s = s; this.p = pos; this.end = end; }
    ws() { const { s, end } = this; for (; this.p < end;) { const c = s[this.p]; if (WS.includes(c)) this.p++; else if (c === '%') { while (this.p < end && s[this.p] !== '\n' && s[this.p] !== '\r') this.p++; } else break; } }
    word() { const a = this.p; while (this.p < this.end && !WS.includes(this.s[this.p]) && !DELIM.includes(this.s[this.p])) this.p++; return this.s.slice(a, this.p); }
    // undefined = end of input; an Op for anything that is not a value (including ']' and '>>').
    next(depth = 0) {
      this.ws(); const { s, end } = this; if (this.p >= end) return undefined;
      const c = s[this.p];
      if (c === '/') { this.p++; return new Name(this.word().replace(/#([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)))); }
      if (c === '(') return this.str();
      if (c === '<' && s[this.p + 1] === '<') {
        this.p += 2; const d = Object.create(null); if (depth > 40) throw fail('too-deep');
        for (;;) { const k = this.next(depth + 1); if (k === undefined || (k instanceof Op && k.o === '>>')) return d; if (!(k instanceof Name)) continue; const v = this.value(depth + 1); if (v instanceof Op) { if (v.o === '>>') return d; continue; } if (v === undefined) return d; d[k.n] = v; }
      }
      if (c === '<') { const e = s.indexOf('>', this.p), z = e < 0 || e > end ? end : e; let h = s.slice(this.p + 1, z).replace(/[^0-9a-f]/gi, ''); this.p = z + 1; if (h.length % 2) h += '0'; let o = ''; for (let i = 0; i < h.length; i += 2) o += String.fromCharCode(parseInt(h.slice(i, i + 2), 16)); return new Str(o); }
      if (c === '[') { this.p++; const a = []; if (depth > 40) throw fail('too-deep'); for (;;) { const v = this.value(depth + 1); if (v === undefined || (v instanceof Op && v.o === ']')) return a; if (!(v instanceof Op)) a.push(v); } }
      if (c === '>' && s[this.p + 1] === '>') { this.p += 2; return new Op('>>'); }
      if (DELIM.includes(c)) { this.p++; return new Op(c); }
      const w = this.word();
      if (/^[+-]?(\d+\.?\d*|\.\d+)$/.test(w)) return +w;
      if (/^[+-]{0,2}[\d.]+(-[\d.]*)?$/.test(w)) return parseFloat(w.replace(/^[+-]+/, '-')) || 0;
      return w === 'true' ? true : w === 'false' ? false : w === 'null' ? null : new Op(w);
    }
    // A value, reading "12 0 R" as a reference.
    value(depth) {
      const v = this.next(depth);
      if (typeof v === 'number' && Number.isInteger(v) && v >= 0) { const m = /^[\0\t\n\f\r ]{1,4}\d{1,5}[\0\t\n\f\r ]{1,4}R(?![\w])/.exec(this.s.slice(this.p, this.p + 16)); if (m) { this.p += m[0].length; return new Ref(v); } }
      return v;
    }
    str() {
      const { s, end } = this; let d = 1, o = []; this.p++;
      while (this.p < end) {
        const c = s[this.p++];
        if (c === '\\') {
          const e = s[this.p++]; if (e === undefined) break;
          if (e >= '0' && e <= '7') { let n = e; while (n.length < 3 && s[this.p] >= '0' && s[this.p] <= '7') n += s[this.p++]; o.push(String.fromCharCode(parseInt(n, 8) & 255)); }
          else if (e === '\r') { if (s[this.p] === '\n') this.p++; } else if (e !== '\n') o.push(ESC[e] || e);
        } else if (c === '(') { d++; o.push(c); } else if (c === ')') { if (!--d) break; o.push(c); } else o.push(c);
      }
      return new Str(o.join(''));
    }
  }
  const nm = v => v instanceof Name ? v.n : '';
  const isDict = v => !!v && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Name) && !(v instanceof Ref) && !(v instanceof Str) && !(v instanceof Op);

  // Windows-1252, the usual encoding of simple fonts and close enough to the others for letters and digits.
  const CP = '€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ';
  const cp1252 = c => c >= 128 && c < 160 ? CP[c - 128] : String.fromCharCode(c);
  const GLYPH = { space: ' ', period: '.', comma: ',', colon: ':', semicolon: ';', hyphen: '-', slash: '/', at: '@', parenleft: '(', parenright: ')', bracketleft: '[', bracketright: ']', quotesingle: '\'', quotedbl: '"', quoteleft: '‘', quoteright: '’', quotedblleft: '“', quotedblright: '”', endash: '–', emdash: '—', bullet: '•', percent: '%', ampersand: '&', underscore: '_', dollar: '$', sterling: '£', Euro: '€', plus: '+', equal: '=', asterisk: '*', numbersign: '#', exclam: '!', question: '?', fi: 'fi', fl: 'fl', ff: 'ff', ffi: 'ffi', ffl: 'ffl', nbspace: ' ', bar: '|', less: '<', greater: '>', zero: '0', one: '1', two: '2', three: '3', four: '4', five: '5', six: '6', seven: '7', eight: '8', nine: '9', ellipsis: '…', copyright: '©', registered: '®', trademark: '™', degree: '°', aacute: 'á', eacute: 'é', iacute: 'í', oacute: 'ó', uacute: 'ú', ntilde: 'ñ', udieresis: 'ü', odieresis: 'ö', adieresis: 'ä' };
  const glyph = n => n in GLYPH ? GLYPH[n] : /^[A-Za-z]$/.test(n) ? n : /^uni[0-9A-F]{4}$/.test(n) ? String.fromCharCode(parseInt(n.slice(3), 16)) : null;
  const utf16 = s => { let o = ''; for (let i = 0; i + 1 < s.length; i += 2) o += String.fromCharCode(s.charCodeAt(i) << 8 | s.charCodeAt(i + 1)); return o; };
  const textOf = v => { if (!(v instanceof Str)) return ''; const s = v.s; if (s.startsWith('\xfe\xff')) return utf16(s.slice(2)); if (s.startsWith('\xef\xbb\xbf')) return new TextDecoder().decode(bytes(s.slice(3))); return [...s].map(c => cp1252(c.charCodeAt(0))).join(''); };

  // "D:20260314101500+06'00'" → ISO string, or null.
  function pdfDate(s) {
    const m = /^(?:D:)?(\d{4})(\d\d)?(\d\d)?(\d\d)?(\d\d)?(\d\d)?\s*(?:Z|([+-])(\d\d)'?(\d\d)?)?/.exec(String(s || '').trim()); if (!m) return null;
    const off = m[7] ? (m[7] === '-' ? -1 : 1) * (+m[8] * 60 + (+m[9] || 0)) : 0;
    const t = Date.UTC(+m[1], (+m[2] || 1) - 1, +m[3] || 1, +m[4] || 0, +m[5] || 0, +m[6] || 0) - off * 6e4;
    return +m[1] > 1990 && Number.isFinite(t) ? new Date(t).toISOString() : null;
  }

  function parseCMap(s) {
    const map = new Map(), lx = new Lexer(s), len = new Set(); let stack = [], n = 0, ranges = 0;
    const num = v => { let x = 0; for (const c of v.s) x = x * 256 + c.charCodeAt(0); return x; };
    for (let v; (v = lx.next()) !== undefined && n++ < 200000;) {
      if (!(v instanceof Op)) { stack.push(v); continue; }
      if (v.o === 'endcodespacerange') stack.forEach(x => x instanceof Str && len.add(x.s.length));
      else if (v.o === 'endbfchar') { for (let i = 0; i + 1 < stack.length; i += 2) if (stack[i] instanceof Str && stack[i + 1] instanceof Str) map.set(num(stack[i]), utf16(stack[i + 1].s)); }
      else if (v.o === 'endbfrange') for (let i = 0; i + 2 < stack.length; i += 3) {
        const [a, b, d] = stack.slice(i, i + 3); if (!(a instanceof Str && b instanceof Str)) continue;
        const lo = num(a), hi = Math.min(num(b), lo + 65535); if (map.size > 100000) break;
        if (Array.isArray(d)) d.forEach((x, k) => x instanceof Str && map.set(lo + k, utf16(x.s)));
        else if (d instanceof Str) { const t = utf16(d.s), head = t.slice(0, -1), last = t.charCodeAt(t.length - 1); for (let c = lo; c <= hi && ranges++ < MAX.ranges; c++) map.set(c, head + String.fromCharCode(last + c - lo)); }
      }
      stack = [];
    }
    return { map, two: len.size ? Math.max(...len) > 1 : null };
  }

  // ======================= PDF: locked files that open without a password =======================
  // Many genuine letters are locked against editing. They open for anyone, so the key comes from an empty password.
  // A file that needs a password stays locked.
  const K5 = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296)), R5 = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  function md5(u8) {
    const n = u8.length, len = (n + 72) >> 6 << 6, b = new Uint8Array(len), dv = new DataView(b.buffer), h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    b.set(u8); b[n] = 128; dv.setUint32(len - 8, n * 8, true);
    for (let o = 0; o < len; o += 64) {
      let [A, B, C, D] = h;
      for (let i = 0; i < 64; i++) { const q = i >> 4, f = q === 0 ? (B & C) | (~B & D) : q === 1 ? (D & B) | (~D & C) : q === 2 ? B ^ C ^ D : C ^ (B | ~D), g = [i, 5 * i + 1, 3 * i + 5, 7 * i][q] & 15, x = (A + f + K5[i] + dv.getUint32(o + g * 4, true)) >>> 0, r = R5[q * 4 + (i & 3)]; A = D; D = C; C = B; B = (B + (x << r | x >>> 32 - r)) >>> 0; }
      [A, B, C, D].forEach((v, i) => { h[i] = (h[i] + v) >>> 0; });
    }
    const out = new Uint8Array(16), o = new DataView(out.buffer); h.forEach((v, i) => o.setUint32(i * 4, v, true)); return out;
  }
  function rc4(key, d) { const S = Uint8Array.from({ length: 256 }, (_, i) => i), o = new Uint8Array(d.length); for (let i = 0, j = 0; i < 256; i++) { j = j + S[i] + key[i % key.length] & 255; [S[i], S[j]] = [S[j], S[i]]; } for (let k = 0, i = 0, j = 0; k < d.length; k++) { i = i + 1 & 255; j = j + S[i] & 255; [S[i], S[j]] = [S[j], S[i]]; o[k] = d[k] ^ S[S[i] + S[j] & 255]; } return o; }
  const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
  const aesKey = (k, use) => crypto.subtle.importKey('raw', k, 'AES-CBC', false, [use]);
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const PAD = bytes('\x28\xBF\x4E\x5E\x4E\x75\x8A\x41\x64\x00\x4E\x56\xFF\xFA\x01\x08\x2E\x2E\x00\xB6\xD0\x68\x3E\x80\x2F\x0C\xA9\xFE\x64\x53\x69\x7A');
  async function hash6(salt, R) { // ISO 32000-2, algorithm 2.B, with an empty password
    let K = new Uint8Array(await crypto.subtle.digest('SHA-256', salt)); if (R < 6) return K;
    for (let i = 0, last = 0; i < 64 || last > i - 32; i++) {
      const one = K, k1 = new Uint8Array(one.length * 64); for (let j = 0; j < 64; j++) k1.set(one, j * one.length);
      const E = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: K.subarray(16, 32) }, await aesKey(K.slice(0, 16), 'encrypt'), k1)).subarray(0, k1.length);
      const m = E.subarray(0, 16).reduce((a, x) => a + x, 0) % 3; K = new Uint8Array(await crypto.subtle.digest(['SHA-256', 'SHA-384', 'SHA-512'][m], E)); last = E[E.length - 1];
    }
    return K.slice(0, 32);
  }
  // → { stream(bytes, num, gen), string(...) }, or null when a password is needed or the method is unknown.
  async function unlock(enc, id, get) {
    const g = k => get(enc[k]), V = g('V') || 0, R = g('R') || 0, O = bytes((g('O') || { s: '' }).s), U = bytes((g('U') || { s: '' }).s);
    if (nm(g('Filter')) !== 'Standard' || ![1, 2, 4, 5].includes(V)) return null;
    const cf = get((g('CF') || {}).StdCF) || {}, cfm = V < 4 ? 'V2' : nm(get(cf.CFM)), kind = k => V >= 4 && nm(g(k)) !== 'StdCF' ? 'none' : cfm; let key;
    if (V === 5) {
      const val = U.slice(32, 40), ks = U.slice(40, 48); if (!same(await hash6(val, R), U.slice(0, 32))) return null;
      // Unwrapping has no padding, so a block that decrypts to valid padding is added at the end.
      const ik = await hash6(ks, R), ue = bytes((g('UE') || { s: '' }).s).slice(0, 32), tail = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: ue.slice(16, 32) }, await aesKey(ik, 'encrypt'), new Uint8Array(0)));
      key = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: new Uint8Array(16) }, await aesKey(ik, 'decrypt'), cat(ue, tail)));
    } else {
      const n = R === 2 ? 5 : Math.min(16, Math.max(5, ((V === 4 ? 128 : g('Length')) || 40) / 8)), P = (g('P') || 0) | 0;
      let h = md5(cat(PAD, O.slice(0, 32), Uint8Array.of(P & 255, P >> 8 & 255, P >> 16 & 255, P >>> 24), id, R >= 4 && g('EncryptMetadata') === false ? Uint8Array.of(255, 255, 255, 255) : new Uint8Array()));
      if (R >= 3) for (let i = 0; i < 50; i++) h = md5(h.subarray(0, n)); key = h.slice(0, n);
      let u; if (R === 2) u = rc4(key, PAD); else { u = md5(cat(PAD, id)); for (let i = 0; i < 20; i++) u = rc4(key.map(x => x ^ i), u); }
      if (!same(u, U.slice(0, u.length))) return null;
    }
    const make = how => async (d, num, gen) => {
      if (how === 'none') return d; if (!['V2', 'AESV2', 'AESV3'].includes(how)) throw fail('filter', how);
      const k = how === 'AESV3' ? key : md5(cat(key, Uint8Array.of(num & 255, num >> 8 & 255, num >> 16 & 255, gen & 255, gen >> 8 & 255), how === 'AESV2' ? bytes('sAlT') : new Uint8Array())).slice(0, Math.min(16, key.length + 5));
      if (how === 'V2') return rc4(k, d); const len = d.length - d.length % 16; if (len < 32) return new Uint8Array();
      return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: d.slice(0, 16) }, await aesKey(k, 'decrypt'), d.slice(16, len)));
    };
    return { stream: make(kind('StmF')), string: make(kind('StrF')) };
  }

  // ======================= PDF: document =======================
  async function readPdf(u8) {
    if (u8.length > MAX.file) throw fail('too-big');
    const s = latin(u8), head = s.indexOf('%PDF-'); if (head < 0 || head > 1024) throw fail('not-pdf');
    let lock = null; const objs = new Map(), budget = { left: MAX.total }, trailers = [];
    const get = v => { for (let i = 0; i < 20 && v instanceof Ref; i++) { const o = objs.get(v.r); v = o ? o.v : null; } return v instanceof Ref ? null : v; };
    const streamOf = v => { for (let i = 0; i < 20 && v instanceof Ref; i++) { const o = objs.get(v.r); if (!o) return null; if (o.raw) return o; v = o.v; } return null; };
    async function data(o, stopAtImage) {
      if (o.data) return o.data;
      let d = bytes(s.slice(o.raw[0], o.raw[1])); if (lock && nm(o.v.Type) !== 'XRef') d = await lock.stream(d, o.num, o.gen);
      const f = get(o.v.Filter), list = (Array.isArray(f) ? f : f ? [f] : []).map(x => nm(get(x)));
      for (const x of list) {
        if (x === 'FlateDecode' || x === 'Fl') d = await inflate(d, 'deflate', budget);
        else if (x === 'ASCIIHexDecode' || x === 'AHx') d = bytes(new Lexer('<' + latin(d) + '>').next().s);
        else if (x === 'ASCII85Decode' || x === 'A85') d = a85(latin(d));
        else if (stopAtImage && (x === 'DCTDecode' || x === 'DCT')) return d;
        else throw fail('filter', x);
      }
      return o.data = d;
    }
    // Every object is found by scanning, so a damaged cross-reference table does not matter. Later copies win: that is
    // how a PDF records an edit.
    const re = /(\d{1,9})[\0\t\n\f\r ]{1,4}(\d{1,5})[\0\t\n\f\r ]{1,4}obj(?![a-z])|(?:^|[\r\n])[ \t]{0,4}trailer(?![a-z])/g; let m, count = 0;
    while ((m = re.exec(s)) && count++ < MAX.objects) {
      const lx = new Lexer(s, re.lastIndex); let v;
      try { v = lx.value(); } catch { continue; }
      if (m[1] === undefined) { if (isDict(v)) trailers.push(v); re.lastIndex = Math.max(re.lastIndex, lx.p); continue; }
      if (v instanceof Op) continue;
      const o = { v, at: m.index, num: +m[1], gen: +m[2] }; lx.ws();
      if (isDict(v) && s.startsWith('stream', lx.p)) {
        let a = lx.p + 6; if (s[a] === '\r') a++; if (s[a] === '\n') a++;
        const L = v.Length; let b = typeof L === 'number' && /^\s{0,3}endstream/.test(s.slice(a + L, a + L + 12)) ? a + L : s.indexOf('endstream', a);
        if (b < 0) b = s.length; o.raw = [a, b]; lx.p = b;
      }
      objs.set(+m[1], o); re.lastIndex = Math.max(re.lastIndex, lx.p);
      if (o.raw && nm(v.Type) === 'XRef') trailers.push(v);
    }
    const encrypted = trailers.some(t => t.Encrypt);
    const out = { kind: 'pdf', text: '', pages: 0, links: [], images: [], meta: {}, encrypted, saves: 0, signed: false, runs: false, unreadable: 0, watermarks: [] };
    const wm = []; let inMark = 0;
    const linear = /\/Linearized\b/.test(s.slice(head, head + 2048));
    out.saves = Math.max(1, (s.match(/startxref/g) || []).length - (linear ? 1 : 0));
    if (encrypted) {
      const t = trailers.filter(x => x.Encrypt).pop(), e = get(t.Encrypt), id = get(t.ID);
      try { lock = isDict(e) ? await unlock(e, Array.isArray(id) && id[0] instanceof Str ? bytes(id[0].s) : new Uint8Array(), get) : null; } catch { lock = null; }
      if (!lock) return out;
      out.encrypted = false; out.locked = true;
      const fix = async (v, o, depth) => { if (depth > 40 || !v || typeof v !== 'object') return; if (v instanceof Str) { try { v.s = latin(await lock.string(bytes(v.s), o.num, o.gen)); } catch { v.s = ''; } } else if (Array.isArray(v) || isDict(v)) for (const x of Object.values(v)) await fix(x, o, depth + 1); };
      for (const o of objs.values()) if (o.v !== e && !(o.raw && nm(o.v.Type) === 'XRef')) await fix(o.v, o, 0);
    }
    for (const o of [...objs.values()].filter(x => x.raw && nm(x.v.Type) === 'ObjStm').sort((a, b) => a.at - b.at)) {
      try {
        const t = latin(await data(o)), N = Math.min(+get(o.v.N) || 0, MAX.objects), first = +get(o.v.First) || 0, lx = new Lexer(t), idx = [];
        for (let i = 0; i < N; i++) { const a = lx.next(), b = lx.next(); if (typeof a !== 'number' || typeof b !== 'number') break; idx.push([a, b]); }
        for (const [n, off] of idx) { const old = objs.get(n); if (old && old.at > o.at) continue; objs.set(n, { v: new Lexer(t, first + off).value(), at: o.at }); }
      } catch (e) { if (e.code === 'too-big') throw e; }
    }
    // ---------- Who made it ----------
    const info = trailers.map(t => get(t.Info)).filter(isDict).pop() || {};
    const clean = x => textOf(get(x)).replace(/[\0-\x1f]+/g, ' ').trim().slice(0, 200);
    const rootDict = trailers.map(t => get(t.Root)).filter(isDict).pop() || [...objs.values()].map(o => o.v).find(v => isDict(v) && nm(v.Type) === 'Catalog') || {};
    let xmp = ''; try { const x = streamOf(rootDict.Metadata); if (x) xmp = new TextDecoder().decode(await data(x)).slice(0, 200000); } catch { }
    const xm = k => { const q = new RegExp(`${k}(?:>|=["'])([^<"']{1,200})`).exec(xmp); return q ? unxml(q[1]).trim() : ''; };
    const iso = v => { const t = Date.parse(v); return Number.isFinite(t) ? new Date(t).toISOString() : null; };
    out.meta = { title: clean(info.Title), author: clean(info.Author), creator: clean(info.Creator) || xm('xmp:CreatorTool'), producer: clean(info.Producer) || xm('pdf:Producer'),
      created: pdfDate(clean(info.CreationDate)) || iso(xm('xmp:CreateDate')), modified: pdfDate(clean(info.ModDate)) || iso(xm('xmp:ModifyDate')) };
    for (const { v } of objs.values()) {
      if (!isDict(v)) continue;
      if (nm(v.Type) === 'Sig' || (v.ByteRange && v.Contents)) out.signed = true;
      if (nm(v.S) === 'Launch') out.runs = true;
    }
    const oa = get(rootDict.OpenAction); if (isDict(oa) && nm(oa.S) === 'JavaScript') out.runs = true;
    // ---------- Pages ----------
    const pages = [], seen = new Set();
    (function walk(ref, res, depth) {
      if (pages.length >= MAX.pages || depth > 30 || (ref instanceof Ref && (seen.has(ref.r) || !seen.add(ref.r)))) return;
      const n = get(ref); if (!isDict(n)) return;
      const r = n.Resources || res, kids = get(n.Kids);
      if (Array.isArray(kids)) kids.forEach(k => walk(k, r, depth + 1)); else pages.push({ n, r });
    })(rootDict.Pages, null, 0);
    if (!pages.length) for (const { v } of objs.values()) if (isDict(v) && nm(v.Type) === 'Page' && pages.length < MAX.pages) pages.push({ n: v, r: v.Resources });
    out.pages = pages.length;
    const fonts = new Map(), st = { ops: 0, lost: 0, seen: 0, ranges: 0, end: Date.now() + MAX.ms };
    async function font(ref) {
      const key = ref instanceof Ref ? ref.r : ref; if (fonts.has(key)) return fonts.get(key);
      const f = get(ref) || {}, type0 = nm(get(f.Subtype)) === 'Type0', r = { two: type0, map: null, w: new Map(), dw: type0 ? 1000 : 500, diff: null, simple: !type0, k: 1 };
      fonts.set(key, r);
      const tu = streamOf(f.ToUnicode); if (tu) { try { const c = parseCMap(latin(await data(tu))); r.map = c.map; if (type0 && c.two !== null) r.two = c.two; } catch (e) { if (e.code === 'too-big') throw e; } }
      if (type0) {
        const d = get((get(f.DescendantFonts) || [])[0]) || {}, W = get(d.W); if (typeof get(d.DW) === 'number') r.dw = get(d.DW);
        if (Array.isArray(W)) for (let i = 0; i < W.length;) { const a = get(W[i]), b = get(W[i + 1]); if (Array.isArray(b)) { b.forEach((x, k) => r.w.set(a + k, +get(x) || 0)); i += 2; } else { for (let c = a; c <= Math.min(b, a + 65535) && st.ranges++ < MAX.ranges; c++) r.w.set(c, +get(W[i + 2]) || 0); i += 3; } }
      } else {
        const W = get(f.Widths), fc = +get(f.FirstChar) || 0; if (Array.isArray(W)) W.slice(0, 256).forEach((x, i) => r.w.set(fc + i, +get(x) || 0));
        if (nm(get(f.Subtype)) === 'Type3') { const fm = get(f.FontMatrix); r.k = Array.isArray(fm) && +get(fm[0]) ? Math.abs(+get(fm[0])) * 1000 : 1; }
        const enc = get(f.Encoding), D = isDict(enc) && get(enc.Differences);
        if (Array.isArray(D)) { r.diff = new Map(); let c = 0; for (const x of D) { const v = get(x); if (typeof v === 'number') c = v; else if (v instanceof Name) r.diff.set(c++, glyph(v.n)); } }
      }
      return r;
    }
    const mul = (a, b) => [a[0] * b[0] + a[1] * b[2], a[0] * b[1] + a[1] * b[3], a[2] * b[0] + a[3] * b[2], a[2] * b[1] + a[3] * b[3], a[4] * b[0] + a[5] * b[2] + b[4], a[4] * b[1] + a[5] * b[3] + b[5]];
    async function run(src, resRef, ctm, items, depth) {
      const res = get(resRef) || {}, fdict = get(res.Font) || {}, xo = get(res.XObject) || {}, lx = new Lexer(src), q = [];
      const marks = []; let actual = null, a = [], tm = [1, 0, 0, 1, 0, 0], lm = tm, f = null, size = 1, lead = 0, cs = 0, ws = 0, hz = 1;
      const show = str => {
        if (!f || !(str instanceof Str)) return;
        const z = str.s, step = f.two ? 2 : 1; let t = '', adv = 0; const at = mul(tm, ctm);
        for (let i = 0; i + step <= z.length; i += step) {
          const c = step === 2 ? z.charCodeAt(i) << 8 | z.charCodeAt(i + 1) : z.charCodeAt(i);
          let u = f.map && f.map.has(c) ? f.map.get(c) : f.diff && f.diff.has(c) ? f.diff.get(c) : f.simple ? cp1252(c) : null;
          st.seen++; if (u === null || /^[\0\ufffd\ue000-\uf8ff]/.test(u)) { st.lost++; u = ''; } t += u;
          adv += ((f.w.has(c) ? f.w.get(c) : f.dw) * f.k / 1000 * size + cs + (step === 1 && c === 32 ? ws : 0)) * hz;
        }
        // A watermark: marked as one by the program that made the file, or large text on a slant.
        const tall = Math.hypot(at[2], at[3]) * Math.abs(size); if (t.trim() && wm.length < 400 && (inMark || tall >= 24 && Math.abs(at[1]) > 0.2 * Math.abs(at[0]) && Math.abs(at[0]) > 0.2 * Math.abs(at[1]))) wm.push(t);
        tm = mul([1, 0, 0, 1, adv, 0], tm); const to = mul(tm, ctm);
        if (actual) { if (!actual.done) { actual.done = true; t = actual.t; } else { const l = items[items.length - 1]; if (l) l.x2 = Math.max(l.x2, to[4]); return; } }
        if (t) items.push({ t, x: at[4], y: at[5], x2: to[4], h: Math.max(1, Math.hypot(at[2], at[3]) * Math.abs(size)) });
      };
      const nl = (x, y) => { lm = mul([1, 0, 0, 1, x, y], lm); tm = lm; };
      for (let v; (v = lx.next()) !== undefined;) {
        if (!(v instanceof Op)) { if (a.length < 64) a.push(v); continue; }
        if (++st.ops > MAX.ops || (st.ops % 500 === 0 && Date.now() > st.end)) return;
        const N = i => typeof a[i] === 'number' ? a[i] : 0;
        switch (v.o) {
          case 'q': if (q.length < 200) q.push([ctm, f, size, lead, cs, ws, hz]); break;
          case 'Q': if (q.length) [ctm, f, size, lead, cs, ws, hz] = q.pop(); break;
          case 'cm': ctm = mul([N(0), N(1), N(2), N(3), N(4), N(5)], ctm); break;
          case 'BT': tm = lm = [1, 0, 0, 1, 0, 0]; break;
          case 'Tf': f = a[0] instanceof Name && fdict[a[0].n] ? await font(fdict[a[0].n]) : null; size = N(1); break;
          case 'Td': nl(N(0), N(1)); break;
          case 'TD': lead = -N(1); nl(N(0), N(1)); break;
          case 'Tm': tm = lm = [N(0), N(1), N(2), N(3), N(4), N(5)]; break;
          case 'T*': nl(0, -lead); break;
          case 'TL': lead = N(0); break; case 'Tc': cs = N(0); break; case 'Tw': ws = N(0); break; case 'Tz': hz = N(0) / 100 || 1; break;
          // The program that made the PDF can give the real text of a run of glyphs. For Bangla the glyph order is often wrong without it.
          case 'BDC': case 'BMC': { let p = a[1]; if (p instanceof Name) p = get((get(res.Properties) || {})[p.n]); marks.push(actual, inMark); if (isDict(p) && nm(get(p.Subtype)) === 'Watermark') inMark = 1; if (isDict(p) && get(p.ActualText) instanceof Str) actual = { t: textOf(get(p.ActualText)).replace(/\0/g, '') }; if (marks.length > 1000) marks.splice(0, 2); break; }
          case 'EMC': inMark = marks.pop() || 0; actual = marks.pop() || null; break;
          case 'Tj': show(a[0]); break;
          case "'": nl(0, -lead); show(a[0]); break;
          case '"': ws = N(0); cs = N(1); nl(0, -lead); show(a[2]); break;
          case 'TJ': if (Array.isArray(a[0])) for (const x of a[0]) { if (typeof x === 'number') tm = mul([1, 0, 0, 1, -x / 1000 * size * hz, 0], tm); else show(x); } break;
          case 'Do': {
            const o = a[0] instanceof Name && streamOf(xo[a[0].n]); if (!o) break; const sub = nm(get(o.v.Subtype));
            if (sub === 'Form' && depth < 6) { const M = get(o.v.Matrix); try { await run(latin(await data(o)), o.v.Resources || resRef, Array.isArray(M) && M.length === 6 ? mul(M.map(x => +get(x) || 0), ctm) : ctm, items, depth + 1); } catch (e) { if (e.code === 'too-big') throw e; } }
            else if (sub === 'Image') await image(o);
            break;
          }
          case 'BI': { const e = /\sEI(?=[\s]|$)/g; e.lastIndex = lx.p; const k = e.exec(src); lx.p = k ? k.index + 3 : src.length; break; }
        }
        a = [];
      }
    }
    async function image(o) {
      const w = +get(o.v.Width) || 0, h = +get(o.v.Height) || 0; if (w * h < 250000 || o.used) return; o.used = true;
      try { const d = await data(o, true); if (d[0] === 0xff && d[1] === 0xd8) out.images.push({ width: w, height: h, jpeg: d }); else out.unreadImages = (out.unreadImages || 0) + 1; } catch (e) { if (e.code === 'too-big') throw e; out.unreadImages = (out.unreadImages || 0) + 1; }
    }
    const texts = [];
    for (const { n, r } of pages) {
      const items = [], c = get(n.Contents), parts = Array.isArray(c) ? c : [n.Contents]; let src = '';
      for (const x of parts) { const o = streamOf(x); if (o) { try { src += latin(await data(o)) + '\n'; } catch (e) { if (e.code === 'too-big') throw e; } } }
      try { await run(src, r, [1, 0, 0, 1, 0, 0], items, 0); } catch (e) { if (e.code === 'too-big') throw e; }
      const ann = get(n.Annots); if (Array.isArray(ann)) for (const x of ann.slice(0, 200)) {
        const an = get(x); if (!isDict(an)) continue; const act = get(an.A), uri = isDict(act) && textOf(get(act.URI)); if (uri && out.links.length < 50) out.links.push(uri.trim());
        const ap = isDict(get(an.AP)) && streamOf(get(an.AP).N), rc = get(an.Rect); if (ap && ['Widget', 'Watermark'].includes(nm(an.Subtype)) && Array.isArray(rc)) { inMark = nm(an.Subtype) === 'Watermark' ? 1 : 0; try { await run(latin(await data(ap)), ap.v.Resources || r, [1, 0, 0, 1, +get(rc[0]) || 0, +get(rc[1]) || 0], items, 1); } catch (e) { if (e.code === 'too-big') throw e; } }
      }
      inMark = 0; if (wm.length) { const w = wm.splice(0).join('').replace(/\s+/g, ' ').trim().slice(0, 120); if (w && !out.watermarks.includes(w) && out.watermarks.length < 5) out.watermarks.push(w); }
      texts.push(layout(items)); if (texts.join('').length > MAX.text) break;
    }
    out.links = [...new Set(out.links)];
    out.text = texts.join('\n\n').trim().slice(0, MAX.text);
    out.unreadable = st.seen ? st.lost / st.seen : 0;
    out.images = out.images.sort((x, y) => y.width * y.height - x.width * x.height).slice(0, MAX.images);
    return out;
  }
  // Pieces of text with positions → lines, top to bottom. A wide gap becomes a space, a tall one an empty line.
  function layout(items) {
    const lines = [];
    for (const it of items.map((x, i) => ({ ...x, i })).sort((a, b) => b.y - a.y || a.i - b.i)) { const l = lines[lines.length - 1]; if (l && Math.abs(l.y - it.y) < Math.min(l.h, it.h) * 0.45) { l.it.push(it); l.h = Math.max(l.h, it.h); } else lines.push({ y: it.y, h: it.h, it: [it] }); }
    let out = '', prev = null;
    for (const l of lines) {
      let t = '', x = null; l.it.sort((a, b) => a.x - b.x || a.i - b.i);
      for (const it of l.it) { if (x !== null && it.x - x > it.h * 0.18 && !/\s$/.test(t) && !/^\s/.test(it.t)) t += ' '; t += it.t; x = it.x2; }
      t = t.replace(/[ \t\u00a0]+/g, ' ').trim(); if (!t) continue;
      out += prev === null ? t : (prev.y - l.y > Math.max(prev.h, l.h) * 1.9 ? '\n\n' : '\n') + t; prev = l;
    }
    return out;
  }
  function a85(s) {
    const o = []; let t = []; const z = s.indexOf('~>'); if (z >= 0) s = s.slice(0, z);
    for (const ch of s) { const c = ch.charCodeAt(0); if (ch === 'z' && !t.length) { o.push(0, 0, 0, 0); continue; } if (c < 33 || c > 117) continue; t.push(c - 33); if (t.length === 5) { const v = t.reduce((x, y) => x * 85 + y, 0); o.push(v / 16777216 & 255, v >> 16 & 255, v >> 8 & 255, v & 255); t = []; } }
    if (t.length > 1) { const n = t.length; while (t.length < 5) t.push(84); const v = t.reduce((x, y) => x * 85 + y, 0); o.push(...[v / 16777216 & 255, v >> 16 & 255, v >> 8 & 255].slice(0, n - 1)); }
    return Uint8Array.from(o);
  }

  // ======================= Word (.docx) =======================
  const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
  const unxml = s => String(s).replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|\w{1,8});/gi, (m, e) => { if (e[0] !== '#') return ENT[e.toLowerCase()] ?? m; const c = /^#x/i.test(e) ? parseInt(e.slice(2), 16) : +e.slice(1); return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : ''; });
  function zipEntries(u8) {
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); let e = u8.length - 22;
    for (const stop = Math.max(0, u8.length - 65557); e >= stop && dv.getUint32(e, true) !== 0x06054b50;) e--;
    if (e < 0 || dv.getUint32(e, true) !== 0x06054b50) throw fail('not-zip');
    const map = new Map(); let p = dv.getUint32(e + 16, true);
    for (let i = 0, n = Math.min(dv.getUint16(e + 10, true), 2000); i < n && p + 46 <= u8.length && dv.getUint32(p, true) === 0x02014b50; i++) {
      const nl = dv.getUint16(p + 28, true), name = new TextDecoder().decode(u8.subarray(p + 46, p + 46 + nl));
      map.set(name, { method: dv.getUint16(p + 10, true), size: dv.getUint32(p + 20, true), at: dv.getUint32(p + 42, true) });
      p += 46 + nl + dv.getUint16(p + 30, true) + dv.getUint16(p + 32, true);
    }
    return { map, async read(name, budget) {
      const f = map.get(name); if (!f || f.at + 30 > u8.length) return ''; const a = f.at + 30 + dv.getUint16(f.at + 26, true) + dv.getUint16(f.at + 28, true), raw = u8.subarray(a, a + f.size);
      return new TextDecoder().decode(f.method === 0 ? raw : f.method === 8 ? await inflate(raw, 'deflate-raw', budget) : new Uint8Array());
    } };
  }
  async function readDocx(u8) {
    if (u8.length > MAX.file) throw fail('too-big');
    const z = zipEntries(u8), budget = { left: MAX.total }; if (!z.map.has('word/document.xml')) throw fail('not-docx');
    const parts = [...z.map.keys()].filter(k => /^word\/header\d*\.xml$/.test(k)).slice(0, 3).concat('word/document.xml', [...z.map.keys()].filter(k => /^word\/footer\d*\.xml$/.test(k)).slice(0, 3));
    let text = '', links = [];
    for (const p of parts) {
      const x = await z.read(p, budget);
      for (const m of x.matchAll(/<w:t(?: [^<>]{0,60})?>([^<]*)<|<\/w:(p|tc|tr)>|<w:(tab|br|cr)\b/g)) { if (m[1] !== undefined) text += unxml(m[1]); else if (m[2] === 'tc') text = text.replace(/\n$/, '') + ' '; else text += m[2] ? '\n' : m[3] === 'tab' ? ' ' : '\n'; if (text.length > MAX.text) break; }
      text += '\n';
    }
    const rels = await z.read('word/_rels/document.xml.rels', budget);
    for (const m of rels.matchAll(/<Relationship [^<>]{0,3000}>/g)) if (/TargetMode="External"/.test(m[0]) && /\/hyperlink"/.test(m[0])) { const t = /Target="([^"]{1,2000})"/.exec(m[0]); if (t && links.length < 50) links.push(unxml(t[1])); }
    const core = await z.read('docProps/core.xml', budget), app = await z.read('docProps/app.xml', budget);
    const tag = (x, k) => { const m = new RegExp(`<${k}(?: [^<>]{0,200})?>([^<]{0,300})<`).exec(x); return m ? unxml(m[1]).trim() : ''; };
    const iso = v => { const t = Date.parse(v); return Number.isFinite(t) ? new Date(t).toISOString() : null; };
    return { kind: 'docx', text: text.replace(/\n{3,}/g, '\n\n').trim().slice(0, MAX.text), pages: 0, links: [...new Set(links)], images: [], encrypted: false, signed: [...z.map.keys()].some(k => k.startsWith('_xmlsignatures/')), runs: false, unreadable: 0, saves: 1,
      hasPictures: [...z.map.keys()].some(k => /^word\/media\//.test(k)),
      meta: { title: tag(core, 'dc:title'), author: tag(core, 'dc:creator'), lastBy: tag(core, 'cp:lastModifiedBy'), creator: tag(app, 'Application'), producer: '', created: iso(tag(core, 'dcterms:created')), modified: iso(tag(core, 'dcterms:modified')) } };
  }

  // What the bytes really are, whatever the name says.
  function sniff(u8, name = '') {
    const h = latin(u8.subarray(0, 1024));
    if (h.includes('%PDF-')) return 'pdf';
    if (h.startsWith('PK\x03\x04')) return 'zip';
    if (h.startsWith('\xd0\xcf\x11\xe0')) return /\.msg$/i.test(name) ? 'msg' : 'doc';
    if (/^(?:\xef\xbb\xbf|From [^\n]*\r?\n)?(?:[\w-]{1,60}:[^\n]*\r?\n(?:[ \t][^\n]*\r?\n)*){2}/.test(h) || /\.eml$/i.test(name)) return 'eml';
    return '';
  }
  async function read(u8, name) {
    const k = sniff(u8, name); if (k === 'pdf') return readPdf(u8); if (k === 'zip') return readDocx(u8);
    throw fail(k || 'unsupported');
  }
  const api = { read, readPdf, readDocx, sniff, pdfDate, latin, bytes, unxml, MAX };
  root.ScamBunkerDoc = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
