// Scam Bunker: reads a saved email (.eml) on the device: headers, text, attachments, and its DKIM signature.
// The signature is the one thing in an email the sender's words cannot fake: the domain's own key signed this message.
// Pure: works in the browser and in Node. The key lookup is passed in, so nothing here uses the network by itself.
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;
  const MAX = { parts: 60, depth: 8, text: 60000, files: 10 };
  const latin = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 32768) s += String.fromCharCode.apply(null, u8.subarray(i, i + 32768)); return s; };
  const bytes = s => { const u = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i); return u; };
  const b64 = s => { s = s.replace(/[^A-Za-z0-9+/]/g, ''); if (s.length % 4 === 1) s = s.slice(0, -1); return bytes(atob(s)); };
  const qp = s => s.replace(/[ \t]{1,200}(?=\r?\n)/g, '').replace(/=\r?\n/g, '').replace(/=([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
  const decode = (s, cs) => { try { return new TextDecoder(cs || 'utf-8').decode(bytes(s)); } catch { return new TextDecoder().decode(bytes(s)); } };
  const words = s => { const C = root.ScamBunkerContact; return C ? C.decodeWords(s) : s; };

  // Header block → [[name, value, raw]], with folded lines joined. `s` is a byte string.
  function splitHead(s) {
    const m = /\r?\n\r?\n/.exec(s), head = m ? s.slice(0, m.index) : s, body = m ? s.slice(m.index + m[0].length) : '', hs = [];
    for (const l of head.split(/\r?\n/)) { if (/^[ \t]/.test(l) && hs.length) { const h = hs[hs.length - 1]; h[1] += ' ' + l.trim(); h[2] += '\r\n' + l; } else { const i = l.indexOf(':'); if (i > 0 && !/\s/.test(l.slice(0, i).trimEnd())) hs.push([l.slice(0, i).trimEnd(), l.slice(i + 1).trim(), l]); } }
    return { hs, body };
  }
  const val = (hs, n) => (hs.find(h => h[0].toLowerCase() === n) || [])[1] || '';
  // `multipart/mixed; boundary="x"; name*=UTF-8''a%20b` → parameter value
  function param(v, n) {
    const star = new RegExp(`;\\s*${n}\\*(?:0\\*)?\\s*=\\s*"?([^;"]{1,300})`, 'i').exec(v); if (star) { const t = star[1].replace(/^[^']*'[^']*'/, ''); try { return decodeURIComponent(t); } catch { return t; } }
    const m = new RegExp(`;\\s*${n}\\s*=\\s*(?:"([^"]{0,300})"|([^;\\s]{1,300}))`, 'i').exec(v); return m ? words(m[1] ?? m[2]) : '';
  }

  // HTML → text, with the links. A single pass over the tags; nothing is rendered or loaded.
  const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', pound: '£', euro: '€', ndash: '–', mdash: '—', rsquo: '’', lsquo: '‘', ldquo: '“', rdquo: '”', bull: '•', hellip: '…', copy: '©', middot: '·' };
  const unent = s => s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,8});/gi, (m, e) => { if (e[0] !== '#') return ENT[e.toLowerCase()] ?? m; const c = /^#x/i.test(e) ? parseInt(e.slice(2), 16) : +e.slice(1); return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : ''; });
  function htmlText(h) {
    const links = []; let out = '', i = 0, skip = '', open = null; h = h.slice(0, 2e6);
    while (i < h.length) {
      const lt = h.indexOf('<', i); if (!skip) out += unent(h.slice(i, lt < 0 ? h.length : lt).replace(/\s+/g, ' ')); if (lt < 0) break;
      if (h.startsWith('<!--', lt)) { const e = h.indexOf('-->', lt); i = e < 0 ? h.length : e + 3; continue; }
      const gt = h.indexOf('>', lt); if (gt < 0) break; const tag = h.slice(lt + 1, Math.min(gt, lt + 4000)), n = (/^\/?([a-z][a-z0-9]*)/i.exec(tag) || [])[1]; i = gt + 1; if (!n) continue;
      const name = n.toLowerCase(), end = tag[0] === '/';
      if (skip) { if (end && name === skip) skip = ''; continue; }
      if (!end && /^(script|style|head|title)$/.test(name)) { skip = name; continue; }
      if (name === 'a') { if (!end) { const m = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i.exec(tag); open = m ? { href: unent(m[1] ?? m[2] ?? m[3]).trim(), at: out.length } : null; } else if (open) { if (links.length < 60 && /^https?:/i.test(open.href)) links.push({ href: open.href, text: out.slice(open.at).trim().slice(0, 200) }); open = null; } }
      else if (/^(br|p|div|tr|li|h[1-6]|table|ul|ol|blockquote|hr)$/.test(name)) { if (!/\n$/.test(out)) out += '\n'; } else if (/^t[dh]$/.test(name) && end) out += ' ';
    }
    return { text: out.replace(/[ \t\u00a0]+/g, ' ').replace(/ ?\n ?/g, '\n').replace(/\n{3,}/g, '\n\n').trim(), links };
  }

  function parse(u8) {
    let s = latin(u8); if (s.startsWith('\xef\xbb\xbf')) s = s.slice(3); s = s.replace(/^From [^\n]*\n/, '').replace(/^\s+/, '');
    const { hs, body } = splitHead(s), out = { headers: hs.map(h => [h[0], decode(h[1])]), text: '', links: [], files: [], raw: s, head: hs.map(h => decode(h[2])).join('\n') };
    let n = 0, plain = '', html = '';
    (function part(hs2, b, depth) {
      if (n++ > MAX.parts || depth > MAX.depth) return;
      const ct = val(hs2, 'content-type') || 'text/plain', type = ct.split(';')[0].trim().toLowerCase(), cte = val(hs2, 'content-transfer-encoding').trim().toLowerCase(), cd = val(hs2, 'content-disposition');
      if (type.startsWith('multipart/')) { const bd = param(ct, 'boundary'); if (!bd) return; const ps = ('\r\n' + b).split(new RegExp('\\r?\\n--' + bd.replace(/[^\w]/g, '\\$&') + '(?=--|[ \\t]*\\r?\\n)')).slice(1); for (const p of ps) { if (p.startsWith('--')) break; const x = splitHead(p.replace(/^[ \t]*\r?\n/, '')); part(x.hs, x.body, depth + 1); } return; }
      const dec = () => { try { return cte === 'base64' ? latin(b64(b)) : cte === 'quoted-printable' ? qp(b) : b; } catch { return ''; } };
      const name = param(cd, 'filename') || param(ct, 'name');
      if (/^text\/(plain|html)$/.test(type) && !/^\s*attachment/i.test(cd)) { const t = decode(dec(), param(ct, 'charset')); if (type === 'text/plain') plain += t + '\n'; else html += t; return; }
      if (out.files.length < MAX.files) out.files.push({ name: name || (type === 'message/rfc822' ? 'email.eml' : 'attachment'), type, bytes: bytes(dec()) });
    })(hs, body, 0);
    const h = html ? htmlText(html) : { text: '', links: [] }; out.links = h.links;
    // The HTML part is what the reader saw. The plain part can say something else, so it is used only when there is no HTML.
    out.text = (h.text || plain.replace(/\r/g, '').trim()).slice(0, MAX.text);
    return out;
  }

  // ======================= DKIM (RFC 6376, rsa-sha256) =======================
  const tags = v => Object.fromEntries(v.split(';').map(x => { const i = x.indexOf('='); return i < 0 ? null : [x.slice(0, i).trim(), x.slice(i + 1).replace(/\s+/g, '')]; }).filter(Boolean));
  const relaxHead = raw => { const i = raw.indexOf(':'); return raw.slice(0, i).trim().toLowerCase() + ':' + raw.slice(i + 1).replace(/\r\n/g, '').replace(/[ \t]+/g, ' ').trim(); };
  function canonBody(b, how) {
    if (how === 'relaxed') b = b.split('\r\n').map(l => l.replace(/[ \t]+/g, ' ').replace(/ $/, '')).join('\r\n');
    let e = b.length; while (b.slice(e - 2, e) === '\r\n') e -= 2; b = b.slice(0, e);
    return b ? b + '\r\n' : how === 'relaxed' ? '' : '\r\n';
  }
  const reg = d => { const C = root.ScamBunkerContact; return C ? C.regDomain(d) : String(d).toLowerCase(); };
  const fromOf = p => p.headers.filter(h => /^from$/i.test(h[0])).map(h => { const C = root.ScamBunkerContact, a = C && C.parseAddress(h[1]); return a ? a.domain : (/@([\w.-]+)/.exec(h[1]) || [])[1] || ''; });
  // Which signatures an email carries, so the page can say what a lookup would send before it is sent.
  const signatures = p => splitHead(p.raw).hs.filter(h => /^dkim-signature$/i.test(h[0])).slice(0, 6).map(h => ({ h, t: tags(h[1]) })).filter(x => /^[\w.-]{1,200}$/.test(x.t.d || '') && /^[\w.-]{1,200}$/.test(x.t.s || ''));
  // lookup(name) → the TXT record, '' when there is none; throws when the lookup itself failed.
  // result: pass (signed by the From domain) | other (signed, but by another domain) | fail | nokey | unsupported | none
  async function verify(p, lookup) {
    const s = p.raw.replace(/\r?\n/g, '\r\n'), { hs, body } = splitHead(s), sigs = signatures(p), froms = fromOf(p), list = [];
    if (!sigs.length) return { result: 'none', list };
    for (const { h, t } of sigs) {
      const r = { domain: t.d.toLowerCase(), result: 'fail' }; list.push(r);
      try {
        const signed = (t.h || '').toLowerCase().split(':').map(x => x.trim());
        if (t.a !== 'rsa-sha256') { r.result = 'unsupported'; continue; }
        if (froms.length !== 1 || !signed.includes('from') || !t.b || !t.bh) continue;
        const [ch, cb = 'simple'] = (t.c || 'simple/simple').split('/'); let b = canonBody(body, cb);
        if (t.l !== undefined) { if (+t.l < b.length) { r.result = 'unsupported'; continue; } b = b.slice(0, +t.l); } // text could have been added after the signed part
        const digest = btoa(latin(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes(b))))); if (digest !== t.bh) continue;
        const key = tags(await lookup(`${t.s}._domainkey.${t.d}`)); if (!key.p || (key.k && key.k !== 'rsa')) { r.result = 'nokey'; continue; }
        const used = new Map(), pick = n => { const all = hs.filter(x => x[0].toLowerCase() === n && x !== h), i = all.length - 1 - (used.get(n) || 0); used.set(n, (used.get(n) || 0) + 1); return all[i]; };
        const canon = raw => ch === 'relaxed' ? relaxHead(raw) : raw; let data = '';
        for (const n of signed) { const x = pick(n); if (x) data += canon(x[2]) + '\r\n'; }
        const own = hs.find(x => x[0].toLowerCase() === 'dkim-signature' && x[2] === h[2]); data += canon(own[2].replace(/([;\s:]b\s*=)[^;]*/, '$1'));
        const k = await crypto.subtle.importKey('spki', b64(key.p), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
        if (k.algorithm.modulusLength < 1024) { r.result = 'unsupported'; continue; }
        if (await crypto.subtle.verify('RSASSA-PKCS1-v1_5', k, b64(t.b), bytes(data))) r.result = reg(t.d) === reg(froms[0]) ? 'pass' : 'other';
      } catch (e) { if (e && e.code === 'lookup') throw e; }
    }
    const best = ['pass', 'other', 'nokey', 'unsupported', 'fail'].find(x => list.some(r => r.result === x));
    return { result: best, domain: list.find(r => r.result === best).domain, from: froms[0] || '', list };
  }

  const api = { parse, verify, signatures, htmlText, fromOf, canonBody };
  root.ScamBunkerEml = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
