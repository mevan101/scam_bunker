// SSRF guard shared by every server-side fetch of a user-supplied URL.
// Only public internet hosts may be fetched: never localhost, LAN, link-local or cloud metadata addresses.
const net = require('net');
const dns = require('dns');
const http = require('http');
const https = require('https');
const zlib = require('zlib');

function parseIPv6(ip) {
  let s = String(ip || '').trim().toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const pct = s.indexOf('%');
  if (pct !== -1) s = s.slice(0, pct);
  if (!net.isIPv6(s)) return null;
  // Convert trailing embedded IPv4 (e.g. ::ffff:127.0.0.1, ::127.0.0.1, 64:ff9b::192.0.2.1) into two 16-bit hex groups.
  const lastColon = s.lastIndexOf(':');
  if (lastColon !== -1 && s.includes('.')) {
    const v4 = s.slice(lastColon + 1);
    if (!net.isIPv4(v4)) return null;
    const [a, b, c, d] = v4.split('.').map(Number);
    s = `${s.slice(0, lastColon)}:${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (fill < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const parts = [...left, ...Array(fill).fill('0'), ...right];
  if (parts.length !== 8) return null;
  const groups = parts.map(h => parseInt(h, 16));
  return groups.every(n => Number.isInteger(n) && n >= 0 && n <= 0xffff) ? groups : null;
}

const v4FromGroups = (hi, lo) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;

// Blocks all IANA Special-Purpose Address Registry ranges (IPv4 RFC 6890 + updates, IPv6 RFC 6890 + updates),
// plus embedded private/reserved IPv4 inside IPv4-mapped (::ffff:0:0/96), NAT64 (64:ff9b::/96), and 6to4 (2002::/16).
function isPrivateIp(ip) {
  const raw = String(ip || '').trim().replace(/^\[|\]$/g, '');
  if (net.isIPv4(raw)) {
    const [a, b, c] = raw.split('.').map(Number);
    return (
      a === 0 ||                                // 0.0.0.0/8       "This network"
      a === 10 ||                               // 10.0.0.0/8      Private-Use
      (a === 100 && b >= 64 && b <= 127) ||     // 100.64.0.0/10   Shared Address Space (CGNAT)
      a === 127 ||                              // 127.0.0.0/8     Loopback
      (a === 169 && b === 254) ||               // 169.254.0.0/16  Link-Local / cloud metadata
      (a === 172 && b >= 16 && b <= 31) ||      // 172.16.0.0/12   Private-Use
      (a === 192 && b === 0 && c === 0) ||      // 192.0.0.0/24    IETF Protocol Assignments
      (a === 192 && b === 0 && c === 2) ||      // 192.0.2.0/24    Documentation (TEST-NET-1)
      (a === 192 && b === 88 && c === 99) ||    // 192.88.99.0/24  Deprecated 6to4 Relay Anycast
      (a === 192 && b === 168) ||               // 192.168.0.0/16  Private-Use
      (a === 198 && (b === 18 || b === 19)) ||  // 198.18.0.0/15   Benchmarking
      (a === 198 && b === 51 && c === 100) ||   // 198.51.100.0/24 Documentation (TEST-NET-2)
      (a === 203 && b === 0 && c === 113) ||    // 203.0.113.0/24  Documentation (TEST-NET-3)
      a >= 224                                  // 224.0.0.0/4 Multicast + 240.0.0.0/4 Reserved + 255.255.255.255 Broadcast
    );
  }
  const g = parseIPv6(raw);
  if (!g) return true; // fail closed on unparseable address
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g;
  // ::/96 — Unspecified (::), Loopback (::1), and deprecated IPv4-compatible (::a.b.c.d / ::7f00:1)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true;
  // ::ffff:0:0/96 — IPv4-mapped IPv6: check embedded IPv4
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return isPrivateIp(v4FromGroups(g6, g7));
  // ::ffff:0:0:0/96 — IPv4-translated (RFC 2765)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;
  // 64:ff9b::/96 — NAT64 Well-Known Prefix: check embedded IPv4
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return isPrivateIp(v4FromGroups(g6, g7));
  // 64:ff9b:1::/48 — NAT64 Local-Use (RFC 8215)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) return true;
  // 100::/64 — Discard-Only (RFC 6666)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  // 2001::/23 — IETF Protocol Assignments (Teredo 2001::/32, Benchmarking 2001:2::/48, ORCHID/ORCHIDv2, etc.)
  if (g0 === 0x2001 && (g1 & 0xfe00) === 0) return true;
  // 2001:db8::/32 — Documentation (RFC 3849)
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  // 2002::/16 — 6to4 (RFC 3056): check embedded IPv4 in g1:g2
  if (g0 === 0x2002) return isPrivateIp(v4FromGroups(g1, g2));
  // 3fff::/20 — Documentation (RFC 9637)
  if (g0 === 0x3fff && g1 < 0x1000) return true;
  // 5f00::/16 — SRv6 SIDs (RFC 9602)
  if (g0 === 0x5f00) return true;
  // fc00::/7 — Unique-Local (ULA, RFC 4193)
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // fe80::/10 — Link-Local Unicast (RFC 4291)
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // fec0::/10 — Deprecated Site-Local (RFC 3879)
  if ((g0 & 0xffc0) === 0xfec0) return true;
  // ff00::/8 — Multicast (RFC 4291)
  if ((g0 & 0xff00) === 0xff00) return true;
  return false;
}

function httpError(status, message, code) { const e = new Error(message); e.status = status; if (code) e.code = code; return e; }

// Resolve-then-check only. Never use it as the guard for a fetch of a user or remote URL: the socket resolves again and a
// rebinding DNS server can answer differently. Use guardedRequest, which checks the address the socket connects to.
async function assertPublicUrl(u) {
  const { protocol, hostname } = new URL(u);
  if (!/^https?:$/.test(protocol)) throw httpError(400, 'Only http(s) URLs can be fetched');
  const host = hostname.replace(/^\[|\]$/g, '');
  const addrs = net.isIP(host) ? [{ address: host }] : await dns.promises.lookup(host, { all: true });
  if (!addrs.length || addrs.some(a => isPrivateIp(a.address))) throw httpError(403, 'Refusing to fetch a private or local network address', 'ssrf_blocked');
}

// GET a public URL with the guard applied at connect time (custom DNS lookup), on every redirect hop.
// Options: maxBytes, timeoutMs (whole request incl. redirects and body), maxRedirects, accept (RegExp on Content-Type),
// truncate (stop at maxBytes instead of failing), headers, anyStatus (return non-2xx bodies instead of failing),
// followRedirects (false: return the 3xx response itself), decompress (gzip/deflate/br, maxBytes applies to the
// decoded body), isBlocked (ip => bool) and resolve (dns.lookup-compatible): test seams only.
const { Transform } = require('stream');
// HTTP "deflate" is meant to be zlib-wrapped, but many servers send raw deflate: pick by the first two bytes.
function createDeflate() {
  let inner = null, head = Buffer.alloc(0);
  const start = self => {
    inner = head.length > 1 && (head[0] & 0x0f) === 8 && ((head[0] << 8) | head[1]) % 31 === 0 ? zlib.createInflate() : zlib.createInflateRaw();
    inner.on('data', d => self.push(d)); inner.on('error', e => self.destroy(e));
  };
  return new Transform({
    transform(chunk, _enc, cb) {
      if (!inner) { head = Buffer.concat([head, chunk]); if (head.length < 2) return cb(); start(this); chunk = head; }
      inner.write(chunk, () => cb());
    },
    flush(cb) {
      if (!inner) { if (!head.length) return cb(); start(this); inner.write(head); }
      inner.once('end', () => cb()); inner.end();
    },
  });
}
const DECODERS = new Map([['gzip', zlib.createGunzip], ['x-gzip', zlib.createGunzip], ['deflate', createDeflate], ['br', zlib.createBrotliDecompress]]);
// Content-Encoding lists codings in the order applied ("gzip, br"); decode in reverse. Unknown codings, or more than three
// layers, are left as is.
function decoderChain(header) {
  const codings = String(header || '').toLowerCase().split(',').map(c => c.trim()).filter(c => c && c !== 'identity');
  if (!codings.length || codings.length > 3 || !codings.every(c => DECODERS.has(c))) return null;
  return codings.reverse().map(c => DECODERS.get(c)());
}
function guardedRequest(url, opts = {}) {
  const { maxBytes = 15 * 1024 * 1024, timeoutMs = 15000, maxRedirects = 5, accept = null, truncate = false, headers = {}, isBlocked = isPrivateIp,
    anyStatus = false, followRedirects = true, decompress = false, resolve: resolveHost = dns.lookup } = opts;
  const deadline = Date.now() + timeoutMs;
  const redirects = [];

  const lookup = (hostname, options, cb) => {
    resolveHost(hostname, { ...options, all: true }, (err, addrs) => {
      if (err) return cb(err);
      if (!addrs.length || addrs.some(a => isBlocked(a.address))) return cb(httpError(403, 'Refusing to fetch a private or local network address', 'ssrf_blocked'));
      if (options && options.all) return cb(null, addrs);
      cb(null, addrs[0].address, addrs[0].family);
    });
  };

  const hop = (cur, n) => new Promise((resolve, reject) => {
    let u;
    try { u = new URL(cur); } catch { return reject(httpError(400, 'Invalid URL')); }
    if (!/^https?:$/.test(u.protocol)) return reject(httpError(400, 'Only http(s) URLs can be fetched'));
    if (u.username || u.password) return reject(httpError(400, 'URLs with embedded credentials are not fetched'));
    const host = u.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(host) && isBlocked(host)) return reject(httpError(403, 'Refusing to fetch a private or local network address', 'ssrf_blocked'));
    const left = deadline - Date.now();
    if (left <= 0) return reject(httpError(504, 'Timed out', 'timeout'));
    const lib = u.protocol === 'https:' ? https : http;
    const reqHeaders = { 'User-Agent': 'Mozilla/5.0 (compatible; ScamBunkerProvenance/1.0)', ...headers, 'Accept-Encoding': decompress ? 'gzip, deflate, br' : 'identity' };
    const req = lib.get(u, { lookup, headers: reqHeaders }, res => {
      const status = res.statusCode;
      redirects.push({ url: cur, status });
      const loc = res.headers.location;
      if (status >= 300 && status < 400 && loc && followRedirects) {
        res.destroy(); clearTimeout(timer); // never drain a redirect body: it has no cap or deadline
        if (n >= maxRedirects) return reject(Object.assign(httpError(502, 'Too many redirects', 'redirects'), { finalUrl: cur, redirects }));
        let next; try { next = new URL(loc, cur).href; } catch { return reject(httpError(502, 'Invalid redirect location', 'redirects')); }
        return resolve(hop(next, n + 1)); // re-checked by lookup / IP check on the next hop
      }
      let settled = false;
      const done = (err, val) => { if (settled) return; settled = true; clearTimeout(timer); err ? reject(err) : resolve(val); };
      const result = buffer => ({ status, finalUrl: cur, redirects, headers: res.headers, contentType: type, location: loc || null, buffer });
      const type = String(res.headers['content-type'] || '').toLowerCase();
      if (status >= 300 && status < 400 && loc) { res.destroy(); return done(null, result(Buffer.alloc(0))); }
      if (!anyStatus && (status < 200 || status >= 300)) { res.destroy(); return done(httpError(502, `Remote server answered HTTP ${status}`, 'http_status')); }
      if (accept && !accept.test(type)) { res.destroy(); return done(Object.assign(httpError(415, `Not an accepted content type (${type || 'none'})`, 'bad_type'), { contentType: type, finalUrl: cur })); }
      const decoders = decompress ? decoderChain(res.headers['content-encoding']) : null;
      const declared = +res.headers['content-length'];
      if (!truncate && !decoders && declared > maxBytes) { res.destroy(); return done(httpError(413, `File is larger than ${Math.round(maxBytes / 1048576)} MB`, 'too_large')); }
      const stream = decoders ? decoders.reduce((src, d) => src.pipe(d), res) : res;
      const stop = () => { res.destroy(); for (const d of decoders || []) d.destroy(); };
      const chunks = []; let size = 0;
      const finish = () => done(null, result(Buffer.concat(chunks)));
      stream.on('data', c => {
        if (settled) return;
        size += c.length;
        if (size > maxBytes) {
          if (truncate) { chunks.push(c.subarray(0, c.length - (size - maxBytes))); size = maxBytes; stop(); finish(); }
          else { stop(); done(httpError(413, `File is larger than ${Math.round(maxBytes / 1048576)} MB`, 'too_large')); }
          return;
        }
        chunks.push(c);
      });
      stream.on('end', finish);
      stream.on('error', e => { stop(); done(e.status ? e : httpError(502, `Could not read response: ${e.code || e.message}`, 'network')); });
      res.on('close', () => { if (!res.complete) done(httpError(502, 'Connection closed before the response ended', 'network')); });
      for (const src of [res, ...(decoders || [])]) if (src !== stream) src.on('error', e => { stop(); done(e.status ? e : httpError(502, `Could not read response: ${e.code || e.message}`, 'network')); });
    });
    const timer = setTimeout(() => req.destroy(httpError(504, 'Timed out', 'timeout')), left);
    req.on('error', e => { clearTimeout(timer); reject(e.status ? e : httpError(502, `Could not fetch: ${e.code || e.message}`, 'network')); });
  });
  return hop(url, 0);
}

module.exports = { isPrivateIp, assertPublicUrl, guardedRequest, httpError };
