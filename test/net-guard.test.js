// Regression tests for Item 7: SSRF isPrivateIp covering all IANA special-purpose IPv4 & IPv6 ranges.
'use strict';
const assert = require('assert');
const { isPrivateIp } = require('../server/net-guard');

const BLOCKED = [
  // IPv4 special-purpose ranges
  '0.0.0.0', '0.1.2.3',
  '10.0.0.1', '10.255.255.255',
  '100.64.0.0', '100.64.0.1', '100.127.255.254',
  '127.0.0.1', '127.255.255.254',
  '169.254.0.1', '169.254.169.254',
  '172.16.0.1', '172.31.255.254',
  '192.0.0.0', '192.0.0.1', '192.0.0.255',
  '192.0.2.0', '192.0.2.1', '192.0.2.255',
  '192.88.99.1',
  '192.168.0.1', '192.168.255.254',
  '198.18.0.1', '198.19.255.254',
  '198.51.100.0', '198.51.100.42',
  '203.0.113.0', '203.0.113.99',
  '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255',

  // IPv6 unspecified, loopback, IPv4-compatible (::a.b.c.d and ::hex)
  '::', '::1', '[::1]',
  '::127.0.0.1', '::7f00:1', '[::7f00:1]', '::10.0.0.1', '::169.254.169.254', '::8.8.8.8',

  // IPv4-mapped IPv6 with private/reserved IPv4
  '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:10.0.0.1', '::ffff:192.0.2.1', '::ffff:198.51.100.1', '::ffff:203.0.113.1',
  '::ffff:100.64.0.1', '::ffff:198.18.0.1', '::ffff:192.0.0.1',

  // IPv4-translated
  '::ffff:0:127.0.0.1', '::ffff:0:8.8.8.8',

  // NAT64 64:ff9b::/96 with private/reserved embedded IPv4, plus local-use 64:ff9b:1::/48
  '64:ff9b::127.0.0.1', '64:ff9b::7f00:1', '64:ff9b::10.0.0.1', '64:ff9b::169.254.169.254', '64:ff9b::192.0.2.1',
  '64:ff9b:1::1', '64:ff9b:1::8.8.8.8',

  // 6to4 2002::/16 with private/reserved embedded IPv4
  '2002:7f00:0001::1', '2002:0a00:0001::1', '2002:a9fe:a9fe::1', '2002:c0a8:0101::1', '2002:c000:0201::1', '2002:6440:0001::1',

  // Other IANA special-purpose IPv6 ranges
  '100::1',                       // Discard-only
  '2001::1',                      // Teredo / 2001::/23
  '2001:2::1',                    // Benchmarking
  '2001:10::1', '2001:20::1',     // ORCHID / ORCHIDv2
  '2001:db8::1', '2001:0db8::1',  // Documentation
  '3fff::1', '3fff:0fff::1',      // Documentation (RFC 9637)
  '5f00::1',                      // SRv6 SIDs
  'fc00::1', 'fd12:3456::1',      // ULA
  'fe80::1', 'febf::1',           // Link-local
  'fe80::1%eth0',                 // Link-local with zone id
  'fec0::1',                      // Deprecated site-local
  'ff02::1', 'ff00::1',           // Multicast

  // Unparseable fails closed
  'not-an-ip', '',
];

const ALLOWED = [
  '1.1.1.1', '8.8.8.8', '93.184.216.34',
  '100.63.255.255', '100.128.0.1',
  '172.15.255.255', '172.32.0.1',
  '192.0.1.1', '192.0.3.1',
  '198.17.255.255', '198.20.0.1', '198.51.101.1',
  '203.0.112.1', '203.0.114.1',
  '2606:4700::1111', '2001:4860:4860::8888', '2a00:1450:4001:800::200e',
  '3fff:1000::1',
  '::ffff:8.8.8.8',
  '64:ff9b::93.184.216.34',       // NAT64 with public IPv4
  '2002:5db8:d822::1',            // 6to4 with public IPv4 (93.184.216.34)
];

for (const ip of BLOCKED) {
  assert.strictEqual(isPrivateIp(ip), true, `expected ${ip} to be blocked`);
}
for (const ip of ALLOWED) {
  assert.strictEqual(isPrivateIp(ip), false, `expected ${ip} to be allowed`);
}

console.log(`✓ net-guard isPrivateIp: ${BLOCKED.length} reserved/private IPs blocked, ${ALLOWED.length} public IPs allowed`);
