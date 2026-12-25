// Content policy: every inline script is listed by its hash (when you change one, copy the new hash from the failure into the
// <meta> tag), there are no inline handlers, and scripts are deferred so the page shows before they arrive.
const fs = require('fs'), path = require('path'), crypto = require('crypto'), assert = require('assert');
for (const page of ['index.html', 'guide.html', 'going-abroad.html']) {
  const src = fs.readFileSync(path.join(__dirname, '../public', page), 'utf8');
  const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(src)?.[1];
  assert(csp, `${page}: has a content policy`);
  const scriptSrc = csp.split(';').find(d => d.trim().startsWith('script-src'));
  assert(!/'unsafe-inline'|'unsafe-eval'/.test(scriptSrc), `${page}: scripts are not opened up`);
  const inline = [...src.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => `'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`);
  for (const h of inline) assert(scriptSrc.includes(h), `${page}: add ${h} to script-src`);
  assert.equal((scriptSrc.match(/'sha256-/g) || []).length, inline.length, `${page}: no stale hashes`);
  assert(src.indexOf('Content-Security-Policy') < src.indexOf('<script'), `${page}: the policy comes before the first script`);
  assert(!/<[^>]+\son[a-z]+=/i.test(src.replace(/<script[\s\S]*?<\/script>/g, '')), `${page}: no inline event handlers`);
}
assert(!/<script src=/.test(fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8')), 'index.html: scripts are deferred');
console.log('✓ content policy: hashes match, nothing opened up, scripts deferred');
