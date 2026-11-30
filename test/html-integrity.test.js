// Guards against merge accidents in the shared shell: every id, script and stylesheet in index.html is unique.
const fs = require('fs'), path = require('path'), assert = require('assert');
const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8');
const dups = list => [...new Set(list.filter((x, i) => list.indexOf(x) !== i))];
const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);
const scripts = [...html.matchAll(/<script[^>]+src="([^"]+)"/g)].map(m => m[1]);
const styles = [...html.matchAll(/<link[^>]+rel="stylesheet"[^>]*href="([^"]+)"|<link[^>]+href="([^"]+)"[^>]*rel="stylesheet"/g)].map(m => m[1] || m[2]);
assert.deepStrictEqual(dups(ids), [], 'duplicate ids in index.html');
assert.deepStrictEqual(dups(scripts), [], 'duplicate script tags in index.html');
assert.deepStrictEqual(dups(styles), [], 'duplicate stylesheets in index.html');
console.log(`✓ index.html: ${ids.length} unique ids, ${scripts.length} scripts, ${styles.length} stylesheets`);
