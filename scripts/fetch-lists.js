// Puts a copy of the phishing lists that browsers cannot download themselves (LISTS entries with `hosted: true`) into
// _site/lists/, so the web version can check links against them. Run after build-pages.js, by .github/workflows/pages.yml.
// Only lists whose licence allows redistribution may be hosted; the licence text is published next to the list.
//   node scripts/fetch-lists.js            a list that fails is replaced by the copy already on the site, or left out
//   node scripts/fetch-lists.js --strict   also downloads every other list, and exits 1 if any fails (scheduled run)
'use strict';
const fs = require('node:fs'), path = require('node:path');
const core = require('../public/shared/feeds-core.js');
const { guardedRequest } = require('../server/net-guard.js');
const feeds = require('../server/feeds.js');

async function get(url, request) {
  const r = await request(url, { headers: { 'user-agent': 'ScamBunker/0.1 (+https://github.com/mevan101/scam_bunker)' }, timeoutMs: 60000, maxBytes: 40 * 1024 * 1024 });
  if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
  return r.buffer;
}

async function fetchLists({ out = path.join(__dirname, '..', '_site'), strict = false, site = '', request = guardedRequest, getList = feeds.getList, log = console.log } = {}) {
  const dir = path.join(out, 'lists'), failed = [];
  for (const l of core.LISTS.filter(x => strict || x.hosted)) {
    try {
      const e = await getList(l.id);
      if (e.stale) throw new Error('only an older copy was available');
      if (l.minEntries && e.count < l.minEntries) throw new Error(`only ${e.count} entries, expected at least ${l.minEntries}`);
      if (l.hosted) {
        const licence = await get(l.licenseUrl, request);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, `${l.id}.txt.gz`), e.gz);
        fs.writeFileSync(path.join(dir, `${l.id}.LICENSE.txt`), licence);
        fs.writeFileSync(path.join(dir, `${l.id}.json`), JSON.stringify({ v: core.FORMAT, fetchedAt: e.fetchedAt, count: e.count, source: l.home, license: l.license }));
      }
      log(`${l.name}: ${e.count} entries${l.hosted ? ', copied to lists/' : ''}`);
    } catch (err) {
      failed.push(l.id);
      log(`::warning::${l.name} could not be downloaded: ${err.message}`);
      if (!l.hosted || strict || !site) continue;
      try { // keep the copy that is already published, with its own date
        const names = [`${l.id}.txt.gz`, `${l.id}.LICENSE.txt`, `${l.id}.json`], files = await Promise.all(names.map(n => get(`${site}lists/${n}`, request)));
        if (JSON.parse(files[2].toString('utf8')).v !== core.FORMAT) throw new Error('older format');
        fs.mkdirSync(dir, { recursive: true });
        names.forEach((n, i) => fs.writeFileSync(path.join(dir, n), files[i]));
        log(`${l.name}: kept the copy already on the site`);
      } catch (e2) { log(`${l.name}: no earlier copy to keep (${e2.message})`); }
    }
  }
  return failed;
}
module.exports = { fetchLists };

if (require.main === module) {
  const [owner, repo] = String(process.env.GITHUB_REPOSITORY || '').split('/'), strict = process.argv.includes('--strict');
  fetchLists({ strict, site: owner && repo ? `https://${owner.toLowerCase()}.github.io/${repo}/` : '' })
    .then(f => { if (strict && f.length) { console.error(`::error::Lists that could not be downloaded: ${f.join(', ')}. Check their addresses in public/shared/feeds-core.js.`); process.exitCode = 1; } });
}
