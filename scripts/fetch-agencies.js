// Refreshes public/shared/agency-list.js from the government's public list of recruiting agencies.
//   node scripts/fetch-agencies.js [saved-page.html]
// Keeps only licence number, name and status. Refuses a list that is much shorter than the one we have.
'use strict';
const fs = require('node:fs'), path = require('node:path');
const A = require('../public/shared/agency-core.js');
const URL_ = 'https://www.oep.gov.bd/agencies', OUT = path.join(__dirname, '../public/shared/agency-list.js');
const file = (rows, date) => `// Licence number, status letter and name of every recruiting agency on ${URL_}, copied on ${date}.\n// Made by scripts/fetch-agencies.js. Do not edit by hand. Letters: agency-core.js.\n(typeof window !== 'undefined' ? window : globalThis).ScamBunkerAgencyList = { date: '${date}', source: '${URL_}', rows: ${JSON.stringify(rows.join('\n'))} };\n`;
async function main(saved) {
  const html = saved ? fs.readFileSync(saved, 'utf8') : await (async () => {
    const { guardedRequest } = require('../server/net-guard.js'), r = await guardedRequest(URL_, { timeoutMs: 60000, maxBytes: 20 * 1024 * 1024 });
    if (r.status !== 200) throw new Error(`HTTP ${r.status}`); return r.buffer.toString('utf8');
  })();
  const rows = A.parse(html), had = fs.existsSync(OUT) ? (fs.readFileSync(OUT, 'utf8').match(/\\n/g) || []).length : 0;
  if (rows.length < Math.max(1000, had * 0.9)) throw new Error(`only ${rows.length} agencies found, had ${had}. The page may have changed; nothing was written.`);
  fs.writeFileSync(OUT, file(rows, new Date().toISOString().slice(0, 10))); console.log(`${rows.length} agencies written`);
}
if (require.main === module) main(process.argv[2]).catch(e => { console.error(e.message); process.exit(1); });
module.exports = { file };
