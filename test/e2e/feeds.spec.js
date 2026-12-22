// Community phishing lists (public/feeds.js) in both projects. The lists are invented and served by route stubs:
// static mode downloads them straight from raw.githubusercontent.com, server mode asks the local app (/api/feeds/list).
const { test, expect, openApp, runText, setMode } = require('./fixtures');

const zlib = require('node:zlib');

const LISTS = {
  'public_feed': 'https://parcel-fee.example/pay/now\n',
  'eth-phishing-detect': JSON.stringify({ version: 2, whitelist: [], fuzzylist: [], blacklist: ['drainer-airdrop.test'] }),
  'scam-database': JSON.stringify(['drainer-airdrop.test']),
};
const SERVER = { phishingdb: 'fake-bank-login.example\npicnic-photos.test\nsites.google.com', openphish: 'p parcel-fee.example\nu parcel-fee.example/pay/now', metamask: 'drainer-airdrop.test' };

async function serveLists(page, isStatic, { fetchedAt = Date.now() } = {}) {
  const sent = [];
  page.on('request', r => sent.push({ url: r.url(), body: r.postData() || '' }));
  if (isStatic) {
    // Phishing.Database is served by the site itself, as a compact gzip copy (scripts/fetch-lists.js).
    await page.route('**/lists/phishingdb.*', route => route.request().url().endsWith('.json')
      ? route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ v: 2, fetchedAt, count: 3 }) })
      : route.fulfill({ status: 200, contentType: 'application/gzip', body: zlib.gzipSync(SERVER.phishingdb) }));
    await page.route('https://raw.githubusercontent.com/**', route => {
      const repo = new URL(route.request().url()).pathname.split('/')[2];
      return LISTS[repo] ? route.fulfill({ status: 200, contentType: 'text/plain', headers: { 'access-control-allow-origin': '*' }, body: LISTS[repo] }) : route.abort();
    });
  } else {
    await page.route('**/api/feeds/list', route => {
      const { id } = JSON.parse(route.request().postData());
      return route.fulfill({ status: 200, contentType: 'text/plain', headers: { 'x-feed-fetched-at': String(fetchedAt), 'x-feed-count': '3', 'x-feed-stale': '0' }, body: SERVER[id] });
    });
    await page.route('**/api/corroborate/scamsniffer', route => {
      const { domains } = JSON.parse(route.request().postData());
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ results: domains.map(d => ({ domain: d, listed: d === 'drainer-airdrop.test', matched: d === 'drainer-airdrop.test' ? d : null })), listSize: 1, fetchedAt: new Date().toISOString(), source: { name: 'ScamSniffer scam-database' } }) });
    });
  }
  return sent;
}
const lists = page => page.locator('#panel-links section.fd');

test('a listed link is graded C2 with list name and date (Investigator)', async ({ page }, info) => {
  const isStatic = info.project.name === 'static';
  const sent = await serveLists(page, isStatic);
  await openApp(page);
  await runText(page, 'Your parcel is held at the depot. Pay the small fee at https://parcel-fee.example/pay/now?ref=77 today. Also claim https://drainer-airdrop.test/claim');
  await page.click('#tab-links');
  await expect(lists(page).locator('.ob', { hasText: 'parcel-fee.example' })).toContainText('OpenPhish');
  await expect(lists(page).locator('.ob', { hasText: 'parcel-fee.example' })).toContainText('this exact page');
  await expect(lists(page).locator('.ob', { hasText: 'drainer-airdrop.test' })).toContainText(/MetaMask eth-phishing-detect[\s\S]*ScamSniffer/);
  await expect(lists(page).locator('.tag', { hasText: 'C2' }).first()).toBeVisible();
  const today = new Date().toISOString().slice(0, 10);
  await expect(lists(page)).toContainText(`list of ${today}`);
  await expect(lists(page)).toContainText('OpenPhish Community Feed');
  await expect(lists(page).locator('[data-feed="phishingdb"]')).toContainText('checked');
  await page.click('#tab-deduction');
  await expect(page.locator('#panel-deduction .ob', { hasText: 'community phishing list' }).first()).toContainText('C2');
  // Privacy: no request outside the app carries the case's links; the local app is only asked for whole lists by id.
  for (const r of sent) {
    const local = /^https?:\/\/127\.0\.0\.1/.test(r.url);
    if (!local) expect(r.url + r.body, r.url).not.toMatch(/parcel-fee|drainer-airdrop/);
    if (/\/api\/feeds\/list$/.test(r.url)) expect(Object.keys(JSON.parse(r.body))).toEqual(['id']);
  }
});

test('Simple mode says it in plain words and raises a clean-looking case to warning signs', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page);
  await runText(page, 'Hi! The photos from Saturday are here: https://picnic-photos.test/album');
  await expect(page.locator('#v-title')).toHaveText('Suspicious');
  await setMode(page, 'simple');
  await expect(page.locator('#s-result').getByText('This website is on a public list of known phishing sites')).toBeVisible();
  await expect(page.locator('#s-verdict-h')).toHaveText('We found warning signs');
  await expect(page.locator('#s-why-h').locator('..')).not.toContainText(/C2|Admiralty/);
});

test('a clean link says how many lists it was compared with; a listed one is explained in Bangla too', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page, { mode: 'simple' });
  const check = async t => { await page.fill('#s-text', t); await page.click('#s-go'); };
  await check('https://www.example.org/');
  await expect(page.locator('#s-result .s-reasons')).toContainText('compared it with 4 public lists of phishing sites');
  await page.click('[data-lang-set="bn"]');
  await expect(page.locator('#s-result .s-reasons')).toContainText('৪টা পাবলিক তালিকার');
  await check('https://picnic-photos.test/album');
  const why = page.locator('#s-result .s-reasons');
  await expect(why).toContainText('ফিশিং সাইটের একটা পাবলিক তালিকায় আছে');
  await expect(why).not.toContainText(/This website|January|December/);
  await page.click('[data-lang-set="en"]');
  await expect(why).toContainText(/list from \d+ [A-Z][a-z]+ \d{4}/);
});

test('web version: an old published copy is still used, and says so', async ({ page }, info) => {
  test.skip(info.project.name !== 'static', 'static mode only');
  await serveLists(page, true, { fetchedAt: Date.now() - 3 * 864e5 });
  await openApp(page);
  await runText(page, 'Hi! The photos from Saturday are here: https://picnic-photos.test/album');
  await expect(page.locator('#v-title')).toHaveText('Suspicious');
  await page.click('#tab-links');
  await expect(lists(page).locator('[data-feed="phishingdb"]')).toContainText('older copy');
  await expect(lists(page).locator('[data-feed="phishingdb"]')).toContainText('This website has no newer copy yet');
});

test('the list check redraws the answer only when it has something new to say', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page, { mode: 'simple' });
  // Marks the answer on screen, runs the list check again, and says whether that same element is still there.
  const kept = async text => {
    await page.fill('#s-text', text); await page.click('#s-go');
    await page.waitForFunction(t => window.ScamBunker.current?.text === t && window.ScamBunker.current.feeds?.status !== 'run', text);
    await page.waitForTimeout(300);
    return page.evaluate(async () => { const el = document.querySelector('#s-result [data-tour=verdict]'); await window.ScamBunkerFeeds.run(window.ScamBunker.current); return el.isConnected; });
  };
  expect(await kept('Easy job from home! Pay a small training fee today to start.')).toBe(true);
  expect(await kept('Hi! The photos from Saturday are here: https://www.example.org/album')).toBe(true);
  expect(await kept('Hi! The photos from Saturday are here: https://picnic-photos.test/album')).toBe(false);
});

test('when no list can be downloaded, a clean link does not claim to have been compared with any', async ({ page }, info) => {
  await page.route('https://raw.githubusercontent.com/**', r => r.abort());
  await page.route('**/api/feeds/list', r => r.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"down"}' }));
  await page.route('**/api/corroborate/scamsniffer', r => r.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"down"}' }));
  await openApp(page, { mode: 'simple' });
  await page.fill('#s-text', 'https://www.example.org/'); await page.click('#s-go');
  await expect(page.locator('#s-result .s-reasons')).toContainText('We checked only how the address is written');
  await expect(page.locator('#s-result .s-reasons')).not.toContainText('public lists');
});

test('the raised verdict is saved, and turning the list off restores the original', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page);
  await runText(page, 'Hi! The photos from Saturday are here: https://picnic-photos.test/album');
  await expect(page.locator('#v-title')).toHaveText('Suspicious');
  await expect.poll(() => page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.cases'))[0].verdict)).toBe('Suspicious');
  expect(await page.evaluate(() => window.ScamBunker.current.grading.items.some(i => i.o.feeds && i.grade === 'C2'))).toBe(true);
  await page.click('#tab-links');
  await lists(page).getByLabel('Phishing.Database').uncheck();
  await expect(lists(page)).toContainText('The link in this case is not on the lists checked');
  await expect(page.locator('#v-title')).not.toHaveText('Suspicious');
  await expect.poll(() => page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.cases'))[0].verdict)).not.toBe('Suspicious');
  expect(await page.evaluate(() => window.ScamBunker.current.grading.items.some(i => i.o.feeds))).toBe(false);
});

test('a listed page flags only that page, not the rest of its website', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page);
  await runText(page, 'Hi! The photos from Saturday are here: https://parcel-fee.example/pay/now');
  await expect(page.locator('#v-title')).toHaveText('Suspicious');
  await page.click('#tab-links');
  await expect(lists(page).locator('.ob', { hasText: 'parcel-fee.example' })).toContainText('page listed');
  const saved = () => page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.cases'))[0]);
  await expect.poll(async () => (await saved()).feeds?.hits?.[0]?.level).toBe('page');
  expect((await saved()).indicators.map(i => i.key)).not.toContain('domain:parcel-fee.example');
  await page.goto(page.url());
  await runText(page, 'Hi! The photos from Saturday are here: https://parcel-fee.example/album');
  await page.click('#tab-links');
  await expect(lists(page)).toContainText('another page on this website is on a list, but not this one');
  await expect(lists(page).locator('.ob')).toHaveCount(0);
  await expect(page.locator('#v-title')).not.toHaveText('Suspicious');
  await expect(page.locator('#v-title')).not.toHaveText(/scam/i);
});

test('web version: a list browsers cannot download is left out, not shown as needing the local app', async ({ page }, info) => {
  test.skip(info.project.name !== 'static', 'static mode only');
  await page.route('**/shared/feeds-core.js', async route => {
    const r = await route.fetch(), body = (await r.text()).replace("cors: true, size: '≈20 KB'", "cors: false, size: '≈20 KB'");
    await route.fulfill({ response: r, body });
  });
  await serveLists(page, true);
  await openApp(page);
  await runText(page, 'Hi! The photos from Saturday are here: https://fake-bank-login.example/login');
  await page.click('#tab-links');
  await expect(lists(page).locator('[data-feed="phishingdb"]')).toContainText('checked');
  await expect(lists(page).locator('[data-feed="openphish"]')).toHaveCount(0);
  await expect(lists(page).locator('[data-feed-toggle="openphish"]')).toHaveCount(0);
  await expect(lists(page)).not.toContainText(/local app|npm start/i);
});

test('repeat offenders on shared hosting are linked on the exact page, never the bare host', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page);
  const off = page.locator('#panel-deduction .offender');
  await runText(page, 'Hi! The photos from Saturday are here: https://www.dropbox.com/s/aaa111/photos.zip');
  const keys = () => page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.cases'))[0].indicators.map(i => i.key));
  expect(await keys()).toEqual(['page:dropbox.com/s/aaa111/photos.zip']);
  await runText(page, 'Hi! The photos from Saturday are here: https://www.dropbox.com/s/bbb222/other.zip');
  await expect(off).toHaveCount(0);
  await runText(page, 'Hi again, same photos: https://dropbox.com/s/aaa111/photos.zip?dl=0');
  await expect(off.locator('.linkcard', { hasText: 'dropbox.com/s/aaa111/photos.zip' })).toContainText('1× before');
  // The query names the page on some platforms: two different videos are two different pages.
  await runText(page, 'Watch this: https://www.youtube.com/watch?v=invented01');
  await runText(page, 'Watch this: https://www.youtube.com/watch?v=invented02');
  await expect(off).toHaveCount(0);
  await runText(page, 'Watch this again: https://youtube.com/watch?v=invented01&ab_channel=Invented');
  await expect(off.locator('.linkcard', { hasText: 'youtube.com/watch?v=invented01' })).toContainText('1× before');
  // A homepage is not a page of its own, whatever settings its query carries.
  await runText(page, 'Search it yourself: https://www.google.com/?hl=en');
  expect(await keys()).toEqual([]);
  await runText(page, 'On the big screen: https://www.youtube.com/?app=desktop&mode=dark');
  expect(await keys()).toEqual([]);
  // Documents named only by the query are told apart by it.
  await runText(page, 'The invoice: https://invented.sharepoint.com/_layouts/15/Doc.aspx?sourcedoc=%7BAAA%7D');
  await runText(page, 'The invoice: https://invented.sharepoint.com/_layouts/15/Doc.aspx?sourcedoc=%7BBBB%7D');
  await expect(off).toHaveCount(0);
  await runText(page, 'The file: https://onedrive.live.com/?id=INVENTED1&cid=INVENTED');
  expect(await keys()).toEqual(['page:onedrive.live.com?cid=INVENTED&id=INVENTED1']);
  // One Apps Script deployment can serve different pages by ?app=.
  await runText(page, 'The form: https://script.google.com/macros/s/INVENTED/exec?app=pay');
  await runText(page, 'The form: https://script.google.com/macros/s/INVENTED/exec?app=news');
  await expect(off).toHaveCount(0);
  // www.s3.amazonaws.com is the bucket "www", so it is not the same object as the path-style URL with the same path.
  await runText(page, 'Invoice: https://s3.amazonaws.com/invented-bucket/invoice.html');
  await runText(page, 'Invoice: https://www.s3.amazonaws.com/invented-bucket/invoice.html');
  await expect(off).toHaveCount(0);
});

test('cases saved before page keys are re-filed on their exact page', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page);
  await page.evaluate(() => localStorage.setItem('scambunker.cases', JSON.stringify([{ id: 'legacy1', at: '2026-01-01T00:00:00Z', verdict: 'Suspicious', platform: '', url: '',
    text: 'Photos: https://www.dropbox.com/s/old111/pics.zip.', indicators: [{ type: 'domain', key: 'domain:dropbox.com', label: 'dropbox.com' }] },
    { id: 'legacy2', at: '2026-01-02T00:00:00Z', verdict: 'Suspicious', platform: '', url: '',
    text: 'Read this: https://www.archive.org/details/invented-x', indicators: [{ type: 'domain', key: 'domain:archive.org', label: 'archive.org' }] },
    { id: 'legacy3', at: '2026-01-03T00:00:00Z', verdict: 'Suspicious', platform: '', url: '',
    text: 'Invoice: https://www.s3.amazonaws.com/invented-bucket/bill.html', indicators: [{ type: 'domain', key: 'domain:s3.amazonaws.com', label: 's3.amazonaws.com' }] }])));
  const off = page.locator('#panel-deduction .offender');
  await runText(page, 'Hi! The photos from Saturday are here: https://www.dropbox.com/s/new222/other.zip');
  await expect(off).toHaveCount(0);
  await runText(page, 'Hi again: https://dropbox.com/s/old111/pics.zip');
  await expect(off.locator('.linkcard', { hasText: 'dropbox.com/s/old111/pics.zip' })).toContainText('1× before');
  const legacy = await page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.cases')).find(c => c.id === 'legacy1').indicators.map(i => i.key));
  expect(legacy).toEqual(['page:dropbox.com/s/old111/pics.zip']);
  // A www alias of a shared host (www.archive.org) is keyed on the page too, so the same page links again.
  await runText(page, 'Read this again: https://www.archive.org/details/invented-x');
  await expect(off.locator('.linkcard', { hasText: 'archive.org/details/invented-x' })).toContainText('1× before');
  await runText(page, 'Another one: https://www.archive.org/details/invented-y');
  await expect(off).toHaveCount(0);
  // Older keys dropped www. even on bucket hosts; the saved bucket link is still re-filed on its exact object.
  await runText(page, 'Invoice again: https://www.s3.amazonaws.com/invented-bucket/bill.html');
  await expect(off.locator('.linkcard', { hasText: 'www.s3.amazonaws.com/invented-bucket/bill.html' })).toContainText('1× before');
});

test('shared hosts and unlisted links are not flagged', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page);
  await runText(page, 'Our club page: https://sites.google.com/view/invented-chess-club and https://honest-bakery.example/menu');
  await page.click('#tab-links');
  await expect(lists(page)).toContainText('None of the 2 links in this case are on the lists checked');
  await expect(lists(page)).toContainText('anyone can publish pages on it');
});

test('works offline from the cache and marks an old copy', async ({ page }, info) => {
  const isStatic = info.project.name === 'static';
  await serveLists(page, isStatic, { fetchedAt: Date.now() });
  await openApp(page);
  await runText(page, 'Log in to keep your account: https://fake-bank-login.example/secure');
  await page.click('#tab-links');
  await expect(lists(page).locator('[data-feed="phishingdb"]')).toContainText('checked');
  // Age the cached copies by two days, reload (memory cache gone) and cut the network off.
  await page.evaluate(() => new Promise((res, rej) => {
    const r = indexedDB.open('scam-bunker-feeds', 1);
    r.onsuccess = () => {
      const t = r.result.transaction('lists', 'readwrite'), s = t.objectStore('lists');
      s.openCursor().onsuccess = e => { const cur = e.target.result; if (!cur) return; cur.update({ ...cur.value, fetchedAt: cur.value.fetchedAt - 2 * 864e5 }); cur.continue(); };
      t.oncomplete = () => res(); t.onerror = () => rej(t.error);
    };
  }));
  await page.unrouteAll();
  await page.route(isStatic ? 'https://raw.githubusercontent.com/**' : '**/api/feeds/list', route => route.abort());
  await openApp(page);
  await runText(page, 'Log in to keep your account: https://fake-bank-login.example/secure');
  await page.click('#tab-links');
  await expect(lists(page).locator('[data-feed="phishingdb"]')).toContainText('older copy');
  await expect(lists(page).locator('.ob', { hasText: 'fake-bank-login.example' })).toContainText('older copy');
  await setMode(page, 'simple');
  await expect(page.locator('#s-result').getByText(/public list of known phishing sites .*an older copy/)).toBeVisible();
});

test('a list can be turned off and stays off', async ({ page }, info) => {
  await serveLists(page, info.project.name === 'static');
  await openApp(page);
  await runText(page, 'Pay here: https://parcel-fee.example/pay/now');
  await page.click('#tab-links');
  await expect(lists(page).locator('.ob', { hasText: 'parcel-fee.example' })).toBeVisible();
  await lists(page).getByLabel('OpenPhish').uncheck();
  await expect(lists(page).locator('[data-feed="openphish"]')).toContainText('off');
  await expect(lists(page)).toContainText('The link in this case is not on the lists checked');
  expect(await page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.feeds.off')))).toEqual(['openphish']);
});
