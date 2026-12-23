// "Share to Scam Bunker" (Web Share Target, public/share-sw.js + public/share-target.js). Static mode only: the
// hosted app is the one people install, and the local server registers no service worker.
// Every test records the network: a share must be answered by the service worker, and no request carrying the
// shared words or picture may reach the host.
const { test, expect, openApp, aiPng } = require('./fixtures');

test.beforeEach(({}, info) => { test.skip(info.project.name !== 'static', 'share target is part of the installed (static) app'); });

const SECRET = 'Your parcel is on hold. Pay the 2.99 redelivery fee within 24 hours: http://parcel-redeliver.example/pay';

// The installed app window: matchMedia('(display-mode: standalone)') is true there.
const asInstalledApp = page => page.addInitScript(() => {
  const mm = window.matchMedia.bind(window);
  window.matchMedia = q => (/display-mode:\s*standalone/.test(q) ? { matches: true, media: q, onchange: null, addEventListener() { }, removeEventListener() { }, addListener() { }, removeListener() { } } : mm(q));
});

// Every request this browser context sends. A request answered by the service worker never reaches the host, so
// what reaches it is: requests the service worker itself sends on, and page requests it did not answer.
// (Playwright does not list a navigation the worker answers itself, which is how a handled share looks.)
function netLog(context) {
  const log = [];
  context.on('request', r => log.push(r));
  return async () => {
    const out = [];
    for (const r of log) {
      if (r.serviceWorker()) { out.push(r); continue; }
      const res = await r.response().catch(() => null);
      if (!res || !res.fromServiceWorker()) out.push(r);
    }
    return out;
  };
}

async function installed(page) {
  await openApp(page, { mode: 'simple' });
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload();
  await page.waitForFunction(() => !!navigator.serviceWorker.controller);
}

// Posts a share the way Android's share sheet does: a top-level multipart POST to ./share-target/.
async function postShare(page, { action = './share-target/', text = '', file = null, noReferrer = false } = {}) {
  await page.evaluate(({ action, text, noReferrer }) => {
    const f = document.createElement('form');
    f.method = 'POST'; f.enctype = 'multipart/form-data'; f.action = action;
    if (noReferrer) f.setAttribute('rel', 'noreferrer');
    f.innerHTML = '<input name="title"><textarea name="text"></textarea><input name="url"><input type="file" name="media" id="e2e-media">';
    f.querySelector('textarea').value = text;
    document.body.append(f);
  }, { action, text, noReferrer });
  if (file) await page.setInputFiles('#e2e-media', file);
  await Promise.all([page.waitForEvent('framenavigated'), page.evaluate(() => document.querySelector('form[enctype="multipart/form-data"]:last-of-type').submit())]);
  await page.waitForLoadState('load');
}

async function noSharedDataReachedHost(toHost) {
  for (const r of await toHost()) {
    const sent = `${r.method()} ${r.url()} ${r.postData() || ''}`;
    expect(sent, 'no share request reached the host').not.toMatch(/share-target\//);
    expect(sent, 'nothing was posted to the host').not.toMatch(/^POST/);
    expect(sent, 'no request carries the shared words').not.toContain('redelivery');
  }
}

test('a message shared from the installed app is checked at once, and only on the device', async ({ page }) => {
  await asInstalledApp(page);
  await installed(page);
  const net = netLog(page.context());
  await postShare(page, { text: SECRET });
  await expect(page.locator('#s-result:not([hidden])')).toBeVisible();
  await expect(page.locator('#s-text')).toHaveValue(SECRET);
  await expect(page.locator('#s-result')).toContainText(/warning signs|scam/i);
  expect(page.url()).not.toContain('redelivery');
  await noSharedDataReachedHost(net);
  expect(await page.evaluate(async () => (await (await caches.open('sb-share-inbox')).keys()).length), 'the share is deleted once read').toBe(0);
});

test('a shared screenshot is attached to the Simple box without being uploaded', async ({ page }) => {
  await installed(page);
  const net = netLog(page.context());
  await postShare(page, { file: { name: 'Screenshot_20260101-094100.png', mimeType: 'image/png', buffer: aiPng() } });
  await expect.poll(() => page.evaluate(() => document.querySelector('#s-fileinput').files[0]?.name)).toBe('Screenshot_20260101-094100.png');
  await noSharedDataReachedHost(net);
});

test('a form posted by another site, even with no referrer, only fills the box', async ({ page, baseURL }) => {
  await asInstalledApp(page);
  await installed(page);
  const net = netLog(page.context());
  const otherSite = baseURL.replace('127.0.0.1', 'localhost') + 'other-site.html'; // another origin, and a page without our content policy
  await page.route(otherSite, r => r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>Another site</title>' }));
  for (const noReferrer of [false, true]) {
    await page.goto(otherSite);
    await postShare(page, { action: baseURL + 'share-target/', text: SECRET, noReferrer });
    await page.waitForFunction(() => document.querySelector('#s-text')?.value);
    await expect(page.locator('#s-text')).toHaveValue(SECRET);
    await expect(page.locator('#s-go')).toBeFocused();
    await expect(page.locator('#s-result')).toBeHidden();
    expect(await page.evaluate(() => window.__sbComplete), 'no check ran, so nothing was saved').toBe(0);
  }
  await noSharedDataReachedHost(net);
});

test('control: with no service worker, the same share does show up in the network log', async ({ page, baseURL }) => {
  const toHost = netLog(page.context());
  await page.goto(baseURL + 'guide.html'); // the guide registers no service worker, and this context never had one
  expect(await page.evaluate(() => navigator.serviceWorker.getRegistrations().then(r => r.length))).toBe(0);
  await postShare(page, { text: SECRET });
  const sent = (await toHost()).filter(r => r.method() === 'POST' && /share-target\/$/.test(r.url()));
  expect(sent.length, 'the log sees a share that is not handled on the device').toBe(1);
});

test('a share link (GET) only fills the box and keeps the words out of the address bar', async ({ page }) => {
  await installed(page);
  await page.goto('./share-target/?text=' + encodeURIComponent(SECRET));
  await expect(page.locator('#s-text')).toHaveValue(SECRET);
  await expect(page.locator('#s-go')).toBeFocused();
  await expect(page.locator('#s-result')).toBeHidden();
  expect(page.url()).not.toContain('redelivery');
});

// What the browser itself reads as the app's manifest (the copy it would install), via Chrome DevTools.
async function browserManifest(page) {
  const cdp = await page.context().newCDPSession(page);
  const { url, data, errors } = await cdp.send('Page.getAppManifest');
  await cdp.detach();
  expect(errors, 'manifest errors').toEqual([]);
  return url ? JSON.parse(data) : null;
}

test('the app can only be installed with the share option: no manifest until the worker controls the page, then the worker\'s copy', async ({ page, browser, baseURL }) => {
  const plain = await browser.newContext({ baseURL, serviceWorkers: 'block' });
  const noWorker = await plain.newPage();
  await noWorker.goto('./');
  await noWorker.waitForFunction(() => !!window.ScamBunker);
  expect(await noWorker.locator('link[rel="manifest"]').count(), 'without the worker there is nothing to install').toBe(0);
  expect(await browserManifest(noWorker), 'Chrome sees no manifest, so it cannot install a copy without sharing').toBeNull();
  await plain.close();

  // A first visit: the manifest link appears only once the worker has taken over, so it is read through the worker.
  await openApp(page, { mode: 'simple' });
  await page.waitForFunction(() => !!navigator.serviceWorker.controller);
  await expect(page.locator('link[rel="manifest"]')).toHaveCount(1);
  const st = (await browserManifest(page)).share_target;
  expect(st.action).toBe('./share-target/');
  expect(st.method).toBe('POST');
  expect(st.enctype).toBe('multipart/form-data');

  // Later visits start under the worker, with the manifest at once.
  await page.reload();
  await expect(page.locator('link[rel="manifest"]')).toHaveCount(1);
  expect((await browserManifest(page)).share_target.action).toBe('./share-target/');
});
