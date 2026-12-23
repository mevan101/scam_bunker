// Things that go wrong on real phones: a slow connection, a hostile paste, and what the page sends to others by itself.
const { test, expect, setMode, gpsJpeg, INVENTED_PHOTO, runImage, openApp } = require('./fixtures');

test('pressing "Check it" before the scripts have arrived keeps the message and answers it', async ({ page }) => {
  let release; const held = new Promise(r => { release = r; });
  await page.route(/\/simple\.js/, async r => { await held; await r.continue(); });
  const loading = page.goto('./', { waitUntil: 'load' });
  const text = 'Your parcel is held. Pay the 2.50 fee at http://dhl-fee.example.top/pay today';
  await page.fill('#s-text', text);
  await page.click('#s-go', { noWaitAfter: true });
  await expect(page.locator('#s-go')).toHaveAttribute('aria-busy', 'true');
  release(); await loading;
  await expect(page.locator('#s-verdict-h')).toBeVisible();
  await expect(page.locator('#s-text')).toHaveValue(text);
  await expect(page.locator('#s-go')).not.toHaveAttribute('aria-busy', 'true');
});

test('the content policy stops injected code', async ({ browser, baseURL }) => {
  const context = await browser.newContext(), page = await context.newPage(); // its own page: the blocked attempts are logged as console errors
  await page.goto(baseURL);
  await page.evaluate(() => {
    const d = document.createElement('div'); d.innerHTML = '<img src="data:x" onerror="window.__ran = 1">'; document.body.append(d);
    const s = document.createElement('script'); s.textContent = 'window.__ran = 2'; document.body.append(s);
  });
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.__ran)).toBeUndefined();
  await context.close();
});

test('a photo location is not sent to a map service unless the person follows the link', async ({ page }) => {
  const sent = []; page.on('request', r => { if (/openstreetmap/.test(r.url())) sent.push(r.url()); });
  await openApp(page); await setMode(page, 'investigator');
  await runImage(page, { name: 'invented-photo.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, INVENTED_PHOTO) });
  await page.click('#tab-image');
  const link = page.getByRole('link', { name: /Show this place on OpenStreetMap/ });
  await expect(link).toHaveAttribute('href', 'https://www.openstreetmap.org/?mlat=12.5&mlon=-30.25#map=15/12.5/-30.25');
  await expect(page.locator('#panel-image')).toContainText('This sends the photo’s location to openstreetmap.org.');
  expect(sent).toEqual([]);
});

test('a slow module still hears that the app is ready', async ({ page }) => {
  await page.route(/\/pwa\.js/, async r => { await new Promise(x => setTimeout(x, 1200)); await r.continue(); }); // the status reply arrives long before it
  await page.addInitScript(() => {
    window.__order = [];
    document.addEventListener('sb:ready', () => window.__order.push('ready'));
    document.addEventListener('sb:lang-ready', () => window.__order.push('lang'));
    document.addEventListener('DOMContentLoaded', () => window.__order.push('loaded'), { once: true, capture: true });
  });
  await openApp(page);
  await expect.poll(() => page.evaluate(() => window.__order.length)).toBe(3);
  expect((await page.evaluate(() => window.__order))[0], 'both events wait until every module has loaded').toBe('loaded');
});
