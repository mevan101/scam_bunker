// Screenshot text (OCR) and QR codes, read on the device (public/intake-media.js). Runs in server and static mode.
// The images are generated here: invented messages drawn on a canvas, and a QR code from test/fixtures/qr-encode.js.
const path = require('path');
const { test, expect, openApp } = require('./fixtures');
const { qrPng } = require(path.resolve(__dirname, '../fixtures/qr-encode.js'));

const SMS = ['Messages', 'Your bank account has been suspended.', 'Verify your identity now to avoid', 'closure of your account.'];

// A phone screenshot of a text message, 390×844 at 2x, drawn in the page.
async function smsScreenshot(page, lines) {
  const b64 = await page.evaluate(async lines => {
    const w = 390, h = 844, c = document.createElement('canvas'); c.width = w * 2; c.height = h * 2; const x = c.getContext('2d'); x.scale(2, 2);
    x.fillStyle = '#fff'; x.fillRect(0, 0, w, h); x.fillStyle = '#f2f2f2'; x.fillRect(0, 0, w, 44);
    x.fillStyle = '#111'; x.font = '600 14px sans-serif'; x.fillText('9:41', 18, 28);
    x.font = '600 17px sans-serif'; x.fillText(lines[0], 20, 80); x.font = '18px sans-serif';
    lines.slice(1).forEach((l, i) => x.fillText(l, 22, 140 + i * 30));
    const blob = await new Promise(r => c.toBlob(r, 'image/png'));
    return btoa(String.fromCharCode(...new Uint8Array(await blob.arrayBuffer())));
  }, lines);
  return { name: 'Screenshot_20260101-094100.png', mimeType: 'image/png', buffer: Buffer.from(b64, 'base64') };
}
async function check(page, file, text = '') {
  await page.setInputFiles('#s-fileinput', file);
  if (text) await page.fill('#s-text', text);
  await page.click('#s-go');
  await expect(page.locator('#s-result:not([hidden]) .s-reasons')).toBeVisible({ timeout: 180_000 });
}
const reasons = page => page.locator('#s-result .s-reasons li').allTextContents();
const noSpinner = async page => {
  await expect(page.locator('#im-progress')).toBeHidden();
  await expect(page.locator('#s-go')).toBeEnabled();
};

test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'simple' }); });
// Tesseract's WebAssembly core logs these harmless warnings with console.error while it loads the language data.
test.afterEach(({ errors }) => { for (let i = errors.length; i--;) if (/Warning: Parameter not found: /.test(errors[i])) errors.splice(i, 1); });
// The suite cuts off every outside host; these tests also allow the CDN that serves the QR decoder and text reader.
const allowCdn = page => page.route('https://cdn.jsdelivr.net/**', r => r.continue());

test('a QR code to a look-alike domain gets a link-based verdict', async ({ page }) => {
  await allowCdn(page);
  await check(page, { name: 'invented-qr.png', mimeType: 'image/png', buffer: qrPng('https://paypa1-parking.top/pay?zone=42', 6) }, 'Parking notice: scan the QR code to pay your fee');
  await expect(page.locator('#im-found')).toContainText('We read this link from the QR code: https://paypa1-parking.top/pay?zone=42');
  expect((await reasons(page)).join('\n')).toMatch(/This QR code opens paypa1-parking\.top/);
  await expect(page.locator('#s-result h2')).toHaveText(/scam/i);
  await noSpinner(page);
});

test('without a QR decoder the result says the code could not be read', async ({ page }) => {
  await page.evaluate(() => { delete window.BarcodeDetector; });
  await page.route('**/jsqr@*/**', r => r.abort());
  await check(page, { name: 'invented-qr.png', mimeType: 'image/png', buffer: qrPng('https://paypa1-parking.top/pay?zone=42', 6) });
  await expect(page.locator('#im-msg')).toContainText('We couldn’t load the QR code reader (check your internet connection)');
  await noSpinner(page);
});

test('screenshot text is read on the device, can be corrected, and nothing is uploaded', async ({ page }) => {
  test.setTimeout(300_000);
  const origin = new URL(page.url()).origin, outside = [], sent = [];
  // Block everything except the app itself and the CDN that serves the text reader.
  await page.route('**/*', r => {
    const u = new URL(r.request().url());
    if (u.origin === origin || u.hostname === 'cdn.jsdelivr.net' || u.protocol === 'blob:' || u.protocol === 'data:') return r.continue();
    outside.push(u.href); return r.abort();
  });
  page.on('request', q => { if (/suspended|identity|closure/i.test(q.url() + (q.postData() || ''))) sent.push(q.url()); });
  await check(page, await smsScreenshot(page, SMS));
  await expect(page.locator('#im-note')).toContainText('downloads about 8 MB once');
  const before = (await reasons(page)).join('\n');
  expect(before).toMatch(/suspended|verify your identity/i);
  // Correct the text and check again: the result follows the corrected text.
  await page.fill('#im-ocr-edit', 'See you at lunch tomorrow.');
  await page.click('[data-im-recheck]');
  await expect.poll(async () => (await reasons(page)).join('\n'), { timeout: 60_000 }).not.toMatch(/suspended|verify your identity/i);
  await noSpinner(page);
  // Each corrected check (even a cleared one) replaces this image's own saved case, nothing else.
  const saved = () => page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.cases') || '[]').length);
  expect(await saved()).toBe(1);
  await page.fill('#im-ocr-edit', '');
  await page.click('[data-im-recheck]');
  await noSpinner(page);
  await page.fill('#im-ocr-edit', 'See you at lunch tomorrow.');
  await page.click('[data-im-recheck]');
  await noSpinner(page);
  await expect.poll(saved).toBe(1);
  // A different attachment retires the old reading, so its text can't be corrected for the new image.
  await page.setInputFiles('#s-fileinput', { name: 'other.png', mimeType: 'image/png', buffer: qrPng('https://example.org/', 4) });
  await expect(page.locator('#im-status')).toBeHidden();
  expect(outside, 'requests outside the app and the CDN').toEqual([]);
  expect(sent, 'requests carrying the screenshot text').toEqual([]);
});

test('if the text reader fails, the result says to paste the text', async ({ page }) => {
  await allowCdn(page);
  await page.route('**/tesseract.js@*/**', r => r.abort());
  await check(page, await smsScreenshot(page, SMS));
  await expect(page.locator('#im-msg')).toContainText('We couldn’t load the text reader (check your internet connection), so the text in this picture was not checked. Paste the text instead.');
  // A screenshot we could not read gets "we can't tell yet", not "no known scam patterns".
  await expect(page.locator('.s-verdict')).toHaveClass(/tone-none|tone-info/);
  await expect(page.locator('#s-verdict-h')).not.toHaveText(/didn’t find known scam patterns/);
  await expect(page.locator('.s-v-sub')).toContainText('couldn’t read this picture');
  await noSpinner(page);
});
