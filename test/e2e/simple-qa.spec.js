// Regressions found by a hands-on QA pass of Simple mode. Invented messages only.
const { test, expect, openApp, gpsJpeg, INVENTED_PHOTO } = require('./fixtures');

test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'simple' }); });

test('keyboard focus stays on the answer after the full analysis re-renders it', async ({ page }) => {
  await page.fill('#s-text', 'Dear customer, your account will be blocked today. Click http://secure-verify-account.top/login and pay the 500 Tk fee now.');
  await page.focus('#s-go');
  await page.keyboard.press('Enter');
  await expect(page.locator('#s-result .s-reasons')).toBeVisible();
  // Let late re-renders (case complete, modules adding reasons) happen, then check focus is still in the result.
  await page.waitForTimeout(1500);
  const where = await page.evaluate(() => ({ tag: document.activeElement.tagName, id: document.activeElement.id, inResult: !!document.activeElement.closest('#s-result') }));
  expect(where.inResult, `focus ended on ${where.tag}#${where.id}`).toBe(true);
  // The next Tab goes to the first control after the verdict, not past the reasons.
  expect(where.id).toBe('s-verdict-h');
});

test('a Bangla result gives every step in Bangla, without repeating a reason', async ({ page }) => {
  await page.click('[data-lang-set="bn"]');
  await page.fill('#s-text', 'প্রিয় গ্রাহক, আপনার বিকাশ অ্যাকাউন্ট আজ বন্ধ হয়ে যাবে। এখনই আপনার OTP কোডটি আমাদের এজেন্টকে দিন। পিন নম্বরটিও পাঠান।');
  await page.click('#s-go');
  await expect(page.locator('#s-result .s-actions li').first()).toBeVisible();
  const acts = await page.locator('#s-result .s-actions li p').allTextContents();
  for (const a of acts) {
    // Brand names, codes and links may stay in Latin script; a whole English sentence may not.
    const latinWords = (a.replace(/https?:\/\/\S+/g, '').match(/\b[A-Za-z]{3,}\b/g) || []).filter(w => !/^(OTP|PIN|bKash|Nagad|Rocket|BTRC|SMS|URL|Facebook|WhatsApp|Google|econsumer|gov)$/i.test(w));
    expect(latinWords.length, `English left in a Bangla step: "${a}"`).toBeLessThan(3);
  }
  const reasons = await page.locator('#s-result .s-reasons li p').allTextContents();
  expect(new Set(reasons).size, 'a reason is repeated').toBe(reasons.length);
  await page.click('[data-lang-set="en"]');
});

test('a bare email address is not told to avoid a link it does not have', async ({ page }) => {
  await page.fill('#s-text', 'bkash.support.helpdesk@example-mail.test');
  await page.click('#s-go');
  await expect(page.locator('#s-result .s-actions li').first()).toBeVisible();
  await expect(page.locator('#s-result .s-actions')).not.toContainText('Do not tap the link');
});

test('a risky email domain is sender evidence, not a link to avoid', async ({ page }) => {
  await page.fill('#s-text', 'support@paypal-billing.top');
  await page.click('#s-go');
  await expect(page.locator('#s-result .s-actions li').first()).toBeVisible();
  await expect(page.locator('#s-result .s-actions')).not.toContainText('Don’t open the link');
  await expect(page.locator('#s-result .s-actions')).not.toContainText('Do not tap the link');
});

test('one link warning that fits two links names both', async ({ page }) => {
  await page.fill('#s-text', 'Claim your refund at https://refund-desk.top/claim or https://refund-help.top/claim today.');
  await page.click('#s-go');
  await expect(page.locator('#s-result .s-reasons')).toBeVisible();
  const quotes = (await page.locator('#s-result .s-reasons q').allTextContents()).join(' ');
  expect(quotes).toContain('refund-desk.top');
  expect(quotes).toContain('refund-help.top');
});

test('a camera photo whose QR reader failed is never called safe', async ({ page }) => {
  await page.evaluate(() => { delete window.BarcodeDetector; });
  await page.route('**/jsqr@*/**', r => r.abort());
  await page.setInputFiles('#s-fileinput', { name: 'IMG_0412.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, INVENTED_PHOTO) });
  await page.click('#s-go');
  await expect(page.locator('#s-result .s-reasons')).toBeVisible({ timeout: 60_000 });
  await expect(page.locator('#s-verdict-h')).not.toHaveText(/didn’t find known scam patterns/);
});

test('a link written with Bangla digits keeps its link warnings next to a sender email', async ({ page }) => {
  await page.fill('#s-text', 'Verify your account now. Email us at help@paypal7-billing.top or visit paypal৭-billing.top');
  await page.click('#s-go');
  await expect(page.locator('#s-result .s-actions li').first()).toBeVisible();
  const acts = (await page.locator('#s-result .s-actions li').allTextContents()).join(' ');
  expect(acts).toMatch(/Don’t open the link|Do not tap the link/);
});
