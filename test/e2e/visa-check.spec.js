// "Visa, job abroad or admission?": the guided check and the card in the result. Invented messages only.
const { test, expect, openApp } = require('./fixtures');
test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'simple' }); });
const check = async (page, text) => { await page.fill('#s-text', text); await page.click('#s-go'); await expect(page.locator('#s-result .s-reasons')).toBeVisible(); };

test('guided check: one serious sign says stop, no signs never says safe, focus comes back', async ({ page }) => {
  const btn = page.locator('[data-visa-open="home"]'); await btn.click();
  const dlg = page.locator('dialog.s-visa'), out = dlg.locator('[data-visa-answer]');
  await expect(dlg.locator('h2')).toBeFocused();
  await expect(out).toContainText('does not prove it is safe');
  await dlg.getByLabel(/must pay today/).check(); await expect(out).toContainText('Check first');
  await dlg.getByLabel(/personal bKash/).check(); await expect(out).toContainText('Stop.');
  await page.keyboard.press('Escape'); await expect(dlg).toBeHidden(); await expect(btn).toBeFocused();
});
test('guided check: the kind and the country choose the questions and the official pages', async ({ page }) => {
  await page.click('[data-visa-open="home"]');
  const dlg = page.locator('dialog.s-visa');
  await dlg.getByLabel(/no licence number/).check();
  await dlg.locator('#s-visa-place').selectOption('GB');
  await expect(dlg.locator('.s-visa-look a').first()).toHaveAttribute('href', /register-of-licensed-sponsors-workers$/);
  await expect(dlg.locator('a[href="tel:16135"]')).toBeVisible();
  await dlg.locator('input[value="study"]').check();
  await expect(dlg.getByLabel(/no licence number/)).toHaveCount(0);
  await expect(dlg.locator('[data-visa-answer]')).toContainText('You ticked nothing');
  await expect(dlg.locator('.s-visa-look a').first()).toHaveAttribute('href', /sponsors-students$/);
});
test('result: a lottery lure shows what the embassy says, once, and opens the check already filled in', async ({ page }) => {
  await check(page, 'DV Lottery 2027 open for Bangladesh! Apply now, send 500 taka by bKash for the form');
  const card = page.locator('[data-visa-card]'); await expect(card).toHaveCount(1);
  await expect(card).toContainText('has not been eligible since 2012');
  await expect(card.locator('.s-visa-src a').first()).toHaveAttribute('href', 'https://bd.usembassy.gov/diversity-visa/');
  await card.locator('[data-visa-open]').click();
  await expect(page.locator('#s-visa-place')).toHaveValue('US'); await expect(page.locator('dialog.s-visa input[value="visa"]')).toBeChecked();
});
test('result: an overseas job offer puts the government helpline in "What to do now"', async ({ page }) => {
  await check(page, 'দুবাই ভিজিট ভিসায় গিয়ে কাজ করবেন, পরে ওয়ার্ক পারমিট করে দেব। খরচ ৩ লাখ টাকা');
  await expect(page.locator('#s-result .s-actions')).toContainText('16135');
});
test('result: a message that is not about going abroad gets no card', async ({ page }) => {
  await check(page, 'Your VISA card ending 4411 was charged 500 taka at a shop in Dhaka'); await page.waitForTimeout(600);
  await expect(page.locator('[data-visa-card]')).toHaveCount(0);
});
test('Bangla: the check and the card have no English sentences, and nothing overflows on a small phone', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.click('[data-lang-set="bn"]');
  await page.click('[data-visa-open="home"]');
  const sentences = sel => page.evaluate(s => [...document.querySelectorAll(`${s} p, ${s} h2, ${s} h3, ${s} h4, ${s} label, ${s} li, ${s} legend, ${s} button`)].map(e => e.textContent.trim()).filter(t => t && !/[\u0980-\u09FF]/.test(t)), sel);
  for (const k of ['job', 'study', 'visa']) for (const p of ['US', 'CA', 'RU']) {
    await page.check(`dialog.s-visa input[value="${k}"]`); await page.selectOption('#s-visa-place', p);
    expect(await sentences('dialog.s-visa')).toEqual([]);
  }
  expect(await page.evaluate(() => { const d = document.querySelector('dialog.s-visa'); return d.scrollWidth - d.clientWidth; })).toBeLessThanOrEqual(0);
  await page.click('[data-visa-close]');
  await check(page, 'কানাডা ওয়ার্ক পারমিট, ভিসা ১০০% গ্যারান্টি, LMIA খরচ ৮ লাখ টাকা');
  expect(await sentences('[data-visa-card]')).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
});
