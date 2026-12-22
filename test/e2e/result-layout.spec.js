// The Simple result stays short on a phone: the answer, the steps and the reasons are in view, extras are one line each.
const { test, expect, openApp } = require('./fixtures');
const { AxeBuilder } = require('@axe-core/playwright');
const SCAM = 'Your parcel is held. Pay 1.99 fee https://dhl-pay.top/x', ORDINARY = 'See you at the library after class, bring the blue notebook please';
const check = async (page, text) => {
  await page.fill('#s-text', text); await page.click('#s-go');
  await expect(page.locator('#s-result .s-reasons')).toBeVisible();
  await page.waitForTimeout(1200); // late modules add their parts
};
const fold = (page, k) => page.locator(`#s-result details[data-fold="${k}"]`);

test.describe('phone', () => {
  test.use({ viewport: { width: 390, height: 844 } });
  test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'simple' }); });

  test('a scam result fits in about three screens and repeats nothing', async ({ page }) => {
    await check(page, SCAM);
    expect(await page.evaluate(() => document.documentElement.scrollHeight)).toBeLessThan(844 * 3.1);
    await expect(page.locator('[data-paid-open]:visible')).toHaveCount(1);
    await expect(page.locator('#s-result .s-ev-text')).toHaveCount(1);
    // A quote that is marked in the message is not printed again, but a screen reader still gets it.
    for (const q of await page.locator('#s-result .s-reasons q').all()) await expect(q).toHaveClass(/sr-only/);
    // The question about the result comes after the reasons.
    expect(await page.evaluate(() => !!(document.querySelector('.s-reasons').compareDocumentPosition(document.querySelector('#s-result [data-fb-root]')) & Node.DOCUMENT_POSITION_FOLLOWING))).toBe(true);
  });

  test('folded parts open with the keyboard, hold the website check, and stay open when the result is drawn again', async ({ page }) => {
    await check(page, SCAM);
    for (const k of ['self', 'more']) {
      expect(await fold(page, k).evaluate(d => d.open), k).toBe(false);
      await fold(page, k).locator('summary').focus(); await page.keyboard.press('Enter');
      expect(await fold(page, k).evaluate(d => d.open), k).toBe(true);
    }
    await expect(fold(page, 'self').locator('[data-os-age]')).toBeVisible();
    await expect(fold(page, 'more').locator('[data-open-full]')).toBeVisible();
    await page.evaluate(() => ScamBunker.addReasons(ScamBunker.current, [{ text: 'A late reason', weight: 'weak' }]));
    await expect(page.locator('#s-result .s-reasons')).toContainText('A late reason');
    for (const k of ['self', 'more']) expect(await fold(page, k).evaluate(d => d.open), `${k} after a re-render`).toBe(true);
    // A new check starts folded again.
    await check(page, SCAM + '2');
    expect(await fold(page, 'more').evaluate(d => d.open)).toBe(false);
  });

  test('an ordinary message keeps its checks open, and everything passes axe', async ({ page }) => {
    await check(page, ORDINARY);
    if (await fold(page, 'self').count()) expect(await fold(page, 'self').evaluate(d => d.open)).toBe(true);
    await check(page, SCAM);
    for (const theme of ['light', 'dark']) {
      await page.evaluate(t => document.documentElement.setAttribute('data-theme', t), theme); await page.waitForTimeout(250);
      const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(violations.map(v => `${theme}: ${v.id} ${v.nodes.slice(0, 2).map(n => n.target.join(' ')).join(', ')}`)).toEqual([]);
    }
  });
});

test('a wide screen has room, so nothing starts folded', async ({ page }) => {
  await openApp(page, { mode: 'simple' }); await check(page, SCAM);
  for (const k of ['self', 'more']) expect(await fold(page, k).evaluate(d => d.open), k).toBe(true);
});

test('a clean link on its own says we only saw the address, not that the risk is low', async ({ page }) => {
  await openApp(page, { mode: 'simple' }); await check(page, 'https://www.example.org/');
  await expect(page.locator('#s-verdict-h')).toHaveText('We can’t tell from the address alone');
  await expect(page.locator('.s-risk-word')).toHaveText('Not known');
  await expect(page.locator('#s-result .s-reasons li.w-ok')).toHaveCount(0);
  await expect(fold(page, 'self').locator('.s-tool').first()).toBeVisible();
});
