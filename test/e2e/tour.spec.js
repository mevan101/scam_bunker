// The first-visit tour must never sit on top of an answer the visitor just asked for. Invented messages only.
const { test, expect, openApp } = require('./fixtures');

test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'simple' }); });

test('checking an example during the tour jumps to the step that explains the answer', async ({ page }) => {
  await page.click('#btn-tour');
  const card = page.locator('.tour');
  await expect(card.locator('#tour-h')).toBeVisible();
  await page.click('[data-sample="job"]:visible');
  await expect(page.locator('#s-result')).toBeVisible();
  await expect(card.locator('#tour-h')).toHaveText(/answer/i);
  await expect(page.locator('.tour-target').first()).toBeVisible();
});

test('a phone-sized tour card leaves the verdict uncovered', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.click('#btn-tour');
  await page.click('[data-sample="job"]:visible');
  await expect(page.locator('.tour #tour-h')).toHaveText(/answer/i);
  await page.waitForTimeout(800); // smooth scroll
  const v = await page.locator('#s-result [data-tour=verdict]').boundingBox(), c = await page.locator('.tour').boundingBox();
  expect(v.y + 60 <= c.y, `verdict top at ${v.y}, card top at ${c.y}`).toBe(true);
});
