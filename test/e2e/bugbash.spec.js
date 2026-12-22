// Investigator-side bug-bash regressions (#30, #34, #35, #36). Invented data only.
const { test, expect, openApp, runSample, runText } = require('./fixtures');
const fs = require('fs');

test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'investigator' }); });

test('Next moves does not suggest a domain-age check of a big platform (#34)', async ({ page }) => {
  await runSample(page, 'crypto');
  await page.click('#tab-next');
  await expect(page.locator('#panel-next')).toBeVisible();
  await expect(page.locator('#panel-next')).not.toContainText('domain age of instagram.com');
});

test('the exported case report has no stray "0" line (#30)', async ({ page }) => {
  await runText(page, 'Congratulations! You won a $1000 gift card. Pay $5 shipping at http://gift-claim.top');
  const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#btn-export')]);
  const html = fs.readFileSync(await dl.path(), 'utf8');
  expect(html).not.toMatch(/\n0\n/);
});

test('profile help text is generic (#35) and the shortcut hint fits the platform (#36)', async ({ page }) => {
  await expect(page.locator('#dlg-persona')).not.toContainText(/Sherlock Holmes bot|Qbot/);
  const isMac = await page.evaluate(() => /Mac|iPhone|iPad/i.test(navigator.platform));
  await expect(page.locator('#go-kbd')).toHaveText(isMac ? '⌘ ↵' : 'Ctrl ↵');
});
