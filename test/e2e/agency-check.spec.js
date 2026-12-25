// "Check an agency" and licence numbers in messages. The list is replaced by an invented one.
const { test, expect, openApp } = require('./fixtures');
const LIST = `window.ScamBunkerAgencyList = { date: '${new Date().toISOString().slice(0, 10)}', rows: '9001AEXAMPLE BLUEBIRD OVERSEAS LTD.\\n9002SM/S. Placeholder Trade International\\n9003AAl Specimen Overseas\\n9004EAl-Specimen Overseas' };`;
// The web version's offline worker would answer with the real list, past the invented one.
test.use({ serviceWorkers: 'block' });
let asked;
test.beforeEach(async ({ page }) => {
  asked = 0; await page.route('**/shared/agency-list.js', r => { asked++; return r.fulfill({ contentType: 'text/javascript', body: LIST }); });
  await openApp(page, { mode: 'simple' });
});
const look = async (page, q) => { await page.fill('#s-agency-q', q); await page.keyboard.press('Enter'); };
test('look up a number and a name; the list loads only when needed; focus comes back', async ({ page }) => {
  const btn = page.locator('[data-agency-open="home"]'), out = page.locator('[data-agency-out]'); expect(asked).toBe(0); await btn.click();
  await expect(page.locator('#s-agency-h')).toBeFocused();
  await look(page, 'RL-9001'); await expect(out).toContainText('EXAMPLE BLUEBIRD OVERSEAS LTD.'); await expect(out).toContainText('Active on'); expect(asked).toBe(1);
  await look(page, '8888'); await expect(out).toContainText('8888 is not on the government list'); await look(page, 'al specimen'); await expect(out).toContainText('Compare the licence number'); await expect(out).toContainText('Licence expired');
  await look(page, 'Placeholdar'); await expect(out).toContainText('Similar names'); await look(page, 'a'); await expect(out).toContainText('at least three letters');
  await look(page, '<img src=x onerror=alert(1)>9'); await expect(out.locator('img')).toHaveCount(0);
  for (const [k, t] of [['travel', 'civil aviation ministry'], ['study', 'Write to the university'], ['visa', 'No one can sell']]) { await page.check(`[name="s-agency-kind"][value="${k}"]`); await expect(page.locator('[data-agency-part]')).toContainText(t); }
  await page.keyboard.press('Escape'); await expect(btn).toBeFocused();
});
test('a message that uses another agency’s licence number', async ({ page }) => {
  await page.fill('#s-text', 'Redkite Travels, RL-9001. Work visa for Qatar, salary 1500 riyal. Call today.'); await page.click('#s-go');
  await expect(page.locator('#s-result .s-reasons')).toContainText('RL-9001 belongs to EXAMPLE BLUEBIRD OVERSEAS LTD.'); await expect(page.locator('#s-result')).toContainText('not enough to call it a scam');
  await page.locator('[data-agency-card] [data-agency-open]').click(); await expect(page.locator('[data-agency-out]')).toContainText('EXAMPLE BLUEBIRD');
});
test('a matching name is not called proof, and does not change the answer; Bangla works', async ({ page }) => {
  await page.fill('#s-text', 'Example Bluebird Overseas Ltd, RL-9001. We are hiring nurses for Qatar.'); await page.click('#s-go');
  await expect(page.locator('[data-agency-card]')).toContainText('Anyone can copy a licence number'); await expect(page.locator('#s-result .s-reasons')).not.toContainText('RL-9001');
  await page.click('[data-lang-set="bn"]'); await expect(page.locator('[data-agency-card]')).toContainText('যে কেউ নকল করতে পারে');
});
test('if the list does not load, the dialog says so', async ({ page }) => {
  await page.unroute('**/shared/agency-list.js'); await page.route('**/shared/agency-list.js', r => r.abort()); await page.click('[data-agency-open="home"]'); await look(page, '9001'); await expect(page.locator('[data-agency-out]')).toContainText('did not load');
});
test('the going-abroad page: linked from home, both languages, fits a phone, opens the agency check', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 }); await page.click('.s-learn'); await expect(page.locator('h1')).toContainText('Learn the tricks first'); await expect(page.locator('h3')).toHaveCount(6);
  await page.click('[data-lang-set="bn"]'); await expect(page.locator('h1')).toContainText('ফাঁদগুলো চিনুন'); expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
  await page.locator('a[href="./#agency"]').click(); await expect(page.locator('dialog.s-agency')).toBeVisible(); await expect(page.locator('#s-agency-h')).toHaveText('এজেন্সি যাচাই করুন');
});
