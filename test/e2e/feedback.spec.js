// "Was this right?" (public/feedback.js) in both modes, server and static: one-tap answers stored on this
// device only, the "safe" down-weight with its note and undo, the export preview, the investigator log, and axe.
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect, openApp, runSample } = require('./fixtures');
const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const axe = async (page, where) => {
  // Buttons fade their colours (.12s); measure contrast only once the theme change has finished animating.
  // A message fading out at the bottom has low contrast for a moment; so wait until it has gone.
  await expect(page.locator('#toast')).not.toHaveClass(/show/);
  await page.waitForFunction(() => document.getAnimations().every(a => a.playState !== 'running'));
  const { violations } = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  expect(violations.map(v => `${where}: ${v.id} (${v.impact}) ${v.help}\n  ${v.nodes.slice(0, 5).map(n => n.target.join(' ')).join('\n  ')}`)).toEqual([]);
};
const bothThemes = async (page, where) => {
  for (const theme of ['light', 'dark']) { await page.evaluate(t => document.documentElement.setAttribute('data-theme', t), theme); await axe(page, `${where} (${theme})`); }
};
const feedback = page => page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.feedback') || '[]'));

test('Simple: one tap, stored locally without the message, export preview, then the same message is lowered with a note', async ({ page }) => {
  const sent = []; page.on('request', r => { if (r.method() !== 'GET') sent.push(r.url()); });
  await openApp(page, { mode: 'simple' });
  await runSample(page, 'phish');
  const box = page.locator('#s-result .fb-simple');
  await expect(box.getByRole('heading', { name: 'Was this right?' })).toBeVisible();
  await expect(box.getByRole('button')).toHaveText(['Yes', 'No, it was a scam', 'No, it was safe']);
  const before = await page.evaluate(() => window.ScamBunker.current.local.verdict);
  const url = page.url();

  await box.getByRole('button', { name: 'No, it was safe' }).click();
  await expect(page).toHaveURL(url);
  await expect(box.getByRole('button', { name: 'No, it was safe' })).toHaveAttribute('aria-pressed', 'true');
  await expect(box.getByRole('button', { name: 'No, it was safe' })).toBeFocused();
  await expect(box.getByRole('status')).toContainText('on this device only');
  const [e] = await feedback(page);
  expect(e).toMatchObject({ answer: 'safe', verdict: before });
  expect(e.ruleIds.length).toBeGreaterThan(0);
  expect(JSON.stringify(e)).not.toMatch(/chase|secure-verify|CHASE|sign-in/i);
  await bothThemes(page, 'simple result with feedback');

  await box.getByRole('button', { name: 'Help improve Scam Bunker' }).click();
  const dlg = page.getByRole('dialog', { name: 'Help improve Scam Bunker' });
  await expect(dlg).toBeVisible();
  await expect(dlg.getByLabel('Message text, with personal details replaced. Check it, and delete anything personal we missed.')).toBeFocused();
  const json = JSON.parse(await dlg.getByLabel('Exactly what the file will contain').inputValue());
  expect(json).toMatchObject({ format: 'scam-bunker-feedback/1', answer: 'safe', truth: 'safe', verdict: before });
  expect(json.url).not.toContain('?');
  await dlg.getByLabel(/^Message text/).fill('My own words: they asked me to ring 07700 900417.');
  await expect(dlg.getByLabel('Exactly what the file will contain')).toHaveValue(/ring \[PHONE\]/);
  const issue = await dlg.getByRole('link', { name: /Open the GitHub form/ }).getAttribute('href');
  expect(issue).toMatch(/^https:\/\/github\.com\/mevan101\/scam_bunker\/issues\/new\?template=feedback-case\.yml/);
  expect(decodeURIComponent(issue)).not.toMatch(/chase|secure-verify|07700|http:/i);
  const dl = page.waitForEvent('download');
  await dlg.getByRole('button', { name: 'Save the file' }).click();
  expect((await dl).suggestedFilename()).toMatch(/^scam-bunker-feedback-\d{4}-\d{2}-\d{2}\.json$/);
  await bothThemes(page, 'export dialog');
  await page.keyboard.press('Escape');
  await expect(dlg).toBeHidden();
  await expect(box.getByRole('button', { name: 'Help improve Scam Bunker' })).toBeFocused();

  // Same message again: lowered one step, with a visible note and an undo.
  await runSample(page, 'phish');
  const after = await page.evaluate(() => window.ScamBunker.current.local.verdict);
  expect(after).not.toBe(before);
  const note = page.locator('#s-result .fb-adjust');
  await expect(note).toContainText('Lowered one step by your earlier answer');
  await expect(note).toContainText(`instead of “${before}”`);
  await bothThemes(page, 'lowered result');
  const saved = () => page.evaluate(id => JSON.parse(localStorage.getItem('scambunker.cases')).find(x => x.id === id), lowered);
  const lowered = await page.evaluate(() => window.ScamBunker.current.id);
  await expect.poll(saved).toMatchObject({ verdict: after, feedbackAdjust: { to: after } });
  await note.getByRole('button', { name: 'Undo' }).click();
  await expect(page.locator('#s-result .fb-adjust')).toHaveCount(0);
  expect(await page.evaluate(() => window.ScamBunker.current.local.verdict)).toBe(before);
  await expect.poll(async () => { const r = await saved(); return [r.verdict, 'feedbackAdjust' in r]; }).toEqual([before, false]);
  expect(sent.filter(u => /feedback|github/i.test(u)), 'nothing is sent').toEqual([]);
});

test('Simple: an unrelated message is not lowered by a "safe" answer', async ({ page }) => {
  await openApp(page, { mode: 'simple' });
  await runSample(page, 'phish');
  await page.locator('#s-result .fb-simple').getByRole('button', { name: 'No, it was safe' }).click();
  await runSample(page, 'job');
  await expect(page.locator('#s-result .fb-simple')).toBeVisible();
  await expect(page.locator('.fb-adjust')).toHaveCount(0);
  await expect(page.locator('#s-result .fb-simple [aria-pressed="true"]')).toHaveCount(0);
});

test('Investigator: answer under the verdict, past feedback with per-rule counts, and export all', async ({ page }) => {
  await openApp(page, { mode: 'investigator' });
  await runSample(page, 'phish');
  const box = page.locator('#fb-inv');
  await expect(box.getByRole('heading', { name: 'Was this right?' })).toBeVisible();
  await box.getByRole('button', { name: 'No, it was a scam' }).click();
  await expect(box.getByRole('button', { name: 'No, it was a scam' })).toHaveAttribute('aria-pressed', 'true');
  await runSample(page, 'viral');
  await box.getByRole('button', { name: 'Yes' }).click();
  await bothThemes(page, 'investigator report');

  await page.click('#btn-history');
  const log = page.locator('#fb-log');
  await expect(log).toContainText('“Was this right?” answers');
  await expect(log.locator('table').filter({ hasText: 'Latest answers' }).locator('tbody tr')).toHaveCount(2);
  await bothThemes(page, 'case files with feedback');
  await log.getByRole('button', { name: 'Export all feedback' }).click();
  const dlg = page.getByRole('dialog', { name: 'Export all feedback' });
  await expect(dlg).toBeVisible();
  const json = JSON.parse(await dlg.getByLabel('Exactly what the file will contain').inputValue());
  expect(json).toMatchObject({ format: 'scam-bunker-feedback-log/1', counts: { right: 1, scam: 1, safe: 0 } });
  expect(json.entries.every(x => !('text' in x))).toBe(true);
  await dlg.getByLabel(/Include the message text/).check();
  const withText = JSON.parse(await dlg.getByLabel('Exactly what the file will contain').inputValue());
  expect(withText.entries.some(x => x.text)).toBe(true);
  expect(JSON.stringify(withText)).not.toContain('?ref=');
  await bothThemes(page, 'export all dialog');
  await page.keyboard.press('Escape');
  await log.getByRole('button', { name: 'Clear feedback' }).click();
  await expect(log).toContainText('No answers yet');
  expect(await feedback(page)).toEqual([]);
});

test('390px: the feedback row fits without horizontal scroll', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await openApp(page, { mode: 'simple' });
  await runSample(page, 'phish');
  await page.locator('#s-result .fb-simple').getByRole('button', { name: 'No, it was safe' }).click();
  const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(over).toBeLessThanOrEqual(0);
  await axe(page, '390px simple feedback');
});
