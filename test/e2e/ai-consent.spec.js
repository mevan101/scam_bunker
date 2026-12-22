// Case content reaches a remote AI provider only through the handoff's consent dialog and redaction (public/handoff.js),
// and screenshot / QR pixels never reach any agent, on every check of the same image. Server mode only (no AI in static).
const path = require('path');
const { test, expect, setMode, gpsJpeg, INVENTED_PHOTO, runImage } = require('./fixtures');
const { qrPng } = require(path.resolve(__dirname, '../fixtures/qr-encode.js'));

const QR = { name: 'invented-qr.png', mimeType: 'image/png', buffer: qrPng('https://paypa1-parking.top/pay?zone=42', 6) };
const CAPTION = 'Parking notice: scan the QR code to pay your fee. Questions? Call +44 7700 900123 or write to jo.invented@example.com';

// An AI provider on the local app: local (Ollama on this computer) or remote (a cloud API key), with every AI route faked.
async function openWithAi(page, { local, lead }) {
  const sent = [];
  await page.route('https://cdn.jsdelivr.net/**', r => r.continue());
  await page.route('**/api/status', async r => { const j = await (await r.fetch()).json(); await r.fulfill({ json: { ...j, ai: true, local, provider: local ? 'Ollama (test)' : 'Test Cloud', agentModel: 'test' } }); });
  await page.route(/\/api\/(agent|lead|ai\/classify|ai\/generate)$/, async r => {
    const q = r.request(), p = new URL(q.url()).pathname; sent.push({ path: p, body: q.postData() || '' });
    const json = p === '/api/ai/classify' ? { scam: 0.5, label: 'unclear' } : p === '/api/ai/generate' ? { text: 'No clear verdict.' } : p === '/api/lead' && lead ? { verdict: lead } : { report: 'Nothing to add.' };
    await r.fulfill({ json });
  });
  await page.goto('./');
  await page.waitForFunction(() => window.ScamBunker && window.ScamBunker.server().ai && document.querySelector('#pill-local.on'));
  return sent;
}
async function simpleCheck(page, text = '') {
  await setMode(page, 'simple');
  await page.setInputFiles('#s-fileinput', QR);
  if (text) await page.fill('#s-text', text);
  await page.click('#s-go');
  await expect(page.locator('#s-result:not([hidden]) .s-reasons')).toBeVisible({ timeout: 60_000 });
  await expect(page.locator('#im-found')).toContainText('paypa1-parking.top');
}

test.beforeEach(({}, info) => { test.skip(info.project.name === 'static', 'static mode has no local app AI'); });

test('reopening a QR image check in Investigator never sends its pixels to the agents', async ({ page }) => {
  const sent = await openWithAi(page, { local: true });
  await simpleCheck(page);
  // Open the full report and investigate the same attachment again: the Simple reading is already used up.
  // Before consenting, nothing is sent to the local server AI provider.
  await page.click('[data-open-full]');
  await page.click('#go');
  await expect(page.locator('#report')).toBeVisible();
  expect(sent.filter(x => x.path === '/api/agent').length, 'server AI stays off until consented').toBe(0);
  // Consent via the agent team dialog; once consented, agents run but never receive QR pixels or decoded link.
  await sendTeam(page);
  await expect.poll(() => sent.filter(x => x.path === '/api/agent').length, { timeout: 30_000 }).toBeGreaterThan(0);
  await expect.poll(() => sent.some(x => x.path === '/api/lead'), { timeout: 30_000 }).toBe(true);
  for (const x of sent) {
    expect(x.body, `${x.path} must not carry the image`).not.toMatch(/data:image|imageData"\s*:\s*"/);
    expect(x.body, `${x.path} must not carry the QR link`).not.toContain('paypa1-parking');
  }
});

test('a remote AI provider gets the case only after consent, with contacts removed', async ({ page }) => {
  const sent = await openWithAi(page, { local: false });
  await simpleCheck(page, CAPTION);
  await page.click('[data-open-full]');
  await page.click('#go');
  await expect(page.locator('#report')).toBeVisible();
  await page.waitForTimeout(1500);
  expect(sent.filter(x => /agent|lead|generate/.test(x.path)), 'no automatic agent team on a remote provider').toEqual([]);
  // Automatic text checks that do reach it have the contacts removed.
  for (const x of sent) expect(x.body).not.toMatch(/7700 900123|jo\.invented@example\.com/);

  const team = page.locator('#report [data-ai-team]');
  const dlg = page.locator('#dlg-handoff');
  await team.click();
  await expect(dlg).toBeVisible();
  await expect(dlg.locator('#handoff-h')).toHaveText('Send this case to Local app (Test Cloud)?');
  await expect(dlg.locator('#handoff-redact')).toBeChecked();
  await dlg.locator('[data-handoff-cancel]').click();
  await expect(dlg).toBeHidden();
  await page.waitForTimeout(500);
  expect(sent.filter(x => /agent|lead|generate/.test(x.path)), 'nothing is sent when the person cancels').toEqual([]);

  await team.click();
  await expect(dlg).toBeVisible();
  await expect(dlg.locator('#handoff-preview')).not.toHaveValue('');
  expect(await dlg.locator('#handoff-preview').inputValue()).not.toContain('7700 900123');
  await dlg.locator('[data-handoff-send]').click();
  // The local app's own team runs: specialists, then its lead model.
  await expect.poll(() => sent.some(x => x.path === '/api/lead'), { timeout: 30_000 }).toBe(true);
  expect(sent.filter(x => x.path === '/api/agent').length).toBeGreaterThan(1);
  // It gets the app's full case file (the same one the automatic local team gets), not a text-only prompt.
  for (const x of sent.filter(x => /agent|lead/.test(x.path))) expect(Object.keys(JSON.parse(x.body).case)).toEqual(expect.arrayContaining(['persona', 'heuristics', 'page', 'video', 'forensics']));
  await expect(team).toBeEnabled({ timeout: 30_000 });
  for (const x of sent) {
    expect(x.body, `${x.path} must have the contacts removed`).not.toMatch(/7700 900123|jo\.invented@example\.com/);
    expect(x.body, `${x.path} must not carry the image or the QR link`).not.toMatch(/data:image|paypa1-parking/);
  }
});

async function sendTeam(page) {
  await page.locator('#report [data-ai-team]').click();
  const dlg = page.locator('#dlg-handoff');
  await expect(dlg).toBeVisible();
  await dlg.locator('[data-handoff-send]').click();
  await expect(dlg).toBeHidden();
}
async function reopenFirstSaved(page) {
  await page.click('#btn-history');
  await page.locator('#history-list .hist').first().click();
  await expect(page.locator('#report')).toBeVisible();
}

test('a reopened saved photo still gives the image agent its forensic evidence', async ({ page }) => {
  const sent = await openWithAi(page, { local: false });
  await setMode(page, 'investigator');
  await runImage(page, { name: 'invented-photo.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, INVENTED_PHOTO) });
  await page.reload();
  await page.waitForFunction(() => window.ScamBunker && window.ScamBunker.server().ai);
  await reopenFirstSaved(page);
  await sendTeam(page);
  await expect.poll(() => sent.some(x => x.path === '/api/lead'), { timeout: 30_000 }).toBe(true);
  const img = sent.find(x => x.path === '/api/agent' && JSON.parse(x.body).agent === 'forensics');
  expect(img, 'the image agent runs on the saved photo').toBeTruthy();
  expect(JSON.parse(img.body).case.forensics, 'with the saved forensic summary').toEqual(expect.objectContaining({ exif: expect.anything() }));
});

test('a lead reply is stored and shown as plain data, never as HTML', async ({ page }) => {
  const evil = '<img src=x onerror="window.__pwned=1">';
  await openWithAi(page, { local: false, lead: { verdict: 'Scam', risk: evil, headline: evil, deduction: evil, observations: [{ fact: evil, inference: evil }] } });
  await setMode(page, 'investigator');
  await page.fill('#text', CAPTION);
  await page.click('#go');
  await expect(page.locator('#report')).toBeVisible();
  await sendTeam(page);
  await expect(page.locator('#v-title')).toHaveText('Scam', { timeout: 30_000 });
  const saved = await page.evaluate(() => JSON.parse(localStorage.getItem('scambunker.cases'))[0]);
  expect(typeof saved.risk, 'risk is saved as a number').toBe('number');
  await reopenFirstSaved(page);
  await page.click('#btn-history');
  await expect(page.locator('#history-list .hist').first()).toContainText(`Scam · ${saved.risk}`);
  await expect(page.locator('#history-list img, #panel-deduction img, #verdict img')).toHaveCount(0);
  expect(await page.evaluate(() => window.__pwned)).toBeUndefined();
});
