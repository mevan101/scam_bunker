// Investigator-mode QA regressions (invented data only). Each test names the QA item it covers.
const { test, expect, gpsJpeg, openApp, completeCase, runText, runImage, setMode } = require('./fixtures');

const OLD_PHOTO = { make: 'InventedCam', model: 'IC-2', dateTimeOriginal: '2019:07:21 10:15:00', lat: 12.5, lon: -30.25, gpsDate: '2019:07:21' };
const CALM = /no strong red flags|didn.t find known scam patterns|no action is needed/i;

async function simpleRun(page, text, file) {
  await openApp(page, { mode: 'simple' });
  if (file) await page.setInputFiles('#s-fileinput', file);
  await page.fill('#s-text', text);
  await completeCase(page, () => page.click('#s-go'));
  await page.waitForTimeout(800); // module reasons (timeline, provenance) land just after completion
  return page.evaluate(() => { const c = window.ScamBunker.current, v = c.final || c.local; return { verdict: v.verdict, risk: v.risk, card: document.querySelector('.s-verdict').innerText }; });
}
async function investigatorRun(page, text, file) {
  await openApp(page, { mode: 'investigator' });
  if (file) await runImage(page, file, text); else await runText(page, text);
  await page.waitForTimeout(800);
  return page.evaluate(() => { const c = window.ScamBunker.current, v = c.final || c.local; return { verdict: v.verdict, risk: v.risk, card: document.querySelector('#v-title').textContent + ' ' + document.querySelector('[data-panel=deduction]').innerText }; });
}

test.describe('I-1 one verdict for both modes', () => {
  const CASES = [
    ['sender check', 'Your bKash account is blocked. Send your PIN to 01999000000 to unblock it.'],
    ['risky link', 'Hello, your parcel QX-77 is held. Pay the 2 USD redelivery fee at http://parcel-redeliver-fee.xyz/pay now.'],
    ['recycled photo', 'This photo shows the flood in Dhaka yesterday', true],
  ];
  for (const [name, text, photo] of CASES) {
    test(`${name}: Simple and Investigator agree and neither says no red flags`, async ({ page, browser }, info) => {
      const file = photo ? { name: 'flood.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, OLD_PHOTO) } : null;
      const inv = await investigatorRun(page, text, file);
      const p2 = await browser.newPage({ baseURL: info.project.use.baseURL });
      await p2.context().route('**/*', r => /^https?:\/\/(127\.0\.0\.1|localhost)/.test(r.request().url()) || /^(data|blob):/.test(r.request().url()) ? r.continue() : r.abort());
      await p2.addInitScript(() => { window.__sbComplete = 0; localStorage.setItem('scambunker.tour', 'done'); document.addEventListener('sb:case-complete', () => window.__sbComplete++); });
      const sim = await simpleRun(p2, text, file);
      await p2.close();
      expect(inv.verdict, 'same verdict in both modes').toBe(sim.verdict);
      expect(inv.card).not.toMatch(CALM);
      expect(sim.card).not.toMatch(CALM);
      expect(inv.risk).toBeGreaterThanOrEqual(25);
      if (photo) expect(['Misleading / manipulated', 'Suspicious', 'Scam', 'Likely scam']).toContain(inv.verdict);
    });
  }
});
