// Simple mode in Bangla has no English left in it: the result, the "already paid" panel and the feedback row.
const { test, expect, openApp } = require('./fixtures');

// Visible text with no Bengali script, except what is not ours to translate: the person's own message, names and links.
const NAMES = /^(Rumor Scanner|Dismislab|FactWatch|BOOM Bangladesh|Jachai|AFP Bangla|phishing-scam-detector-base|\(Apache-2\.0\)\.|Scam Bunker)$/;
const english = (page, root) => page.evaluate(([sel, names]) => {
  const out = [], el = document.querySelector(sel), w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT), skip = new RegExp(names); let n;
  while ((n = w.nextNode())) {
    const e = n.parentElement, s = n.textContent.replace(/\s+/g, ' ').trim();
    if (!s || /[\u0980-\u09FF]/.test(s) || !/[A-Za-z]{2,}/.test(s) || skip.test(s)) continue;
    if (e.closest('script,style,textarea,select,mark,q,.s-ev-text,.s-quote') || !e.checkVisibility()) continue;
    if (e.closest('.s-reasons b')) continue; // a reason's quote of the message
    out.push(s);
  }
  return out;
}, [root, NAMES.source]);

const MESSAGES = {
  pin: 'আপনার বিকাশ অ্যাকাউন্ট আজ বন্ধ হয়ে যাবে। চালু রাখতে আপনার ওটিপি বলুন 01700000000',
  job: 'Ghore boshe protidin 1500 taka income, registration fee 500 taka bkash e pathan',
  parcel: 'Your parcel is held. Pay 1.99 fee https://dhl-pay.top/x',
  link: 'https://cuenta-cliente.web.app/',
  cleanLink: 'https://www.example.org/',
  ordinary: 'কাল বিকেলে ক্লাসের পর লাইব্রেরিতে দেখা হবে, নীল খাতাটা এনো',
};
test.use({ timezoneId: 'Asia/Dhaka' }); // the person this matters most to
test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'simple' }); await page.click('[data-lang-set="bn"]'); });

for (const [name, text] of Object.entries(MESSAGES)) test(`result and feedback read in Bangla: ${name}`, async ({ page }) => {
  await page.fill('#s-text', text);
  await page.click('#s-go');
  await expect(page.locator('#s-result .s-reasons')).toBeVisible();
  await expect(page.locator('#s-result [data-fb-root]')).toBeVisible();
  await page.waitForTimeout(1200); // late modules add their reasons
  expect(await english(page, '#simple')).toEqual([]);
  await page.click('#s-result [data-fb="safe"]');
  expect(await english(page, '#s-result')).toEqual([]);
});

test('"Already paid?" reads in Bangla for every kind of payment, and follows a language change', async ({ page }) => {
  await page.locator('.s-paid-home [data-paid-open]').click();
  const dlg = page.locator('dialog.s-paid');
  for (const r of await dlg.locator('input[type=radio]').all()) { await r.check(); expect(await english(page, 'dialog.s-paid')).toEqual([]); }
  await dlg.locator('input[value="mobile-money"]').check();
  await expect(dlg.locator('.s-paid-steps')).toContainText('bKash 16247');
  await dlg.locator('[data-paid-close]').click();
  await page.click('[data-lang-set="en"]');
  await expect(page.locator('.s-paid-home [data-paid-open]')).toHaveText('Already paid or shared a code?');
});

test('the home privacy line is honest once an online AI is turned on, in both languages', async ({ page }) => {
  const line = page.locator('#simple .s-privacy').first(), status = page.locator('#s-ai-status');
  await expect(status).toBeHidden();
  await expect(line).toContainText('বিনামূল্যে'); // the Bangla file loads a moment after the click
  const before = await line.innerText();
  await page.evaluate(() => {
    ScamBunker.ai.register({ id: 'test-cloud', label: 'Test Cloud', kind: 'cloud', capabilities: ['classify'], available: async () => true, classify: async () => ({ scam: 0 }) });
    document.dispatchEvent(new CustomEvent('sb:ai-change'));
  });
  await expect(line).toContainText('Test Cloud'); await expect(line).toContainText('চালু করেছেন');
  await expect(status).toBeVisible();
  await page.click('[data-lang-set="en"]');
  await expect(line).toContainText('leaves your device to Test Cloud');
  await page.click('[data-lang-set="bn"]');
  await page.evaluate(() => { ScamBunker.ai.unregister('test-cloud'); document.dispatchEvent(new CustomEvent('sb:ai-change')); });
  await expect(line).toHaveText(before);
});
