// The highlighted message: every mark must sit on the words its reason is about. Invented messages only.
const { test, expect, openApp } = require('./fixtures');

test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'simple' }); });

// Text of each mark without its number badge, plus the numbers it carries.
async function marks(page) {
  return page.$$eval('#s-result .s-ev-text .s-mark', els => els.map(m => {
    const ns = m.querySelector('.s-mark-ns');
    const prev = m.previousSibling, before = prev && prev.nodeType === 3 ? prev.textContent.slice(-1) : '';
    return { nums: [...m.querySelectorAll('.s-mark-n')].map(n => Number(n.textContent)), text: m.textContent.slice(ns ? ns.textContent.length : 0), before };
  }));
}

async function check(page, text) {
  await page.fill('#s-text', text);
  await page.click('#s-go');
  await expect(page.locator('#s-result .s-ev-text .s-mark').first()).toBeVisible();
  return marks(page);
}

test('a fee is marked where the fee is, not inside an earlier "feedback"', async ({ page }) => {
  const m = await check(page, 'Congratulations, you have been selected for the data entry job. Please send your training feedback form and pay the training fee of 1500 Tk today.');
  expect(m.some(x => x.text === 'training fee'), JSON.stringify(m)).toBe(true);
  expect(m.some(x => /feedback/.test(x.text) && /^training fee/.test(x.text)), JSON.stringify(m)).toBe(false);
});

test('a quote is still found when the message has extra spaces in it', async ({ page }) => {
  const m = await check(page, 'Dear user, please  verify   your identity now or your account will be suspended within 24 hours.');
  expect(m.some(x => /^verify\s+your identity/.test(x.text)), JSON.stringify(m)).toBe(true);
});

test('letters that grow when lowercased do not shift later marks', async ({ page }) => {
  const m = await check(page, 'İİİ office notice: you are selected for the job, pay the training fee 2000 Tk to start.');
  expect(m.some(x => /training fee/.test(x.text)), JSON.stringify(m)).toBe(true);
  for (const x of m) expect(x.before, `a mark starts mid-word: ${JSON.stringify(x)}`).not.toMatch(/[\p{L}\p{N}]/u);
});

test('overlapping quotes keep every reason number', async ({ page }) => {
  const m = await check(page, 'İİİ office notice: you are selected for the job, pay the training fee 2000 Tk to start.');
  const quoted = await page.$$eval('#s-result .s-reasons li', lis => lis.map((li, i) => li.querySelector('q') ? i + 1 : 0).filter(Boolean));
  const shown = new Set(m.flatMap(x => x.nums));
  for (const n of quoted) expect(shown.has(n), `reason ${n} has no number in the message (${JSON.stringify(m)})`).toBe(true);
});
