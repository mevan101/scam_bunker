// "Where to report" in Simple mode (report-local.js): the country's routes follow the page language. Invented messages only.
const { test, expect, openApp } = require('./fixtures');

test.use({ timezoneId: 'Asia/Dhaka' });
test.beforeEach(async ({ page }) => { await openApp(page, { mode: 'simple' }); });

const MSG_BN = 'প্রিয় গ্রাহক, আপনার বিকাশ অ্যাকাউন্ট আজ বন্ধ হয়ে যাবে। এখনই আপনার OTP কোডটি আমাদের এজেন্টকে দিন। পিন নম্বরটিও পাঠান।';

test('Bangladesh routes, their links and the "Reporting in" line read in Bangla on a Bangla page', async ({ page }) => {
  await page.click('[data-lang-set="bn"]');
  await page.fill('#s-text', MSG_BN);
  await page.click('#s-go');
  const sec = page.locator('#s-result [aria-labelledby="s-do-h"]');
  await expect(sec.locator('[data-rr]')).toContainText('রিপোর্ট করার দেশ: বাংলাদেশ');
  await expect(sec.locator('[data-rr-change]')).toHaveText('বদলান');
  await expect(sec.locator('.s-actions')).toContainText('16247');
  await expect(sec.locator('.s-actions a', { hasText: 'bKash-এর অফিসিয়াল সাইট' })).toHaveAttribute('href', /^https:\/\/www\.bkash\.com\//);
  await expect(sec.locator('.s-actions')).not.toContainText('official site');
  await page.click('[data-lang-set="en"]');
  await expect(sec.locator('[data-rr]')).toContainText('Reporting in: Bangladesh');
  await expect(sec.locator('.s-actions')).toContainText('call the bKash helpline on 16247');
});
