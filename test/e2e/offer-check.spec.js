// Offer letters and saved emails: from the home button to the card in the result. Files are invented (test/fixtures/letters).
const { test, expect, openApp } = require('./fixtures');
const path = require('path'), fs = require('fs'), dir = path.join(__dirname, '../fixtures/letters'), key = JSON.parse(fs.readFileSync(path.join(dir, 'job-email.key.json'), 'utf8'));
let asked, zone;
const eml = (...swap) => { let s = fs.readFileSync(path.join(dir, 'job-email.eml')).toString('latin1'); for (const [a, b] of swap) s = s.split(a).join(b); return { name: 'offer.eml', mimeType: 'message/rfc822', buffer: Buffer.from(s, 'latin1') }; };
test.beforeEach(async ({ page }) => {
  asked = []; zone = { TXT: { [key.name]: key.txt }, MX: { 'gmail.com': '10 mx.example.' } };
  await page.route('https://dns.google/**', r => { const u = new URL(r.request().url()), type = u.searchParams.get('type'), hit = (zone[type] || {})[u.searchParams.get('name')]; asked.push(`${type} ${u.searchParams.get('name')}`); return r.fulfill({ json: hit ? { Status: 0, Answer: [{ type: { TXT: 16, MX: 15, A: 1 }[type], data: hit }] } : { Status: 3 } }); });
  await openApp(page, { mode: 'simple' });
});
const choose = async (page, f) => { await page.click('[data-offer-open="home"]'); await page.setInputFiles('[data-offer-file]', typeof f === 'string' ? path.join(dir, f) : f); };
const card = page => page.locator('[data-offer-card]');

test('an email with a letter: the fee, the free address and the money line are shown, the passport number is not', async ({ page }) => {
  await choose(page, 'job-email.eml');
  await expect(card(page)).toHaveCount(1);
  await expect(card(page)).toContainText('northgate.hr@gmail.com'); await expect(card(page)).toContainText('14 April 2026');
  await expect(card(page).locator('.s-offer-money')).toContainText('visa processing fee of £900');
  await expect(page.locator('#s-result .s-reasons')).toContainText('may be asking you to pay');
  await expect(page.locator('#s-result')).not.toContainText('AB1234567');
  const saved = await page.evaluate(() => JSON.stringify(localStorage)); for (const w of ['AB1234567', 'rahim', 'Rahim']) expect(saved).not.toContain(w); // the To line, the greeting and the passport number
});
test('a pasted letter: personal details are made up before anything is saved, and a missed one can be removed', async ({ page }) => {
  await page.fill('#s-text', 'Offer of employment\n\nCandidate name: Selina Placeholder\nPassport No: EH0123456\nAddress: House 9, Nowhere Road, Sylhet\n\nDear Selina,\n\nWe are pleased to offer you the position of nurse with a monthly salary of 900 euro. Our driver Zubair Leftover will meet you.\n\nYours sincerely,\nHR'); await page.click('#s-go');
  await expect(card(page)).toContainText('replaced with made-up ones'); const r = page.locator('#s-result'); await expect(r).toContainText('John Doe'); await expect(r).toContainText('123 Sample Road');
  const saved = () => page.evaluate(() => JSON.stringify(localStorage)); for (const w of ['Selina', 'Placeholder', 'EH0123456', 'Nowhere Road']) { await expect(r).not.toContainText(w); expect(await saved()).not.toContain(w); }
  await expect.poll(saved).toContain('Zubair'); await page.fill('#s-offer-hide-i', 'zubair leftover'); await page.keyboard.press('Enter');
  await expect(page.locator('[data-offer-hide] [role="status"]')).toHaveText('Removed.'); await expect(page.locator('#s-offer-hide-i')).toBeFocused();
  await expect(r).not.toContainText('Zubair'); expect(await saved()).not.toContain('Zubair'); await page.waitForTimeout(1500); expect(await saved()).not.toContain('Zubair');
});
test('the signature is looked up only after the button, and only the domain is sent', async ({ page }) => {
  await choose(page, 'job-email.eml'); await expect(card(page)).toBeVisible(); expect(asked).toEqual([]);
  await page.click('[data-offer-sig]');
  await expect(page.locator('[data-offer-sig-out]')).toContainText('really came from a gmail.com account'); await expect(page.locator('[data-offer-sig]')).toBeFocused();
  expect(asked.sort()).toEqual(['MX gmail.com', 'TXT _dmarc.gmail.com', 'TXT s1._domainkey.gmail.com']);
  await expect(card(page)).toContainText('free gmail.com account, which anyone can open');
});
test('a look-alike sender is caught before any lookup', async ({ page }) => {
  await choose(page, eml(['northgate.hr@gmail.com', 'hr@northgate-marlne.example']));
  await expect(card(page)).toContainText('looks almost the same as northgate-marine.example'); await expect(card(page)).toContainText('reason to doubt the sender'); await expect(page.locator('#s-result .s-reasons')).toContainText('Look at each letter'); expect(asked).toEqual([]);
});
test('a changed email from a strict domain that cannot receive mail', async ({ page }) => {
  zone.TXT['_dmarc.northgate-marine.example'] = 'v=DMARC1; p=reject'; await choose(page, eml(['northgate.hr@gmail.com', 'hr@northgate-marine.example']));
  await expect(card(page)).toContainText('cannot confirm the sender yet'); await page.click('[data-offer-sig]');
  await expect(card(page)).toContainText('not set up to receive email'); await expect(card(page)).toContainText('tells mail services to stop email'); await expect(page.locator('#s-result .s-reasons')).toContainText('not set up to receive email');
});
test('a failed lookup says so and accuses nobody', async ({ page }) => {
  await page.route('https://dns.google/**', r => r.abort()); await choose(page, 'job-email.eml'); await page.click('[data-offer-sig]');
  await expect(page.locator('[data-offer-sig-out]')).toContainText('The lookup did not work'); await expect(card(page)).toContainText('cannot confirm the sender yet');
});
for (const [f, says] of [['signed.pdf', ['in the name of Example Registrar, Example University, issued by Example Test CA', 'has not been changed']], ['signed-self.pdf', ['made the certificate themselves']], ['signed-changed.pdf', ['changed after it was signed', 'Stop.']], ['watermark.pdf', ['SPECIMEN', 'Anyone can copy one', 'across the page']]]) test(`signature and watermark: ${f}`, async ({ page }) => {
  await choose(page, f); for (const t of says) await expect(page.locator('#s-result')).toContainText(t);
});
test('a genuine Word letter is not called a scam, and not called genuine either', async ({ page }) => {
  await choose(page, 'genuine-study.docx');
  await expect(card(page)).toContainText('That does not prove the letter is real'); await expect(card(page)).toContainText('offering me a place to study');
  await expect(page.locator('#s-result .s-verdict')).toContainText('We didn’t find known scam patterns');
});
test('a locked PDF opens; one with a password says what to do', async ({ page }) => {
  await page.setInputFiles('#s-fileinput', path.join(dir, 'locked-aes256.pdf')); await page.click('#s-go'); await expect(card(page)).toContainText('exampleton.example');
  await page.setInputFiles('#s-fileinput', path.join(dir, 'needs-password.pdf')); await page.fill('#s-text', ''); await page.click('#s-go');
  await expect(page.locator('#s-result [role="alert"]')).toContainText('needs a password');
});
test('a Bangla PDF, in Bangla', async ({ page }) => {
  await page.evaluate(() => window.ScamBunkerI18n.setLang('bn')); await choose(page, 'bangla-job.pdf');
  await expect(card(page)).toContainText('থামুন'); await expect(card(page)).toContainText('১৪ এপ্রিল'); await expect(card(page).locator('.s-offer-money')).toContainText('৮০,০০০ টাকা');
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
});
test('a pasted letter gets the card, an ordinary message does not', async ({ page }) => {
  await page.fill('#s-text', 'Appointment letter\n\nDear Rahim Example,\n\nWe are pleased to appoint you as a clerk with a monthly salary of 30,000 taka. Please bring your certificates when you join us next month. The office opens at nine.\n\nYours sincerely, HR'); await page.click('#s-go'); await expect(card(page)).toHaveCount(1);
  await page.fill('#s-text', 'Hi, are we still meeting at 5 for tea?'); await page.click('#s-go'); await expect(page.locator('#s-result .s-ev-text, #s-result .s-reasons').first()).toBeVisible(); await expect(card(page)).toHaveCount(0);
});
test('a letter that could only be read in part is not given a clean result', async ({ page }) => {
  await page.evaluate(() => { const r = window.ScamBunkerDoc.read; window.ScamBunkerDoc.read = async (...a) => Object.assign(await r(...a), { unreadable: 0.5 }); });
  await choose(page, 'genuine-study.docx');
  await expect(card(page)).toContainText('We could not read all of this letter'); await expect(card(page)).not.toContainText('That does not prove the letter is real');
});
test('a scanned letter is read from its picture', async ({ page }) => {
  const b64 = await page.evaluate(() => { const c = document.createElement('canvas'); c.width = 1240; c.height = 900; const x = c.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, 1240, 900); x.fillStyle = '#000'; x.font = '34px Arial'; ['Offer of employment', 'Dear Rahim,', 'We are pleased to offer you the position of driver.', 'Your monthly salary is 900 euro.', 'You must pay the visa fee of 400 euro to our agent.', 'Yours sincerely, Human Resources'].forEach((t, i) => x.fillText(t, 80, 120 + i * 90)); return c.toDataURL('image/jpeg', 0.92).split(',')[1]; });
  const jpg = Buffer.from(b64, 'base64'), head = Buffer.from('%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/Resources<</XObject<</I 5 0 R>>>>/Contents 4 0 R>>endobj\n4 0 obj<</Length 5>>stream\n/I Do\nendstream endobj\n' + `5 0 obj<</Subtype/Image/Width 1240/Height 900/Filter/DCTDecode/Length ${jpg.length}>>stream\n`);
  // The text reader itself is tested in intake-media.spec.js. Here it is replaced, so this checks that the right picture reaches it.
  await page.evaluate(() => { window.ScamBunkerIntakeMedia.process = async (f, o) => { window.__scan = { type: f.type, size: f.size, ocr: o.ocr }; return { ocr: { text: 'Offer of employment\nDear Rahim,\nWe are pleased to offer you the position of driver.\nYour monthly salary is 900 euro.\nYou must pay the visa fee of 400 euro to our agent.\nYours sincerely, Human Resources' } }; }; });
  await choose(page, { name: 'scan.pdf', mimeType: 'application/pdf', buffer: Buffer.concat([head, jpg, Buffer.from('\nendstream endobj\ntrailer<</Root 1 0 R>>\n')]) });
  await expect(card(page)).toContainText('Stop.'); await expect(card(page)).toContainText('scanned picture');
  expect(await page.evaluate(() => window.__scan)).toEqual({ type: 'image/jpeg', size: jpg.length, ocr: true });
});
