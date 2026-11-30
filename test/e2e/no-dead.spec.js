// "Every visible control must do something real for the person using it, or it is not shown."
// Static mode (the GitHub Pages build, no /api) only: for realistic invented cases, in Simple and Investigator
// mode, open every visible report tab and click every visible button, tab, summary and in-page link. The test
// fails if a visible area says it needs the local app or shows an empty placeholder, or if a click changes nothing
// (no new text, dialog, popup, download, confirm prompt or selected tab). The one place allowed to mention the
// local app is the single "More tools need the free local app" line at the bottom of Investigator mode.
const { test, expect, openApp, setMode, completeCase, gpsJpeg, INVENTED_PHOTO } = require('./fixtures');

const DEAD = /local app|needs the (scam bunker )?server|npm start|local only/i;
const CASES = {
  'Bangla bKash OTP scam': { text: 'প্রিয় গ্রাহক, আপনার বিকাশ অ্যাকাউন্ট সাময়িকভাবে বন্ধ করা হয়েছে। আবার চালু করতে আপনার মোবাইলে পাঠানো ৬ সংখ্যার OTP কোডটি এখনই 01999-000111 নম্বরে পাঠান। না পাঠালে ২৪ ঘণ্টার মধ্যে অ্যাকাউন্ট স্থায়ীভাবে বন্ধ হবে।' },
  'Banglish job fee': { text: 'Assalamualaikum, apni amader online job e select hoyechen. Ghore bose daily 1500-3000 taka income. Registration fee matro 500 taka bKash korun 01811-000222 number e. Aj e join korun, seat limited!' },
  'parcel fee SMS with a link': { text: 'Your parcel is held at the depot because of an unpaid delivery fee of 45 BDT. Pay within 12 hours to avoid return: https://pathao-parcel-bd.top/pay?id=88213' },
  'genuine bank OTP': { text: 'Your OTP for XYZ Bank internet banking login is 482913. It is valid for 5 minutes. Never share this code with anyone, including bank staff.' },
  'photo with EXIF and GPS': { photo: true, text: 'Is this photo from the flood last week? Share before it is deleted!' },
};

// Visible text that reads as a dead end, outside the allowed bottom line and the closed/documentation areas.
const deadText = page => page.evaluate(re => {
  const rx = new RegExp(re.source, re.flags), out = [];
  const skip = el => el.closest('#more-tools, dialog:not([open]), [hidden], #dlg-guide, .guide, noscript, script, style');
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = w.nextNode());) {
    const el = n.parentElement;
    if (!el || skip(el) || !el.checkVisibility()) continue;
    if (rx.test(n.textContent)) out.push(n.textContent.trim().slice(0, 140));
  }
  for (const el of document.querySelectorAll('.empty, .sb-local-only')) if (!skip(el) && el.checkVisibility()) out.push('placeholder: ' + el.textContent.trim().slice(0, 140));
  return [...new Set(out)];
}, { source: DEAD.source, flags: DEAD.flags });

const state = page => page.evaluate(() => [document.body.innerText, [...document.querySelectorAll('dialog[open]')].map(d => d.id).join(), document.querySelector('#tabs [aria-selected=true]')?.id, document.documentElement.dataset.mode].join('\u0001'));

// Every clickable control in `scope` that a person can see and use, as stable [selector, index] pairs.
const controls = (page, scope) => page.evaluate(scope => {
  const sel = 'button, summary, [role=tab], a[href]';
  return [...document.querySelectorAll(scope)].flatMap(root => [...root.querySelectorAll(sel)])
    .filter(el => el.checkVisibility() && !el.disabled && !el.closest('[hidden], dialog:not([open])'))
    .map(el => { el.dataset.e2eWalk = el.dataset.e2eWalk || String(Math.random()).slice(2); return { id: el.dataset.e2eWalk, label: (el.getAttribute('aria-label') || el.textContent).trim().replace(/\s+/g, ' ').slice(0, 60), href: el.tagName === 'A' && !el.getAttribute('href').startsWith('#') ? el.href : '' }; });
}, scope);

async function clickAndExpectEffect(page, ctrl, failures, clicked) {
  const el = page.locator(`[data-e2e-walk="${ctrl.id}"]`);
  if (!(await el.count()) || !(await el.isVisible()) || !(await el.isEnabled())) return; // an earlier click replaced it
  if (ctrl.href) { // outside links are not followed (the suite has no network); they must point at a real web page
    if (!/^https?:\/\/[^/]+\.[a-z]{2,}/i.test(ctrl.href)) failures.push(`link goes nowhere: "${ctrl.label}" → ${ctrl.href}`);
    clicked.push(ctrl.label); return;
  }
  let event = false;
  const on = () => { event = true; }, onDialog = d => { event = true; d.dismiss().catch(() => {}); }; // dismiss: never confirm a destructive prompt
  page.on('popup', on); page.on('download', on); page.on('dialog', onDialog);
  await page.evaluate(() => { const t = document.querySelector('#toast'); if (t) t.textContent = ''; });
  const before = await state(page);
  await el.click(); clicked.push(ctrl.label);
  const changed = await expect.poll(async () => event || (await state(page)) !== before, { timeout: 3000 }).toBe(true).then(() => true, () => false);
  page.off('popup', on); page.off('download', on); page.off('dialog', onDialog);
  if (!changed) failures.push(`does nothing: "${ctrl.label}"`);
  for (const p of page.context().pages()) if (p !== page) await p.close();
  await page.evaluate(() => document.querySelectorAll('dialog[open]').forEach(d => d.close()));
}

async function openCase(page, c, mode) {
  const simple = mode === 'simple', file = simple ? '#s-fileinput' : '#file', text = simple ? '#s-text' : '#text', go = simple ? '#s-go' : '#go';
  if (c.photo) await page.setInputFiles(file, { name: 'invented-photo.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, INVENTED_PHOTO) });
  await page.fill(text, c.text);
  if (!simple) await page.fill('#url', '');
  await completeCase(page, () => page.click(go));
}

test.beforeEach(async ({ page }, info) => {
  test.skip(info.project.name !== 'static', 'static mode only: the server has the local tools');
  await openApp(page);
});

for (const [name, c] of Object.entries(CASES)) {
  for (const mode of ['simple', 'investigator']) {
    test(`every visible control works: ${name}, ${mode} mode`, async ({ page }) => {
      test.setTimeout(240_000);
      await setMode(page, mode);
      await openCase(page, c, mode);
      const failures = [], clicked = [], dead = async where => (await deadText(page)).forEach(t => failures.push(`${where}: ${t}`));
      if (mode === 'simple') {
        await dead('simple result');
        for (const ctrl of await controls(page, '#s-result')) if (!/open full|investigator/i.test(ctrl.label)) await clickAndExpectEffect(page, ctrl, failures, clicked);
        await dead('simple result after clicks');
      } else {
        await expect(page.locator('#more-tools')).toBeVisible();
        expect(await page.locator('#more-tools').count()).toBe(1);
        for (const ctrl of await controls(page, '.inv-bar, #report .report-actions')) await clickAndExpectEffect(page, ctrl, failures, clicked);
        const tabs = await page.locator('#tabs [role=tab]:not([hidden])').evaluateAll(ts => ts.map(t => t.id));
        for (const tab of tabs) {
          await page.click('#' + tab);
          const panel = '#' + await page.getAttribute('#' + tab, 'aria-controls');
          await expect.poll(() => page.locator(panel).evaluate(el => el.innerText.trim().length), { message: `${tab} has content` }).toBeGreaterThan(0);
          await dead(tab);
          for (const ctrl of await controls(page, panel)) {
            if ((await page.getAttribute('#' + tab, 'aria-selected')) !== 'true') await page.click('#' + tab);
            await clickAndExpectEffect(page, ctrl, failures, clicked);
          }
          await dead(`${tab} after clicks`);
        }
      }
      expect(clicked.length, 'the walk reached the controls').toBeGreaterThanOrEqual(mode === 'simple' ? 3 : 15);
      expect(failures, `${name}, ${mode}: dead controls`).toEqual([]);
    });
  }
}
