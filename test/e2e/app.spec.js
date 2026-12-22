// End-to-end checks of the Scam Bunker UI. Runs in both projects: `server` (node server.js) and
// `static` (the GitHub Pages build under /scam_bunker/, where there is no /api).
const path = require('path');
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect, INVENTED_WALLET, INVENTED_PHOTO, SAMPLE_VERDICTS, hasModes, setMode, aiPng, gpsJpeg, openApp, completeCase, runSample, runText, runImage, visibleTabs } = require('./fixtures');
const { AGENTS } = require(path.resolve(__dirname, '../../public/shared/prompt.js'));

test.beforeEach(async ({ page }) => { await openApp(page); });

test('runs in the expected mode', async ({ page }, info) => {
  const isStatic = info.project.name === 'static';
  expect(await page.evaluate(() => window.ScamBunker.isStatic())).toBe(isStatic);
  // Static mode lists what needs the local app in one line at the bottom of Investigator mode, nowhere else.
  await expect(page.locator('#more-tools')).toBeVisible({ visible: isStatic });
});

test.describe('samples', () => {
  for (const [key, family] of Object.entries(SAMPLE_VERDICTS)) {
    test(`"${key}" sample → ${family.join(' / ')}`, async ({ page }) => {
      await runSample(page, key);
      const verdict = (await page.locator('#v-title').textContent()).trim();
      expect(family).toContain(verdict);
      await expect(page.locator('#panel-deduction .obs .ob:not(.ob-head)').first()).toBeVisible();
    });
  }
});

test.describe('images', () => {
  test('PNG with an embedded tEXt "parameters" prompt → AI confirmed', async ({ page }) => {
    await runImage(page, { name: 'invented-render.png', mimeType: 'image/png', buffer: aiPng() });
    await expect(page.locator('#v-title')).toHaveText('AI-generated content');
    // The file-level engine says "confirmed". The verdict tag may show "likely": grading.js only allows
    // "confirmed" when two independent sources agree, and every signal here comes from the one file.
    await expect(page.locator('#v-tags')).toContainText(/AI: (confirmed|likely)/);
    expect(await page.evaluate(() => window.ScamBunker.current.forensics.ai.verdict)).toBe('confirmed');
    await expect(page.locator('#panel-deduction')).toContainText('PNG "parameters" chunk holds the generation prompt');
    await page.click('#tab-image');
    await expect(page.locator('#panel-image .box', { hasText: 'AI verdict' }).locator('.big')).toHaveText('confirmed');
    await expect(page.locator('#panel-image')).toContainText('Embedded generation prompt');
    await expect(page.locator('#panel-image .prompt')).toContainText('invented-model-v1');
  });

  test('JPEG with EXIF GPS + DateTimeOriginal → hidden info and timeline', async ({ page }) => {
    const buffer = await gpsJpeg(page, INVENTED_PHOTO);
    await runImage(page, { name: 'invented-photo.jpg', mimeType: 'image/jpeg', buffer });
    const ded = page.locator('#panel-deduction');
    await expect(ded.getByRole('heading', { name: 'Hidden in the file' })).toBeVisible();
    await expect(ded).toContainText('GPS location: 12.5, -30.25');
    await expect(ded).toContainText('Device: InventedCam IC-1');
    await expect(ded.locator('.box', { hasText: 'Image dates back to' })).toContainText('2021-06-14');
    await page.click('#tab-timeline');
    const tl = page.locator('#panel-timeline .tl');
    await expect(tl.locator('.tl-item', { hasText: 'Shutter pressed / image captured' })).toContainText('2021-06-14 · 09:30:12');
    await expect(tl.locator('.tl-item', { hasText: 'GPS satellite date' })).toContainText('2021-06-14');
    await page.click('#tab-image');
    await expect(page.locator('#panel-image')).toContainText('Hidden information exposed');
  });
});

test.describe('report sections', () => {
  const cases = {
    'a text case': page => runSample(page, 'crypto'),
    'an image case': async page => runImage(page, { name: 'invented-photo.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, INVENTED_PHOTO) }, 'Is this photo from the flood last week? Share before it is deleted!'),
  };
  for (const [label, open] of Object.entries(cases)) {
    test(`every visible section opens without errors (${label})`, async ({ page }) => {
      await open(page);
      const tabs = visibleTabs(page);
      const n = await tabs.count();
      expect(n).toBeGreaterThanOrEqual(6); // tabs with nothing for this case stay hidden
      for (let i = 0; i < n; i++) {
        const tab = tabs.nth(i);
        const id = await tab.getAttribute('aria-controls');
        await tab.click();
        await expect(tab).toHaveAttribute('aria-selected', 'true');
        const panel = page.locator(`#${id}`);
        await expect(panel).toBeVisible();
        await expect(page.locator('[data-panel]:not([hidden])')).toHaveCount(1);
        await expect.poll(() => panel.evaluate(el => el.innerText.trim().length), { message: `${id} has content` }).toBeGreaterThan(0);
        await expect(panel.locator('.shimmer')).toHaveCount(0);
      }
    });
  }
});

test('section nav is keyboard operable', async ({ page }) => {
  await runSample(page, 'phish');
  const ids = await visibleTabs(page).evaluateAll(ts => ts.map(t => t.id));
  const selected = () => page.locator('#tabs [aria-selected="true"]').getAttribute('id');
  const focused = () => page.evaluate(() => document.activeElement.id);
  const at = async id => {
    expect(await focused()).toBe(id);
    expect(await selected()).toBe(id);
    await expect(page.locator(`#${await page.locator('#' + id).getAttribute('aria-controls')}`)).toBeVisible();
  };
  // Roving tabindex: only the selected tab is in the Tab order.
  await expect(page.locator('#tabs [role=tab][tabindex="0"]')).toHaveCount(1);
  await page.locator('#tab-deduction').focus();
  await at(ids[0]);
  await page.keyboard.press('ArrowDown'); await at(ids[1]);
  await page.keyboard.press('ArrowRight'); await at(ids[2]);
  await page.keyboard.press('ArrowUp'); await at(ids[1]);
  await page.keyboard.press('ArrowLeft'); await at(ids[0]);
  await page.keyboard.press('ArrowLeft'); await at(ids[ids.length - 1]); // wraps
  await page.keyboard.press('Home'); await at(ids[0]);
  await page.keyboard.press('End'); await at(ids[ids.length - 1]);
  // Walking the whole list visits every visible tab once and skips hidden ones.
  await page.keyboard.press('Home');
  const walked = [];
  for (let i = 0; i < ids.length; i++) { walked.push(await focused()); await page.keyboard.press('ArrowDown'); }
  expect(walked).toEqual(ids);
  // Tab moves from the selected tab into its panel.
  await page.keyboard.press('Home');
  await page.keyboard.press('Tab');
  expect(await focused()).toBe('panel-deduction');
  await expect(page.locator('#panel-deduction')).toBeFocused();
});

test('"Investigate with Claude" builds a prompt with every agent role', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await runSample(page, 'crypto');
  let opened = 0; context.on('page', () => opened++);
  await page.locator('[data-handoff]:visible').first().click();
  const dlg = page.getByRole('dialog', { name: /claude\.ai/ });
  await expect(dlg).toBeVisible();
  await expect(dlg).toContainText('This sends the message text, links and any numbers in it to claude.ai, a service run by Anthropic.');
  await expect(dlg.getByRole('checkbox', { name: 'Remove phone numbers, emails and names first' })).toBeChecked();
  await expect(dlg.getByRole('button', { name: 'Send' })).toBeEnabled();
  await page.waitForTimeout(300);
  expect(opened, 'nothing opens before Send').toBe(0);
  const popupP = context.waitForEvent('page');
  await dlg.getByRole('button', { name: 'Send' }).click();
  const popup = await popupP;
  await expect(dlg).toBeHidden();
  const url = new URL(popup.url());
  expect(url.origin + url.pathname).toBe('https://claude.ai/new');
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toContain('Scam Bunker');
  const prompt = await page.evaluate(() => navigator.clipboard.readText());
  for (const a of Object.values(AGENTS)) {
    expect(prompt, a.name).toContain(a.name);
    expect(prompt, `${a.name} brief`).toContain(a.brief.slice(0, 80));
  }
  expect(prompt).toContain('### Lead investigator');
  expect(prompt).toContain('expert trader'); // the case itself is included
  expect(prompt).not.toMatch(/\+44 ?7700|support@/i); // removal was on by default
  expect(prompt).toContain('[phone number removed]');
  if (url.searchParams.has('q')) expect(url.searchParams.get('q')).toBe(prompt);
  await expect(page.locator('#toast')).toContainText(/Claude|Case copied/);
});

test('handoff consent: Cancel and Escape send nothing; keyboard stays in the dialog', async ({ page, context }) => {
  await runSample(page, 'phish');
  let opened = 0; context.on('page', () => opened++);
  const btn = page.locator('[data-handoff]:visible').first();
  const dlg = page.getByRole('dialog', { name: /claude\.ai/ });
  await btn.click(); await expect(dlg).toBeVisible();
  await dlg.getByRole('button', { name: 'Cancel' }).click(); await expect(dlg).toBeHidden();
  await btn.focus(); await page.keyboard.press('Enter'); await expect(dlg).toBeVisible();
  for (let i = 0; i < 8; i++) { await page.keyboard.press('Tab'); expect(await page.evaluate(() => !!document.activeElement.closest('#dlg-handoff')), 'focus trapped').toBe(true); }
  for (let i = 0; i < 8; i++) { await page.keyboard.press('Shift+Tab'); expect(await page.evaluate(() => !!document.activeElement.closest('#dlg-handoff')), 'focus trapped (backwards)').toBe(true); }
  await page.keyboard.press('Escape'); await expect(dlg).toBeHidden();
  expect(await page.evaluate(() => !!document.activeElement.closest('[data-handoff]')), 'focus returns to the button').toBe(true);
  await page.waitForTimeout(300);
  expect(opened).toBe(0);
});

test('repeat offender: two cases sharing a wallet are linked', async ({ page }) => {
  await runText(page, `Sorry, wrong number. My uncle is an expert trader, guaranteed 30% daily profit on USDT. Send to ${INVENTED_WALLET}. Act now!`);
  expect(['Scam', 'Likely scam']).toContain((await page.locator('#v-title').textContent()).trim());
  await expect(page.locator('#panel-deduction .offender')).toHaveCount(0);

  await runText(page, `Congratulations, you won 5,000 USDT in the InventedCoin anniversary giveaway! Send the 50 USDT verification fee to ${INVENTED_WALLET} to claim your prize.`);
  const off = page.locator('#panel-deduction .offender');
  await expect(off.getByRole('heading', { name: 'Repeat offender' })).toBeVisible();
  await expect(off.locator('.linkcard', { hasText: INVENTED_WALLET })).toContainText('1× before');
  expect(['Scam', 'Likely scam']).toContain((await page.locator('#v-title').textContent()).trim());
  await expect(page.locator('#panel-deduction .deduction')).toContainText('We have met this actor before');

  await page.click('#btn-history');
  const dlg = page.locator('#dlg-history');
  await expect(dlg).toBeVisible();
  await expect(dlg.locator('#offender-index')).toContainText('Repeat offenders across your cases');
  await expect(dlg.locator('#offender-index li', { hasText: INVENTED_WALLET })).toContainText('in 2 cases');
  await expect(dlg.locator('.hist')).toHaveCount(2);

  const latest = dlg.getByRole('button', { name: /InventedCoin anniversary giveaway/ });
  await latest.focus();
  await expect(latest).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(dlg).toBeHidden();
  await expect(page.locator('#text')).toHaveValue(/InventedCoin anniversary giveaway/);
});

test('theme toggle switches light and dark and persists', async ({ page }) => {
  const bg = () => page.evaluate(() => {
    const [r, g, b] = getComputedStyle(document.body).backgroundColor.match(/\d+(\.\d+)?/g).map(Number);
    return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
  });
  const html = page.locator('html');
  await page.click('[data-theme-set="dark"]');
  await expect(html).toHaveAttribute('data-theme', 'dark');
  await expect(page.locator('[data-theme-set="dark"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('[data-theme-set="light"]')).toHaveAttribute('aria-pressed', 'false');
  await expect.poll(bg).toBeLessThan(0.3);
  await page.reload(); await openApp(page);
  await expect(html).toHaveAttribute('data-theme', 'dark');

  await page.click('[data-theme-set="light"]');
  await expect(html).toHaveAttribute('data-theme', 'light');
  await expect(page.locator('[data-theme-set="light"]')).toHaveAttribute('aria-pressed', 'true');
  await expect.poll(bg).toBeGreaterThan(0.7);
  await page.reload(); await openApp(page);
  await expect(html).toHaveAttribute('data-theme', 'light');

  await page.click('[data-theme-set="system"]');
  await expect(html).not.toHaveAttribute('data-theme', /./);
  await page.emulateMedia({ colorScheme: 'dark' });
  await expect.poll(bg).toBeLessThan(0.3);
  await page.emulateMedia({ colorScheme: 'light' });
  await expect.poll(bg).toBeGreaterThan(0.7);
});

test.describe('390px viewport', () => {
  test.use({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  test('no horizontal scroll on the intake or any report section', async ({ page }) => {
    // Returns [] when nothing sticks out; otherwise the overflow in px and the offending elements.
    const overflow = () => page.evaluate(() => {
      const W = document.documentElement.clientWidth, over = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - W;
      if (over <= 0) return [];
      const clipped = e => { for (let a = e.parentElement; a; a = a.parentElement) if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(a).overflowX)) return true; return false; };
      return [`${over}px`, ...[...document.querySelectorAll('body *')].filter(e => e.getBoundingClientRect().right > W + 0.5 && !clipped(e)).slice(0, 5).map(e => `${e.tagName.toLowerCase()}${e.id ? '#' + e.id : ''}${e.className ? '.' + String(e.className).split(' ').join('.') : ''}: ${(e.textContent || '').trim().slice(0, 80)}`)];
    });
    expect(await overflow()).toEqual([]);
    await runSample(page, 'crypto');
    const tabs = visibleTabs(page);
    for (let i = 0, n = await tabs.count(); i < n; i++) {
      await tabs.nth(i).click();
      await expect.poll(overflow, { message: `section ${await tabs.nth(i).getAttribute('id')}`, timeout: 3000 }).toEqual([]);
    }
  });
  test('Simple mode photo claim with the Bangladeshi fact-checker list fits the screen (I-15)', async ({ page }) => {
    await openApp(page, { mode: 'simple' });
    if (!(await hasModes(page))) return;
    await page.setInputFiles('#s-fileinput', { name: 'an-invented-long-photo-file-name-for-the-overflow-check.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, INVENTED_PHOTO) });
    await page.fill('#s-text', 'This photo shows the flood in Dhaka yesterday');
    await completeCase(page, () => page.click('#s-go'));
    await expect(page.locator('#s-result .fc-bd').first()).toBeAttached();
    await expect.poll(() => page.evaluate(() => Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  });
  test('long fetched-page URLs wrap instead of widening the page', async ({ page }) => {
    // In server mode with internet access the crypto sample's link is fetched and its redirect chain listed.
    // Simulate that offline so the check runs everywhere.
    await runSample(page, 'crypto');
    await page.evaluate(() => {
      const long = 'https://www.example.com/accounts/login/?next=https%3A%2F%2Fwww.example.com%2Finvented.support_desk%2F&source=a_very_long_unbroken_parameter_value_for_testing';
      Object.assign(window.ScamBunker.current, { page: { via: 'direct', title: long, status: 200, redirects: [{ url: 'https://example.com/invented', status: 301 }, { url: long, status: 302 }], metadata: {}, markdown: 'x' } });
      window.ScamBunker.renderAll();
    });
    await page.click('#tab-links');
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0);
  });
});

test.describe('accessibility (axe-core)', () => {
  const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
  for (const theme of ['light', 'dark']) {
    test(`zero violations in the ${theme} theme`, async ({ page }) => {
      await page.click(`[data-theme-set="${theme}"]`);
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
      const scan = async where => {
        const { violations } = await new AxeBuilder({ page }).withTags(TAGS).analyze();
        expect(violations.map(v => `${where}: ${v.id} (${v.impact}) ${v.help}\n  ${v.nodes.slice(0, 5).map(n => n.target.join(' ')).join('\n  ')}`)).toEqual([]);
      };
      await scan('intake');
      await runSample(page, 'crypto');
      const tabs = visibleTabs(page);
      for (let i = 0, n = await tabs.count(); i < n; i++) {
        await tabs.nth(i).click();
        await scan(`section ${await tabs.nth(i).getAttribute('id')}`);
      }
    });
  }
});

// Simple mode is the default for ordinary visitors (docs/PRODUCT.md). Selector-free checks, so they hold
// whatever the shell's markup ends up being; skipped until ScamBunker.mode() exists.
test.describe('simple mode', () => {
  test.beforeEach(async ({ page }) => {
    test.skip(!(await hasModes(page)), 'ScamBunker.mode() not on main yet');
    const fired = page.evaluate(() => new Promise(r => { document.addEventListener('sb:mode', e => r(e.detail ?? true), { once: true }); setTimeout(() => r(false), 5000); }));
    await setMode(page, 'simple');
    expect(await fired, 'sb:mode fires when the mode changes').toBeTruthy();
  });
  test('every sample completes without errors', async ({ page }) => {
    for (const key of Object.keys(SAMPLE_VERDICTS)) await runSample(page, key);
  });
  test('too little input: honest "couldn\u2019t tell", no fact-check button', async ({ page }) => {
    await page.fill('#s-text', 'hello');
    await completeCase(page, () => page.locator('#simple form [type=submit]').click());
    await expect(page.locator('#s-verdict-h')).toHaveText('We couldn’t tell from this alone');
    await expect(page.locator('#simple')).toContainText('Paste the whole message, or add a screenshot of it.');
    await expect(page.getByRole('link', { name: /existing fact-checks/ })).toHaveCount(0);
  });
  test('headline agrees with a warning-sign reason', async ({ page }) => {
    // One moderate sign (an undelivered parcel, no fee asked): the engine stays calm, the headline still warns.
    await page.fill('#s-text', 'Your package could not be delivered. The address is incomplete, please update it.');
    await completeCase(page, () => page.locator('#simple form [type=submit]').click());
    await expect(page.locator('#s-verdict-h')).toHaveText('We found a warning sign, but not enough to call it a scam');
  });
  test('handoff: consent first, then the footer says it was sent', async ({ page, context }) => {
    // Use a short message so the prompt stays under URL_LIMIT (7000) and actually transfers via ?q=.
    await page.fill('#s-text', 'Your parcel is on hold. Pay the 1.99 redelivery fee.');
    await completeCase(page, () => page.locator('#simple form [type=submit]').click());
    const foot = page.locator('.s-foot .s-quiet');
    await expect(foot).toContainText('Nothing was uploaded');
    let opened = 0; context.on('page', p => { opened++; p.close().catch(() => {}); });
    await page.getByRole('button', { name: 'Get an AI second opinion (opens claude.ai)' }).click();
    const dlg = page.getByRole('dialog', { name: /claude\.ai/ });
    await expect(dlg).toBeVisible();
    expect(opened).toBe(0);
    await dlg.getByRole('button', { name: 'Send' }).click();
    await expect.poll(() => opened).toBe(1);
    await expect(foot).toContainText('You sent this case to claude.ai.');
    await expect(foot).not.toContainText('Nothing was uploaded');
  });
  test('handoff: long prompt (>= URL_LIMIT) copies without falsely saying it was sent', async ({ page, context }) => {
    await page.fill('#s-text', 'Urgent verify your bank account now. ' + 'detail '.repeat(600));
    await completeCase(page, () => page.locator('#simple form [type=submit]').click());
    const foot = page.locator('.s-foot .s-quiet');
    await expect(foot).toContainText('Nothing was uploaded');
    let openedUrl = ''; context.on('page', p => { openedUrl = p.url(); p.close().catch(() => {}); });
    await page.getByRole('button', { name: 'Get an AI second opinion (opens claude.ai)' }).click();
    const dlg = page.getByRole('dialog', { name: /claude\.ai/ });
    await expect(dlg).toBeVisible();
    await dlg.getByRole('button', { name: 'Send' }).click();
    await expect.poll(() => openedUrl).toContain('claude.ai/new');
    expect(openedUrl).not.toContain('?q=');
    await expect(foot).toContainText('Nothing was uploaded');
    await expect(foot).not.toContainText('You sent this case to claude.ai.');
  });
  for (const theme of ['light', 'dark']) {
    test(`handoff dialog: axe-core zero violations, ${theme} theme`, async ({ page }) => {
      await page.click(`[data-theme-set="${theme}"]`);
      await runSample(page, 'crypto');
      await page.locator('[data-handoff]:visible').first().click();
      await expect(page.locator('#dlg-handoff [data-handoff-send]')).toBeEnabled();
      await page.locator('#dlg-handoff summary').click();
      const { violations } = await new AxeBuilder({ page }).include('#dlg-handoff').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(violations.map(v => `${v.id}: ${v.nodes.slice(0, 5).map(n => n.target.join(' ')).join(', ')}`)).toEqual([]);
    });
  }
  test('mode is remembered across reloads', async ({ page }) => {
    await page.reload(); await openApp(page, { mode: 'simple' });
    await page.reload(); await page.waitForFunction(() => window.ScamBunker?.mode?.() === 'simple');
  });
  test('no horizontal scroll at 390px', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await runSample(page, 'phish');
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  });
  for (const theme of ['light', 'dark']) {
    test(`axe-core zero violations, ${theme} theme`, async ({ page }) => {
      await page.click(`[data-theme-set="${theme}"]`);
      await runSample(page, 'job');
      // The answer smooth-scrolls into view; mid-scroll an example chip can sit half under the sticky top bar.
      await page.waitForFunction(() => new Promise(r => { const y = scrollY; setTimeout(() => r(scrollY === y), 250); }));
      const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(violations.map(v => `${v.id}: ${v.nodes.slice(0, 5).map(n => n.target.join(' ')).join(', ')}`)).toEqual([]);
    });
  }
});
