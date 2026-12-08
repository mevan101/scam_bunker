// Content Credentials validation (public/c2pa.js) and Bangladeshi fact-checker links (public/factcheck-bd.js).
// Runs in both projects (server and static). Needs network for the pinned c2pa-web SDK on jsDelivr and the
// test files below, which are downloaded at test time and never committed:
//  - c2pa-org/public-testfiles, legacy/1.4/image/jpeg/adobe-20220124-{CA,E-dat-CA}.jpg, licensed CC BY-SA 4.0
//    (https://github.com/c2pa-org/public-testfiles/blob/22beccc075707475b038d8789d0136c009e43143/LICENSE).
//  - contentauth/c2pa-rs sdk/tests/fixtures/certs/es256.{pem,pub}: the C2PA test signing certificate
//    (MIT OR Apache-2.0), used to sign an AI-generated sample made with a canvas at test time.
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect, openApp, setMode, completeCase, runImage: runImageInvestigator, runText: runTextInvestigator } = require('./fixtures');

const TESTFILES = 'https://raw.githubusercontent.com/c2pa-org/public-testfiles/22beccc075707475b038d8789d0136c009e43143/legacy/1.4/image/jpeg/';
const CERTS = 'https://raw.githubusercontent.com/contentauth/c2pa-rs/a42186f46d3360111221992366cc4fbe418e5b0b/sdk/tests/fixtures/certs/';
const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const VIRAL = "BREAKING 🚨 SHARE BEFORE IT'S DELETED!! Doctors don't want you to know this: a simple lemon and baking soda drink cures cancer in 7 days. Scientists confirm it is 100% TRUE but the mainstream media won't report it because big pharma pays them. Type AMEN if you agree and tag 10 friends 🙏🙏🙏";
const BD_HOSTS = /rumorscanner\.com|dismislab\.com|fact-watch\.org|boombd\.com|jachai\.org|factcheckbangla\.afp\.com|bing\.com/;

// Simple mode has its own intake form; use whichever the current mode shows.
const simple = page => page.evaluate(() => window.ScamBunker.mode && window.ScamBunker.mode() === 'simple');
async function runImage(page, file) {
  if (!(await simple(page))) return runImageInvestigator(page, file);
  await page.setInputFiles('#s-fileinput', file); await page.fill('#s-text', '');
  await completeCase(page, () => page.click('#s-go'));
}
async function runText(page, text) {
  if (!(await simple(page))) return runTextInvestigator(page, text);
  await page.fill('#s-text', text);
  await completeCase(page, () => page.click('#s-go'));
}

const cache = {};
async function download(url) {
  if (!cache[url]) {
    const r = await fetch(url);
    if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
    cache[url] = Buffer.from(await r.arrayBuffer());
  }
  return cache[url];
}
const jpeg = async (name) => ({ name, mimeType: 'image/jpeg', buffer: await download(TESTFILES + name) });

// Signs a plain canvas JPEG in the page with c2pa-web's Builder: a c2pa.created action whose digitalSourceType
// is trainedAlgorithmicMedia (made by generative AI), from an invented generator.
async function generatedAiJpeg(page) {
  const pem = (await download(CERTS + 'es256.pem')).toString(), pub = (await download(CERTS + 'es256.pub')).toString();
  const bytes = await page.evaluate(async ({ pem, pub }) => {
    const C = window.ScamBunkerC2pa, m = await import(C.SDK), c2pa = await m.createC2pa({ wasmSrc: C.WASM });
    const b64 = s => Uint8Array.from(atob(s.replace(/\s/g, '')), c => c.charCodeAt(0));
    const key = await crypto.subtle.importKey('pkcs8', b64(pem.replace(/-----[^-]+-----/g, '')), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const certs = [...pub.matchAll(/-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----/g)].map(x => b64(x[1]));
    const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
    const head = (t, n) => n < 24 ? Uint8Array.of(t << 5 | n) : n < 256 ? Uint8Array.of(t << 5 | 24, n) : n < 65536 ? Uint8Array.of(t << 5 | 25, n >> 8, n & 255) : Uint8Array.of(t << 5 | 26, n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255);
    const cbor = v => v === null ? Uint8Array.of(0xf6) : typeof v === 'number' ? (v >= 0 ? head(0, v) : head(1, -1 - v)) : v instanceof Uint8Array ? cat(head(2, v.length), v)
      : typeof v === 'string' ? (b => cat(head(3, b.length), b))(new TextEncoder().encode(v)) : Array.isArray(v) ? cat(head(4, v.length), ...v.map(cbor))
      : cat(head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)]));
    const RESERVE = 20000;
    const coseSign1 = async data => {
      const prot = cbor(new Map([[1, -7], [33, certs]]));
      const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, cbor(['Signature1', prot, new Uint8Array(0), data])));
      const build = n => cat(Uint8Array.of(0xd2), cbor([prot, new Map([['pad', new Uint8Array(n)]]), null, sig]));
      let n = Math.max(0, RESERVE - build(0).length);
      for (let i = 0; i < 8; i++) { const d = RESERVE - build(n).length; if (!d) break; n += d; }
      return build(n);
    };
    const cv = document.createElement('canvas'); cv.width = cv.height = 64;
    const g = cv.getContext('2d'); g.fillStyle = '#3a7'; g.fillRect(0, 0, 64, 64);
    const base = await new Promise(r => cv.toBlob(r, 'image/jpeg', 0.9));
    const builder = await m.Builder.fromDefinition(c2pa, {
      claim_generator_info: [{ name: 'Invented Image Model', version: '1.0' }], title: 'invented-ai.jpg', format: 'image/jpeg',
      assertions: [{ label: 'c2pa.actions', data: { actions: [{ action: 'c2pa.created', digitalSourceType: 'http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia', softwareAgent: { name: 'Invented Image Model' } }] } }],
    });
    return [...await builder.sign({ alg: 'es256', reserveSize: async () => RESERVE, sign: coseSign1 }, 'image/jpeg', base)];
  }, { pem, pub });
  return { name: 'invented-ai.jpg', mimeType: 'image/jpeg', buffer: Buffer.from(bytes) };
}

const noOldWording = async page => expect(page.locator('body')).not.toContainText('not validated');
async function axe(page, where) {
  const { violations } = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  expect(violations.map(v => `${where}: ${v.id} (${v.impact}) ${v.help}\n  ${v.nodes.slice(0, 5).map(n => n.target.join(' ')).join('\n  ')}`)).toEqual([]);
}

test('C2PA validator unreachable (offline): says so plainly, no error, no spinner', async ({ page }) => {
  await openApp(page); // the shared fixture cuts off every non-local request, jsDelivr included
  await runImage(page, await jpeg('adobe-20220124-CA.jpg'));
  expect(await page.evaluate(() => window.ScamBunker.current.forensics.c2paCheck.state)).toBe('unavailable');
  await page.click('#tab-image');
  await expect(page.locator('#panel-image .c2pa-check h3')).toContainText('not checked');
  await setMode(page, 'simple');
  await expect(page.locator('.s-reasons')).toContainText('we could not check it right now');
  await noOldWording(page);
});

test.describe('Content Credentials (C2PA)', () => {
  test.setTimeout(120_000);
  test.beforeEach(async ({ page, context }) => {
    await context.route(/^https:\/\/cdn\.jsdelivr\.net\/npm\//, route => route.continue()); // the pinned c2pa-web SDK only
    await openApp(page);
  });

  test('valid credentials: validated result with signer, generator and actions', async ({ page }) => {
    await runImage(page, await jpeg('adobe-20220124-CA.jpg'));
    const s = await page.evaluate(() => window.ScamBunker.current.forensics.c2paCheck);
    expect(s.state).toBe('valid'); expect(s.ok).toBe(true); expect(s.signer).toBeTruthy(); expect(s.generator).toBeTruthy();
    await expect(page.locator('#panel-deduction')).toContainText('Content Credentials (validated)');
    await page.click('#tab-image');
    const box = page.locator('#panel-image .c2pa-check');
    await expect(box.locator('h3')).toContainText('validated');
    await expect(box).toContainText('Claim generator'); await expect(box).toContainText('Recorded actions');
    await expect(box).toContainText('c2pa-web 0.17.0');
    await noOldWording(page);
  });

  test('tampered file: FAILED validation with the failure code', async ({ page }) => {
    await runImage(page, await jpeg('adobe-20220124-E-dat-CA.jpg'));
    await expect(page.locator('#panel-deduction')).toContainText('Content Credentials (failed validation)');
    await page.click('#tab-image');
    await expect(page.locator('#panel-image .c2pa-check h3')).toContainText('failed');
    await expect(page.locator('#panel-image .c2pa-check')).toContainText('assertion.dataHash.mismatch');
    await noOldWording(page);
  });

  test('validated signed AI-generation assertion is graded proof in the evidence chain', async ({ page }) => {
    await runImage(page, await generatedAiJpeg(page));
    expect(await page.evaluate(() => window.ScamBunker.current.forensics.ai.verdict)).toBe('confirmed');
    const ob = page.locator('#panel-deduction .ob', { hasText: 'Validated Content Credentials: signed AI-generation assertion' }).first();
    await expect(ob).toBeVisible();
    await expect(ob.locator('.w')).toHaveText('proof');
    await page.click('#tab-image');
    await expect(page.locator('#panel-image .c2pa-check')).toContainText('AI-generated (trainedAlgorithmicMedia)');
    await expect(page.locator('#panel-image .c2pa-check')).toContainText('Invented Image Model');
  });

  test('Simple mode says it in plain words', async ({ page }) => {
    await setMode(page, 'simple');
    await runImage(page, await generatedAiJpeg(page));
    await expect(page.locator('.s-reasons')).toContainText('valid digital label (Content Credentials)');
    await expect(page.locator('.s-reasons')).toContainText('It says the picture was made with AI.');
    await runImage(page, await jpeg('adobe-20220124-E-dat-CA.jpg'));
    await expect(page.locator('.s-reasons')).toContainText('the check failed: the file was changed after it was signed');
    await noOldWording(page);
  });

  for (const mode of ['simple', 'investigator']) for (const theme of ['light', 'dark']) {
    test(`axe: zero violations with a C2PA result, ${mode}, ${theme}`, async ({ page }) => {
      await page.click(`[data-theme-set="${theme}"]`);
      await setMode(page, mode);
      await runImage(page, await jpeg('adobe-20220124-CA.jpg'));
      await axe(page, 'result');
      if (mode === 'investigator') { await page.click('#tab-image'); await axe(page, 'image lab'); }
    });
  }
});

test.describe('Search Bangladeshi fact-checkers', () => {
  const requests = [];
  test.beforeEach(async ({ page, context }) => {
    requests.length = 0;
    page.on('request', r => { if (BD_HOSTS.test(r.url())) requests.push(r.url()); });
    // A click opens a real new tab; answer it locally so the test does not depend on these sites.
    await context.route(BD_HOSTS, route => route.fulfill({ status: 200, contentType: 'text/html', body: '<title>stub</title>' }));
    await openApp(page);
  });

  for (const mode of ['investigator', 'simple']) {
    test(`${mode}: six links beside Google Fact Check Explorer, no requests until clicked, new tab`, async ({ page, context }) => {
      await setMode(page, mode);
      await runText(page, VIRAL);
      if (mode === 'investigator') await page.click('#tab-claims');
      const google = page.locator('a[href^="https://toolbox.google.com/factcheck/explorer/search/"]:visible').first();
      await expect(google).toBeVisible();
      const box = google.locator('xpath=ancestor::li[1]').locator('.fc-bd');
      await expect(box.locator('summary')).toHaveText(/Search Bangladeshi fact-checkers/);
      await box.locator('summary').click();
      const links = box.locator('a');
      await expect(links).toHaveText([/Rumor Scanner/, /Dismislab/, /FactWatch/, /BOOM Bangladesh/, /Jachai/, /AFP Bangla/]);
      const q = decodeURIComponent((await google.getAttribute('href')).split('/search/')[1].split(';')[0]);
      for (let i = 0; i < 6; i++) {
        await expect(links.nth(i)).toHaveAttribute('target', '_blank');
        await expect(links.nth(i)).toHaveAttribute('rel', /noopener/);
        expect(decodeURIComponent((await links.nth(i).getAttribute('href')).replace(/\+/g, ' '))).toContain(q);
      }
      expect(requests, 'no fact-checker requests before a click').toEqual([]);
      const [tab] = await Promise.all([context.waitForEvent('page'), links.nth(0).click()]);
      // Chrome may report ' as %27 once the page commits: compare the decoded address, which is what matters.
      expect(decodeURIComponent(tab.url())).toBe(decodeURIComponent(`https://rumorscanner.com/?s=${encodeURIComponent(q)}`));
      await tab.close();
      for (const theme of ['light', 'dark']) { await page.click(`[data-theme-set="${theme}"]`); await axe(page, `${mode} ${theme}`); }
    });
  }
  test('Bangla UI: the action and the C2PA result read in Bangla', async ({ page, context }) => {
    test.setTimeout(120_000);
    await context.route(/^https:\/\/cdn\.jsdelivr\.net\/npm\//, route => route.continue());
    await page.click('[data-lang-set="bn"]');
    await setMode(page, 'simple');
    await runText(page, VIRAL);
    await expect(page.locator('.fc-bd summary:visible').first()).toHaveText(/বাংলাদেশি ফ্যাক্ট-চেকারদের সাইটে খুঁজুন/);
    await runImage(page, await jpeg('adobe-20220124-E-dat-CA.jpg'));
    await expect(page.locator('.s-reasons')).toContainText('সই করার পরে ফাইলটা বদলানো হয়েছে');
    await axe(page, 'simple bn');
    await setMode(page, 'investigator');
    await runText(page, VIRAL);
    await page.click('#tab-claims');
    const summary = page.locator('#panel-claims .fc-bd summary [data-i18n="factcheckbd.search"]').first();
    await expect(summary).toHaveText('বাংলাদেশি ফ্যাক্ট-চেকারদের সাইটে খুঁজুন');
    await expect(summary).toHaveAttribute('lang', 'bn');
    await axe(page, 'investigator bn');
    await page.click('[data-lang-set="en"]');
    await expect(summary).toHaveText('Search Bangladeshi fact-checkers');
    await expect(summary).not.toHaveAttribute('lang', 'bn');
  });
});
