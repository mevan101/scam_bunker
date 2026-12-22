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

test('I-3 re-running identical content replaces the case and is not a repeat offender of itself', async ({ page }) => {
  await openApp(page);
  const text = 'URGENT invented notice: send the 2 USD unlock fee to 01999000000 by bKash today or your invented account is closed forever.';
  await runText(page, text); const first = await page.evaluate(() => window.ScamBunker.current.id);
  await runText(page, text);
  expect(await page.evaluate(() => window.ScamBunker.current.id), 'the re-run keeps the case id (custody log, notes)').toBe(first);
  // The same content pasted with different case and spacing is the same case, and custody records the re-pasted copy too.
  await runText(page, '  ' + text.toUpperCase().replace(/ /g, '   '));
  expect(await page.evaluate(() => window.ScamBunker.current.id)).toBe(first);
  const texts = await page.evaluate(id => new Promise(res => { const r = indexedDB.open('scambunker-custody', 1); r.onsuccess = () => { const g = r.result.transaction('logs').objectStore('logs').get(id); g.onsuccess = () => res(g.result ? g.result.entries.filter(e => e.action === 'evidence-added' && e.input.kind === 'text').length : -1); g.onerror = () => res(-1); }; r.onerror = () => res(-1); }), first);
  if (texts !== -1) expect(texts, 'both text copies are in the custody log').toBe(2);
  const r = await page.evaluate(() => ({ saved: window.ScamBunker.store.get('scambunker.cases', []).length, offenders: (window.ScamBunker.current.offenders || []).length, similar: (window.ScamBunker.current.similar || []).length, deduction: document.querySelector('[data-panel=deduction]').innerText }));
  expect(r.saved).toBe(1);
  expect(r.offenders).toBe(0); expect(r.similar).toBe(0);
  expect(r.deduction).not.toMatch(/met this actor before|same script/i);
});

test('I-4 a Bangla claim gets a Claims tab with the Bangladeshi fact-checker links', async ({ page }) => {
  await openApp(page);
  await runText(page, 'ভাইরাল: পদ্মা সেতুতে মানুষের মাথা লাগবে বলে গুজব — সরকার নিশ্চিত করেছে');
  const tab = page.locator('#tabs [role=tab]', { hasText: /claim/i }).first();
  await expect(tab).toBeVisible(); await tab.click();
  for (const id of ['rumorscanner', 'dismislab', 'jachai']) await expect(page.locator(`a[data-fc-bd="${id}"]`).first()).toBeAttached();
});

test('I-5 a reopened image case never shows an empty image and says the original must be attached again', async ({ page }) => {
  await openApp(page);
  const file = { name: 'flood.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, OLD_PHOTO) };
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  const id = await page.evaluate(() => window.ScamBunker.current.id);
  await page.reload(); await openApp(page);
  await page.evaluate(i => window.ScamBunker.openCase(i), id);
  await page.click('#tab-image');
  await expect(page.locator('[data-image-not-stored]')).toBeVisible();
  const bad = () => page.evaluate(() => [...document.querySelectorAll('img')].filter(i => { const s = i.getAttribute('src'), shown = i.getClientRects().length > 0; return (s !== null && ['', 'null', 'undefined'].includes(s.trim())) || (shown && !s); }).length);
  expect(await bad()).toBe(0);
  await expect(page.locator('[data-panel=image] .rev a').first()).toBeAttached(); // reverse-search links are kept
  if (await page.locator('#tab-provenance').isVisible()) { await page.click('#tab-provenance'); expect(await bad()).toBe(0); }
  // Re-running the reopened case keeps the saved image findings instead of silently dropping them.
  await completeCase(page, () => page.click('#go'));
  expect(await page.evaluate(() => !!window.ScamBunker.current.forensics)).toBe(true);
  expect(await bad()).toBe(0);
});

test('I-8 / I-9 custody badge follows the re-check and a broken chain asks before export', async ({ page }) => {
  await openApp(page);
  await runText(page, 'Invented notice: your parcel is held, pay the fee at http://parcel-redeliver-fee.xyz/pay now.');
  await page.click('#tab-custody');
  await expect(page.locator('.cust-chain b')).toHaveText('Chain intact');
  const id = await page.evaluate(() => window.ScamBunker.current.id);
  const tampered = await page.evaluate(id => new Promise(res => {
    const r = indexedDB.open('scambunker-custody', 1);
    r.onsuccess = () => { const db = r.result, names = [...db.objectStoreNames]; const name = names.find(n => /log/i.test(n)) || names[0]; const tx = db.transaction(name, 'readwrite'), st = tx.objectStore(name);
      const g = st.get(id); g.onsuccess = () => { const rec = g.result; if (!rec) return res(false); rec.entries[0].input = { ...rec.entries[0].input, text: 'tampered' }; st.put(rec); tx.oncomplete = () => res(true); }; };
    r.onerror = () => res(false);
  }), id);
  if (!tampered) await page.evaluate(id => { const k = 'scambunker.custody.' + id, rec = JSON.parse(localStorage.getItem(k)); rec.entries[0].input.text = 'tampered'; localStorage.setItem(k, JSON.stringify(rec)); }, id);
  await page.click('#cust-recheck');
  await expect(page.locator('.cust-chain b')).toHaveText('Chain broken');
  let asked = '';
  page.once('dialog', d => { asked = d.message(); d.dismiss(); });
  await page.click('#cust-export');
  await expect.poll(() => asked).toMatch(/chain is broken/i);
});

test('I-10 Clear all asks first, then removes cases, checklist notes and the case on screen', async ({ page }) => {
  await openApp(page);
  await runText(page, 'Invented notice: your parcel is held, pay the fee at http://parcel-redeliver-fee.xyz/pay now.');
  await page.evaluate(() => localStorage.setItem('scambunker.grading', JSON.stringify({ x: { note: 'quotes the invented case' } })));
  await page.click('#btn-history');
  page.once('dialog', d => d.dismiss()); await page.click('#history-clear');
  expect(await page.evaluate(() => window.ScamBunker.store.get('scambunker.cases', []).length)).toBe(1);
  page.once('dialog', d => d.accept()); await page.click('#history-clear');
  const r = await page.evaluate(() => ({ cases: window.ScamBunker.store.get('scambunker.cases', []).length, grading: localStorage.getItem('scambunker.grading'), current: window.ScamBunker.current, report: document.querySelector('#report').hidden }));
  expect(r).toEqual({ cases: 0, grading: null, current: null, report: true });
});

test('I-5 a reopened photo-only case re-runs on its saved findings; a new link does not inherit them', async ({ page }) => {
  await openApp(page);
  await runImage(page, { name: 'only.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, OLD_PHOTO) }, '');
  const id = await page.evaluate(() => window.ScamBunker.current.id);
  await page.reload(); await openApp(page);
  await page.evaluate(i => window.ScamBunker.openCase(i), id);
  await completeCase(page, () => page.click('#go'));
  expect(await page.evaluate(() => ({ f: !!window.ScamBunker.current.forensics, id: window.ScamBunker.current.id }))).toEqual({ f: true, id });
  await page.evaluate(i => window.ScamBunker.openCase(i), id);
  await page.fill('#url', 'https://example.test/invented-page');
  await completeCase(page, () => page.click('#go'));
  expect(await page.evaluate(() => window.ScamBunker.current.forensics || null)).toBeNull();
});

test('I-3 only identical content is merged: a different link path or a different long text is a new case', async ({ page }) => {
  await openApp(page);
  const run = async (text, url) => { await page.fill('#text', text); await page.fill('#url', url); await completeCase(page, () => page.click('#go')); };
  await run('Invented notice: confirm your parcel.', 'https://example.test/Track?ID=AB12');
  await run('Invented notice: confirm your parcel.', 'https://example.test/track?id=ab12');
  const long = 'Invented long notice. '.repeat(200);
  await run(long + 'Ending one.', ''); await run(long + 'Ending two.', '');
  expect(await page.evaluate(() => window.ScamBunker.store.get('scambunker.cases', []).length)).toBe(4);
});

test('I-3 an identical image re-run keeps its provenance trace in the report, the verdict and the saved case', async ({ page }) => {
  await openApp(page);
  const file = { name: 'flood.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, OLD_PHOTO) };
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  // Stand-in for a finished trace: the verdict says the picture was online before the claimed date.
  await page.evaluate(() => {
    const c = window.ScamBunker.current, list = window.ScamBunker.store.get('scambunker.cases', []), row = list.find(x => x.id === c.id);
    row.provenance = { items: [], claimed: null, verdict: { summary: 'Invented trace summary', contradictions: [{ text: 'Recycled: online in 2019 (invented)', weight: 'moderate' }], earliest: null }, reportLines: ['', 'IMAGE PROVENANCE', 'Invented trace summary'] };
    window.ScamBunker.store.set('scambunker.cases', list);
  });
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  const r = await page.evaluate(() => { const c = window.ScamBunker.current, row = window.ScamBunker.store.get('scambunker.cases', []).find(x => x.id === c.id); return { lines: (c.provenance?.reportLines || []).join('\n'), saved: !!row?.provenance, n: window.ScamBunker.store.get('scambunker.cases', []).length }; });
  expect(r.n).toBe(1); expect(r.saved).toBe(true); expect(r.lines).toContain('IMAGE PROVENANCE');
});

test('I-3 a carried-over trace also reaches the agent team verdict that replaces the local one', async ({ page }) => {
  await openApp(page);
  const file = { name: 'flood.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, OLD_PHOTO) };
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  await page.evaluate(() => {
    const c = window.ScamBunker.current, list = window.ScamBunker.store.get('scambunker.cases', []), row = list.find(x => x.id === c.id);
    row.provenance = { items: [], claimed: { date: '2026-11-30', precision: 'day', basis: 'invented' }, verdict: { summary: 'Invented trace', contradictions: [], earliest: null } };
    window.ScamBunker.store.set('scambunker.cases', list);
  });
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  // Stand-in for the lead agent's verdict, which never saw the trace.
  const r = await page.evaluate(() => {
    const SB = window.ScamBunker, c = SB.current;
    c.final = { ...c.local, observations: (c.local.observations || []).filter(o => !o.provenance), image_dating: null };
    document.dispatchEvent(new CustomEvent('sb:case-complete', { detail: c }));
    const row = SB.store.get('scambunker.cases', []).find(x => x.id === c.id);
    return { live: (c.final.observations || []).filter(o => o.provenance).length, local: (c.local.observations || []).filter(o => o.provenance).length, dated: !!c.final.image_dating, saved: (row.final?.observations || []).filter(o => o.provenance).length, savedDated: !!row.final?.image_dating };
  });
  expect(r.live).toBe(r.local); expect(r.dated).toBe(true); expect(r.savedDated).toBe(true); expect(r.saved).toBe(r.live);
});

test('I-3 a carried-over trace keeps the agent team image date when it found nothing earlier', async ({ page }) => {
  await openApp(page);
  const file = { name: 'flood.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, OLD_PHOTO) };
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  await page.evaluate(() => {
    const c = window.ScamBunker.current, list = window.ScamBunker.store.get('scambunker.cases', []), row = list.find(x => x.id === c.id);
    row.provenance = { items: [], claimed: { date: '2026-11-30', precision: 'day', basis: 'invented' }, verdict: { summary: 'Invented trace', contradictions: [], earliest: null } };
    window.ScamBunker.store.set('scambunker.cases', list);
  });
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  // Agent dates are free text (or even numbers): kept as given, never compared with the trace's dates.
  for (const earliest of ['December 30, 2018', 2018]) {
    const r = await page.evaluate(earliest => {
      const c = window.ScamBunker.current;
      c.final = { ...c.local, image_dating: { earliest, basis: 'Invented agent dating' } };
      document.dispatchEvent(new CustomEvent('sb:case-complete', { detail: c }));
      return { basis: c.final.image_dating.basis, earliest: c.final.image_dating.earliest };
    }, earliest);
    expect(r).toEqual({ basis: 'Invented agent dating', earliest });
  }
  // A later local re-run (no agents) dates the image from the file again, not from the agents.
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  expect(await page.evaluate(() => window.ScamBunker.current.local.image_dating.basis)).toMatch(/GPS|EXIF/);
});

test('I-3 a trace applied after the agent team finished never passes the agent date off as the file date', async ({ page }) => {
  const errors = []; page.on('pageerror', e => errors.push(String(e)));
  await openApp(page);
  const file = { name: 'flood.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, OLD_PHOTO) };
  for (const earliest of ['December 30, 2018', 2018]) {
    await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
    // The agents finish first with a free-text (or numeric) date, then the investigator's trace lands on that verdict.
    await page.evaluate(earliest => {
      const SB = window.ScamBunker, c = SB.current;
      c.final = { ...c.local, image_dating: { earliest, basis: 'Invented agent dating' } };
      c.provenance = { items: [], claimed: { date: '2026-11-30', precision: 'day', basis: 'invented' }, verdict: { summary: 'Invented trace', contradictions: [], earliest: null } };
      c._provFinished = null;
      document.dispatchEvent(new CustomEvent('sb:case', { detail: c }));
    }, earliest);
    // A later local re-run (no agents) dates the image from its own file again, without throwing.
    await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
    const d = await page.evaluate(() => window.ScamBunker.current.local.image_dating);
    expect(d.earliest).toMatch(/^2019-07-21/);
    expect(d.basis).not.toMatch(/Invented agent dating/);
  }
  expect(errors).toEqual([]);
});

test('I-3 a trace still running for an older identical run never overwrites the re-run', async ({ page }, info) => {
  test.skip(info.project.name === 'static', 'the trace fetches copies through the local app');
  await openApp(page);
  const file = { name: 'flood.jpg', mimeType: 'image/jpeg', buffer: await gpsJpeg(page, OLD_PHOTO) };
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  let release; const held = new Promise(r => { release = r; });
  let asked = 0;
  await page.route('**/api/provenance/**', async r => { asked++; await held; await r.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ error: 'Invented: copy unavailable' }) }); });
  await page.evaluate(() => { document.querySelector('#prov-cands').value = 'https://example.test/copy.jpg'; document.querySelector('#prov-run').click(); });
  await expect.poll(() => asked).toBeGreaterThan(0);
  await runImage(page, file, 'This photo shows the flood in Dhaka yesterday');
  const at = await page.evaluate(() => window.ScamBunker.current.at);
  release();
  await expect.poll(() => page.evaluate(() => document.querySelector('#prov-run') && !document.querySelector('#prov-run').disabled)).toBe(true);
  const row = await page.evaluate(() => { const r = window.ScamBunker.store.get('scambunker.cases', []); return { n: r.length, at: r[0].at, prov: r[0].provenance }; });
  expect(row.n).toBe(1); expect(row.at).toBe(at); expect(row.prov).toBeNull();
});
