// Zero-dependency tests for public/c2pa.js (Content Credentials validation) and public/factcheck-bd.js.
// The manifest stores in fixtures/c2pa-manifest-stores.json were read with @contentauth/c2pa-web 0.17.0;
// see "_licence" in that file. Run: npm test
const assert = require('assert');
const C = require('../public/c2pa.js');
const BD = require('../public/factcheck-bd.js');
const S = require('./fixtures/c2pa-manifest-stores.json');

let failed = 0;
const test = (name, fn) => { try { fn(); console.log(`✓ ${name}`); } catch (e) { failed++; console.log(`✗ ${name}\n    ${e.stack.split('\n').slice(0, 3).join('\n    ')}`); } };
const report = () => ({ c2pa: true, notes: [], xmpFields: {}, suspicion: 10,
  ai: { signals: [{ label: 'C2PA / AIGC assertion: trainedAlgorithmicMedia', strength: 'proof' }], weak: [], generators: [], verdict: 'confirmed' } });

test('c2pa: SDK is an exact pinned jsDelivr version', () => {
  assert.strictEqual(C.VERSION, '0.17.0');
  assert.strictEqual(C.SDK, 'https://cdn.jsdelivr.net/npm/@contentauth/c2pa-web@0.17.0/+esm');
  assert(C.WASM.startsWith('https://cdn.jsdelivr.net/npm/@contentauth/c2pa-web@0.17.0/'));
});

test('c2pa: valid credentials report signer, generator and actions, not trust', () => {
  const s = C.summarise(S.valid);
  assert.strictEqual(s.state, 'valid'); assert.strictEqual(s.ok, true); assert.strictEqual(s.trusted, false);
  assert(s.signer); assert(s.generator); assert(s.actions.length >= 1);
  assert.deepStrictEqual(s.failures, []); assert.strictEqual(s.ai, '');
  const d = C.describe(s);
  assert(/^Content Credentials validated: signed by/.test(d.line), d.line);
  assert(/not that the scene is real/.test(d.simple.text));
  assert(/not checked against a trust list/.test(d.limitation));
  assert.strictEqual(d.obs.weight, 'moderate'); assert.strictEqual(d.signal, null);
});

test('c2pa: tampered files fail validation with their codes', () => {
  for (const [k, code] of [['dataHashMismatch', 'assertion.dataHash.mismatch'], ['signatureMismatch', 'claimSignature.mismatch']]) {
    const s = C.summarise(S[k]);
    assert.strictEqual(s.state, 'invalid', k); assert.strictEqual(s.ok, false);
    assert(s.failures.includes(code), `${k}: ${s.failures}`); assert(s.tamper);
    const d = C.describe(s);
    assert(/FAILED validation: the file was changed after it was signed/.test(d.line), d.line);
    assert(/Don’t trust what the label says/.test(d.simple.text));
    assert.strictEqual(d.obs.weight, 'strong');
  }
});

test('c2pa: validated signed AI-generation assertion is proof', () => {
  const s = C.summarise(S.generatedAi);
  assert.strictEqual(s.ok, true); assert.strictEqual(s.ai, 'generated'); assert.strictEqual(s.aiSourceType, 'trainedAlgorithmicMedia');
  const d = C.describe(s);
  assert.strictEqual(d.signal.strength, 'proof'); assert.strictEqual(d.simple.weight, 'proof');
  assert(/made with AI/.test(d.simple.text));
  const r = C.apply(report(), s);
  assert.strictEqual(r.ai.verdict, 'confirmed');
  assert(/^Validated Content Credentials: signed AI-generation assertion/.test(r.ai.signals[0].label));
  assert(!r.ai.signals.some(x => /^C2PA \/ AIGC/.test(x.label)), 'unvalidated duplicate removed');
  assert(r.ai.generators.length);
});

test('c2pa: a validated AI edit is strong, not proof of AI generation', () => {
  const st = JSON.parse(JSON.stringify(S.generatedAi));
  st.manifests[st.active_manifest].assertions.forEach(a => (a.data && a.data.actions || []).forEach(x => { x.action = 'c2pa.edited'; x.digitalSourceType = 'http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia'; }));
  const s = C.summarise(st);
  assert.strictEqual(s.ai, 'edited');
  const d = C.describe(s);
  assert.strictEqual(d.signal.strength, 'strong'); assert.strictEqual(d.simple.weight, 'strong');
  assert.strictEqual(C.apply(report(), s).ai.verdict, 'likely');
});

test('c2pa: an AI-generated component placed into a photo is an AI edit, an AI parent is AI generation', () => {
  const ai = S.generatedAi.manifests[S.generatedAi.active_manifest];
  const store = rel => ({ active_manifest: 'urn:photo', validation_state: 'Valid', validation_results: { activeManifest: { success: [], informational: [], failure: [] } },
    manifests: { 'urn:ai': ai, 'urn:photo': { claim_generator: 'Invented Editor', signature_info: { common_name: 'Invented Signer' },
      assertions: [{ label: 'c2pa.actions', data: { actions: [{ action: 'c2pa.placed' }] } }], ingredients: [{ relationship: rel, active_manifest: 'urn:ai' }] } } });
  assert.strictEqual(C.summarise(store('componentOf')).ai, 'edited');
  assert.strictEqual(C.summarise(store('parentOf')).ai, 'generated');
  const edited = store('parentOf');
  edited.manifests['urn:photo'].assertions[0].data.actions[0].digitalSourceType = 'http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia';
  const s = C.summarise(edited);
  assert.strictEqual(s.ai, 'generated', 'an AI edit of an AI-generated parent is still AI generation');
  assert(s.inheritedAi);
  const sig = (ai.signature_info || {}).common_name || (ai.signature_info || {}).issuer;
  assert.strictEqual(s.aiSigner, sig, 'the generation is credited to whoever signed it, not the editor');
  assert(!C.describe(s).signal.label.includes('Invented Signer'));
  assert(!s.aiAgent.includes('Invented Editor'));
});

test('c2pa: an AI label inside failed credentials is downgraded from proof', () => {
  const r = C.apply(report(), C.summarise(S.dataHashMismatch));
  assert.strictEqual(r.ai.verdict, 'likely');
  assert(r.ai.signals.every(x => x.strength !== 'proof'));
  assert(/failed validation/.test(r.ai.signals[0].label));
  assert(r.c2paCheck.line.includes('FAILED'));
});

test('c2pa: a non-AI XMP source type does not keep AI proof from failed credentials', () => {
  const r = report(); r.xmpFields = { 'Iptc4xmpExt:DigitalSourceType': 'http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture' };
  assert.strictEqual(C.apply(r, C.summarise(S.dataHashMismatch)).ai.verdict, 'likely');
  const x = report(); x.xmpFields = { 'Iptc4xmpExt:DigitalSourceType': 'http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia' };
  assert.strictEqual(C.apply(x, C.summarise(S.dataHashMismatch)).ai.verdict, 'confirmed', 'an AI type in XMP is its own signal');
});

test('c2pa: marker with no manifest and an unavailable validator are said plainly', () => {
  assert.strictEqual(C.summarise(null).state, 'none');
  assert(/no readable Content Credentials/.test(C.describe(C.summarise({})).line));
  const d = C.describe({ state: 'unavailable', ok: false, actions: [], failures: [], error: 'offline' });
  assert(/could not be checked/.test(d.line)); assert(/offline/.test(d.limitation));
});

test('c2pa: investigator details escape manifest text', () => {
  const s = C.summarise(S.valid);
  s.signer = '<img src=x onerror=alert(1)>';
  const html = C.details({ c2pa: true, c2paCheck: { ...s, line: 'x' } });
  assert(!html.includes('<img'), 'signer is escaped');
  assert(/Content Credentials/.test(html));
  assert.strictEqual(C.details({ c2pa: false }), '');
});

test('factcheck-bd: six sites with verified search URL formats', () => {
  const L = BD.links('বিকাশ বোনাস');
  assert.deepStrictEqual(L.map(l => l.name), ['Rumor Scanner', 'Dismislab', 'FactWatch', 'BOOM Bangladesh', 'Jachai', 'AFP Bangla']);
  const q = encodeURIComponent('বিকাশ বোনাস');
  assert.deepStrictEqual(L.map(l => l.href), [
    `https://rumorscanner.com/?s=${q}`, `https://dismislab.com/?s=${q}`, `https://www.fact-watch.org/?s=${q}`,
    `https://www.boombd.com/search?q=${q}`, `https://jachai.org/fact-checks/search?q=${q}`,
    `https://www.bing.com/search?q=${encodeURIComponent('site:factcheckbangla.afp.com বিকাশ বোনাস')}`]);
  assert.deepStrictEqual(BD.links('  '), []);
});

test('factcheck-bd: query comes from the Google Explorer link; links open in a new tab and are escaped', () => {
  assert.strictEqual(BD.queryFromExplorer('https://toolbox.google.com/factcheck/explorer/search/free%20Eid%20gift%20bKash;hl=en'), 'free Eid gift bKash');
  assert.strictEqual(BD.queryFromExplorer('https://example.com/search/x'), '');
  const h = BD.html('"><script>x</script>');
  assert(!h.includes('<script>'));
  assert.strictEqual((h.match(/target="_blank" rel="noopener noreferrer"/g) || []).length, 6);
  assert(h.includes('<summary><span data-i18n="factcheckbd.search">Search Bangladeshi fact-checkers</span>'));
});


test('c2pa: every Simple-mode result has an en.json key that matches its built-in English', () => {
  const en = require('../public/locales/en.json');
  const fill = (s, v) => s.replace(/\{(\w+)\}/g, (m, k) => (v && k in v ? v[k] : m));
  const tampered = C.summarise(S.dataHashMismatch);
  const cases = [C.summarise(S.valid), tampered, { ...tampered, tamper: false }, { ...tampered, tamper: false, failures: [] }, C.summarise(S.generatedAi),
    { ...C.summarise(S.generatedAi), ai: 'edited' }, { state: 'unavailable', ok: false, actions: [], failures: [] }];
  for (const s of cases) { const r = C.describe(s).simple; assert(r.key in en, r.key); assert.strictEqual(fill(en[r.key], r.vars), r.text, r.key); }
});

test('c2pa: the AI tool named is the action softwareAgent, never the claim generator or an editor', () => {
  const ai = S.generatedAi.manifests[S.generatedAi.active_manifest];
  const bare = JSON.parse(JSON.stringify(ai));
  bare.assertions.forEach(a => ((a.data && a.data.actions) || []).forEach(x => delete x.softwareAgent));
  bare.claim_generator_info = [{ name: 'Invented Photo Editor' }];
  const ok = { validation_state: 'Valid', validation_results: { activeManifest: { success: [], informational: [], failure: [] } } };
  const own = C.summarise({ ...ok, active_manifest: 'urn:ai', manifests: { 'urn:ai': bare } });
  assert.strictEqual(own.ai, 'generated'); assert.strictEqual(own.aiAgent, '');
  assert(!C.describe(own).signal.label.includes('Invented Photo Editor'));
  assert(C.describe(own).signal.label.includes('(trainedAlgorithmicMedia)'));
  const edited = { ...ok, active_manifest: 'urn:photo', manifests: { 'urn:ai': bare, 'urn:photo': { claim_generator: 'Invented Editor', signature_info: { common_name: 'Invented Signer' },
    assertions: [{ label: 'c2pa.actions', data: { actions: [{ action: 'c2pa.edited' }] } }], ingredients: [{ relationship: 'parentOf', active_manifest: 'urn:ai' }] } } };
  const inh = C.summarise(edited);
  assert.strictEqual(inh.ai, 'generated'); assert.strictEqual(inh.aiAgent, '');
  const label = C.describe(inh).signal.label;
  assert(!/Invented (Photo )?Editor|Invented Signer/.test(label), label);
  assert.strictEqual(C.summarise(S.generatedAi).aiAgent, 'Invented Image Model');
});

test('factcheck-bd: every link carries the whole claim, Bangla, quotes, emoji and all', () => {
  const claim = 'ভাইরাল ভিডিওতে দাবি: "সরকার সবাইকে ৫০০০ টাকা ঈদ বোনাস দিচ্ছে" 🎁 — বিকাশে লিংকে ক্লিক করে নাম, NID আর পিন দিলেই টাকা পাবেন, অফার আজ রাত ১২টা পর্যন্ত';
  assert(claim.length > 120);
  const L = BD.links(claim);
  assert.strictEqual(L.length, 6);
  for (const l of L) {
    const u = new URL(l.href), q = u.searchParams.get(l.id === 'boombd' || l.id === 'jachai' || l.id === 'afpbangla' ? 'q' : 's');
    assert.strictEqual(l.id === 'afpbangla' ? q.replace(/^site:factcheckbangla\.afp\.com /, '') : q, claim, l.id);
  }
  const href = 'https://toolbox.google.com/factcheck/explorer/search/' + encodeURIComponent(claim) + ';hl=bn';
  assert.strictEqual(BD.queryFromExplorer(href), claim);
  assert.strictEqual(BD.queryFromExplorer('https://toolbox.google.com/factcheck/explorer/search/' + encodeURIComponent('free Eid gift…') + ';hl=en'), 'free Eid gift');
});

if (failed) { console.log(`\n${failed} failed`); process.exit(1); }
