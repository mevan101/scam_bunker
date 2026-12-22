// Content Credentials (C2PA) validation. When forensics.js finds a C2PA/JUMBF marker in an image, this module
// lazy-loads the official c2pa-web SDK (MIT, pinned) from jsDelivr and validates the manifest on this device:
// signature, hashes, signer, claim generator and actions (incl. AI generation and AI edits). The image itself is
// never uploaded; only the SDK code and its WebAssembly are downloaded, and only when a marker is present.
// Hooks in by wrapping DeduceForensics.analyze, so the local verdict, Simple mode and the evidence chain all see it.
(() => {
  const VERSION = '0.17.0';
  const CDN = `https://cdn.jsdelivr.net/npm/@contentauth/c2pa-web@${VERSION}`;
  const SDK = `${CDN}/+esm`, WASM = `${CDN}/dist/resources/c2pa_bg.wasm`;
  const TIMEOUT_MS = 60000;
  const IPTC = 'http://cv.iptc.org/newscodes/digitalsourcetype/';
  const AI_MADE = new Set(['trainedAlgorithmicMedia']);
  const AI_EDIT = new Set(['compositeWithTrainedAlgorithmicMedia', 'algorithmicallyEnhanced']);
  const ACTION_WORDS = { created: 'created', opened: 'opened', placed: 'placed another file', edited: 'edited', cropped: 'cropped', resized: 'resized', color_adjustments: 'adjusted colours', filtered: 'applied a filter', drawing: 'drew on it', converted: 'converted format', transcoded: 'transcoded', published: 'published', removed: 'removed something', redacted: 'redacted', repackaged: 'repackaged', orientation: 'rotated or flipped', translated: 'translated', watermarked: 'watermarked', unknown: 'unspecified change' };
  // Failure codes that mean the bytes or the signed claim changed after signing (tampering or a broken edit),
  // as opposed to credential problems (untrusted, expired, revoked) or missing ingredients.
  const TAMPER = /(^|\.)(mismatch)$|^assertion\.(dataHash|bmffHash|boxesHash|collectionHash|hashedURI)\.|^claimSignature\.mismatch$/;
  const UNTRUSTED = 'signingCredential.untrusted';

  const text = v => typeof v === 'string' ? v : v && typeof v === 'object' ? String(v.name || v.label || '') : '';
  const srcType = v => { const s = String(v || ''); return s.startsWith(IPTC) ? s.slice(IPTC.length) : s.split('/').pop(); };
  const actionWord = a => { const k = String(a || '').replace(/^c2pa\./, ''); return ACTION_WORDS[k] || k.replace(/_/g, ' '); };
  const generatorOf = m => {
    const info = (m && m.claim_generator_info) || [];
    const g = info.find(x => x && x.name) || null;
    if (g) return [g.name, g.version].filter(Boolean).join(' ');
    return (m && m.claim_generator) || '';
  };
  const actionsOf = m => ((m && m.assertions) || []).filter(a => /^c2pa\.actions(\.v\d+)?$/.test(a.label || '')).flatMap(a => (a.data && a.data.actions) || []).map(a => {
    const dst = srcType(a.digitalSourceType || (a.parameters && a.parameters['com.adobe.digitalSourceType']));
    return { action: String(a.action || ''), word: actionWord(a.action), agent: text(a.softwareAgent), when: a.when || '', sourceType: dst, description: text(a.description),
      ai: AI_MADE.has(dst) ? 'generated' : AI_EDIT.has(dst) ? 'edited' : '' };
  });
  const codes = list => (list || []).map(s => s && s.code).filter(Boolean);

  // Turn a c2pa-web manifest store (Reader.manifestStore()) into the small, display-ready summary the app uses.
  function summarise(store) {
    if (!store || !store.manifests || !store.active_manifest || !store.manifests[store.active_manifest]) return { state: 'none', ok: false, actions: [], failures: [], manifests: 0 };
    const active = store.manifests[store.active_manifest];
    const res = store.validation_results || {};
    const am = res.activeManifest || { success: [], informational: [], failure: codes(store.validation_status).map(code => ({ code })) };
    const failuresAll = codes(am.failure);
    const deltas = (res.ingredientDeltas || []).flatMap(d => codes(d.validationDeltas && d.validationDeltas.failure));
    const raw = String(store.validation_state || (failuresAll.filter(c => c !== UNTRUSTED).length ? 'Invalid' : 'Valid'));
    const state = raw.toLowerCase() === 'trusted' ? 'trusted' : raw.toLowerCase() === 'valid' ? 'valid' : 'invalid';
    const ok = state !== 'invalid';
    const failures = failuresAll.filter(c => c !== UNTRUSTED);
    const sig = active.signature_info || {};
    const actions = actionsOf(active);
    // An AI-generated parent makes the whole picture AI-made; an AI-generated component placed into it is an AI edit.
    const inherited = (active.ingredients || []).filter(i => i.active_manifest && store.manifests[i.active_manifest])
      .flatMap(i => { const m = store.manifests[i.active_manifest], ms = m.signature_info || {};
        return actionsOf(m).filter(a => a.ai).map(a => ({ ...a, ai: i.relationship === 'parentOf' ? a.ai : 'edited', signer: ms.common_name || ms.issuer || '' })); });
    const own = kind => actions.find(a => a.ai === kind), parent = kind => !deltas.length && inherited.find(a => a.ai === kind);
    // The AI tool is the action's own softwareAgent; the claim generator is only the app that signed the manifest.
    const ai = own('generated') || parent('generated') || own('edited') || parent('edited') || null;
    return {
      state, ok, trusted: state === 'trusted', signerChecked: !failuresAll.includes(UNTRUSTED) && state === 'trusted',
      signer: sig.common_name || sig.issuer || '', issuer: sig.issuer || '', signedAt: sig.time || '', alg: sig.alg || '', serial: sig.cert_serial_number || '',
      generator: generatorOf(active), title: active.title || '', format: active.format || '',
      actions, inheritedAi: ai && !actions.includes(ai) ? ai : null,
      ai: ai ? ai.ai : '', aiAgent: ai ? ai.agent : '', aiSigner: ai && ai.signer !== undefined ? ai.signer : (sig.common_name || sig.issuer || ''), aiSourceType: ai ? ai.sourceType : '',
      failures, tamper: failures.some(c => TAMPER.test(c)), ingredientFailures: [...new Set(deltas)],
      successes: codes(am.success), informational: codes(am.informational),
      ingredients: (active.ingredients || []).length, manifests: Object.keys(store.manifests).length,
    };
  }

  // Plain-language result lines: one for Simple mode, one for the report/limitations, one evidence observation.
  function describe(s) {
    const by = s.signer ? `“${s.signer}”` : 'an unnamed signer';
    const what = s.ai === 'generated' ? `says the picture was made with AI${s.aiAgent ? ` (${s.aiAgent})` : ''}` : s.ai === 'edited' ? `says AI was used to change the picture${s.aiAgent ? ` (${s.aiAgent})` : ''}` : s.actions.length ? `records: ${[...new Set(s.actions.map(a => a.word))].slice(0, 4).join(', ')}` : 'records no edits';
    if (s.state === 'unavailable') return { line: 'Content Credentials found but could not be checked (the checker did not load)', simple: { weight: 'info', key: 'reason.c2pa.unavailable', text: 'This file carries a digital label (Content Credentials) about where it came from, but we could not check it right now. Try again when you are online.' }, limitation: `Content Credentials were found, but the validator could not run (${s.error || 'not loaded'}), so they are unchecked.` };
    if (s.state === 'none') return { line: 'C2PA marker found, but no readable Content Credentials', simple: null, limitation: 'A Content Credentials marker was found, but the file holds no readable manifest; nothing could be validated.' };
    if (!s.ok) {
      const why = s.tamper ? 'the file was changed after it was signed' : s.failures.length ? 'the signature could not be verified' : 'it did not pass the checks';
      return { line: `Content Credentials FAILED validation: ${why} (${s.failures.slice(0, 3).join(', ') || 'invalid'})`,
        simple: { weight: s.tamper ? 'strong' : 'moderate', quote: s.signer || '', key: s.tamper ? 'reason.c2pa.failed.tamper' : s.failures.length ? 'reason.c2pa.failed.signature' : 'reason.c2pa.failed.other', text: `This file has a digital label (Content Credentials) saying who made it, but the check failed: ${why}. Don’t trust what the label says.` },
        limitation: `Content Credentials failed validation (${s.failures.join(', ') || 'invalid'}); nothing they claim about origin or edits can be relied on.`,
        obs: { fact: 'Content Credentials (failed validation)', inference: `Signed by ${by}, but ${why} (${s.failures.join(', ') || 'invalid'}). Its claims about origin and edits cannot be relied on.`, weight: s.tamper ? 'strong' : 'moderate', source: 'content credentials', provenance: true } };
    }
    const trust = s.trusted ? 'by a signer on the C2PA trust list' : 'but the signer was not checked against a trust list, so the name is only what the certificate says';
    const line = `Content Credentials validated: signed by ${by}${s.generator ? ` with ${s.generator}` : ''}; ${what}`;
    const plain = s.ai === 'generated' ? `This picture carries a valid digital label (Content Credentials) signed by ${by}. It says the picture was made with AI.`
      : s.ai === 'edited' ? `This picture carries a valid digital label (Content Credentials) signed by ${by}. It says AI was used to change it.`
      : `This picture carries a valid digital label (Content Credentials) signed by ${by}, and it has not been changed since. It shows who signed it, not that the scene is real.`;
    return { line, simple: { weight: s.ai === 'generated' ? 'proof' : s.ai ? 'strong' : 'info', quote: s.ai ? '' : (s.generator || ''), key: s.ai === 'generated' ? 'reason.c2pa.generated' : s.ai ? 'reason.c2pa.edited' : 'reason.c2pa.valid', vars: { by }, text: plain },
      limitation: `Content Credentials validated on this device (signature and file hashes match), ${trust}.`,
      obs: s.ai ? null : { fact: 'Content Credentials (validated)', inference: `Signed by ${by}${s.generator ? ` using ${s.generator}` : ''}; the file has not changed since signing. It ${what}. This shows who signed it, not that the content is true.`, weight: 'moderate', source: 'content credentials', provenance: true },
      signal: s.ai ? { label: `Validated Content Credentials: signed ${s.ai === 'generated' ? 'AI-generation' : 'AI-edit'} assertion (${s.aiSourceType}) by ${s.aiSigner || 'unnamed signer'}${s.aiAgent ? `, ${s.aiAgent}` : ''}`, strength: s.ai === 'generated' ? 'proof' : 'strong', c2pa: true } : null };
  }

  // Fold a validation result into the forensics report before the local verdict is computed.
  function apply(r, s) {
    const d = describe(s);
    r.c2paCheck = { ...s, line: d.line, simple: d.simple, limitation: d.limitation, observations: d.obs ? [d.obs] : [] };
    if (!r.ai) return r;
    const before = r.ai.verdict;
    const xmpAi = Object.entries(r.xmpFields || {}).some(([k, v]) => /DigitalSourceType/i.test(k) && /algorithmicMedia/i.test(String(v)));
    const fromManifest = x => /^C2PA \/ AIGC|^IPTC DigitalSourceType/.test(x.label) && !xmpAi;
    if (d.signal) {
      r.ai.signals = [d.signal, ...r.ai.signals.filter(x => !fromManifest(x))];
      if (s.aiAgent && !r.ai.generators.includes(s.aiAgent)) r.ai.generators.unshift(s.aiAgent);
    } else if (!s.ok && s.state === 'invalid') {
      // An AI label inside credentials that fail validation is still worth noting, but it is not proof.
      r.ai.signals = r.ai.signals.map(x => fromManifest(x) && x.strength === 'proof' ? { ...x, label: `${x.label} (inside Content Credentials that failed validation)`, strength: 'strong' } : x);
      if (s.tamper) r.notes.push('Content Credentials fail validation: the file was changed after it was signed.');
    }
    const proof = r.ai.signals.some(x => x.strength === 'proof'), strong = r.ai.signals.some(x => x.strength === 'strong');
    r.ai.verdict = proof ? 'confirmed' : strong ? 'likely' : r.ai.weak.length >= 2 ? 'possible' : r.ai.weak.length ? 'weak indicators' : 'none detected';
    const pts = v => ({ confirmed: 70, likely: 50, possible: 25 })[v] || 0;
    if (typeof r.suspicion === 'number' && before !== r.ai.verdict) r.suspicion = Math.max(0, Math.min(100, r.suspicion - pts(before) + pts(r.ai.verdict)));
    if (s.tamper && typeof r.suspicion === 'number') r.suspicion = Math.min(100, r.suspicion + 10);
    return r;
  }

  let sdk = null;
  function load() {
    sdk = sdk || import(SDK).then(async m => ({ m, c2pa: await m.createC2pa({ wasmSrc: WASM }) })).catch(e => { sdk = null; throw e; });
    return sdk;
  }
  const MIME = { JPEG: 'image/jpeg', PNG: 'image/png', WEBP: 'image/webp', HEIC: 'image/heic', AVIF: 'image/avif', GIF: 'image/gif', TIFF: 'image/tiff' };
  async function validate(file, format) {
    const run = (async () => {
      const { m, c2pa } = await load();
      const type = file.type || MIME[String(format || '').toUpperCase()] || 'image/jpeg';
      let reader;
      try { reader = await m.Reader.fromBlob(c2pa, type, file); }
      catch (e) { return { state: 'invalid', ok: false, actions: [], failures: ['manifest.unreadable'], tamper: false, readError: String(e && e.message || e).slice(0, 160) }; }
      if (!reader) return summarise(null);
      try { return summarise(await reader.manifestStore()); } finally { try { reader.free && reader.free(); } catch { /* already freed */ } }
    })();
    let timer;
    const timeout = new Promise((_, no) => { timer = setTimeout(() => no(new Error('timed out')), TIMEOUT_MS); });
    try { return await Promise.race([run, timeout]); }
    catch (e) { return { state: 'unavailable', ok: false, actions: [], failures: [], error: String(e && e.message || e).slice(0, 120) }; }
    finally { clearTimeout(timer); }
  }

  function details(f) {
    const s = f && f.c2paCheck, esc = (typeof window === 'object' && window.ScamBunker && window.ScamBunker.esc) || (x => String(x ?? '').replace(/[&<>"']/g, ch => `&#${ch.charCodeAt(0)};`));
    if (!s) return '';
    const badge = s.state === 'trusted' || s.state === 'valid' ? '<span class="w moderate">validated</span>' : s.state === 'invalid' ? '<span class="w strong">failed</span>' : '<span class="w weak">not checked</span>';
    const rows = [['Result', s.line], ['Validation state', s.state], ['Signer (certificate subject)', s.signer || '—'], ['Certificate issuer', s.issuer || '—'], ['Signed at', s.signedAt || '— (no trusted timestamp)'], ['Algorithm', s.alg || '—'], ['Certificate serial', s.serial || '—'],
      ['Claim generator', s.generator || '—'], ['Title in manifest', s.title || '—'], ['AI involvement declared', s.ai ? `${s.ai === 'generated' ? 'AI-generated' : 'AI-edited'} (${s.aiSourceType}${s.inheritedAi ? ', from an ingredient' : ''})` : s.state === 'unavailable' || s.readError ? 'unknown (couldn\u2019t check)' : 'none declared'],
      ['Trust list', s.trusted ? 'Signer is on a trust list' : 'Not checked against a trust list (signingCredential.untrusted is expected)'],
      ['Failure codes', (s.failures || []).join(', ') || 'none'], ['Ingredient failures', (s.ingredientFailures || []).join(', ') || 'none'], ['Passed checks', [...new Set(s.successes || [])].join(', ') || '—'], ['Informational', [...new Set(s.informational || [])].join(', ') || '—'],
      ['Manifests in store', String(s.manifests ?? '—')], ['Ingredients', String(s.ingredients ?? '—')], ['Validator', `c2pa-web ${VERSION} (run on this device; the image was not uploaded)`]];
    if (s.error) rows.push(['Error', s.error]);
    if (s.readError) rows.push(['Read error', s.readError]);
    const acts = (s.actions || []).map(a => `<li><b>${esc(a.action)}</b>${a.agent ? ` · ${esc(a.agent)}` : ''}${a.sourceType ? ` · source: ${esc(a.sourceType)}` : ''}${a.when ? ` · ${esc(a.when)}` : ''}${a.ai ? ` · <span class="w proof">AI ${esc(a.ai)}</span>` : ''}${a.description ? `<br>${esc(a.description)}` : ''}</li>`).join('');
    return `<section class="c2pa-check"><h3>Content Credentials (C2PA) ${badge}</h3><div class="kv">${rows.map(([k, v]) => `<div>${esc(k)}</div><div>${esc(v)}</div>`).join('')}</div>${acts ? `<h4>Recorded actions</h4><ul class="list">${acts}</ul>` : ''}</section>`;
  }

  const api = { VERSION, SDK, WASM, summarise, describe, apply, validate, details };
  if (typeof module === 'object' && module.exports) { module.exports = api; return; }
  window.ScamBunkerC2pa = api;

  const F = window.DeduceForensics;
  if (F && typeof F.analyze === 'function' && !F.analyze.c2paWrapped) {
    const orig = F.analyze.bind(F);
    F.analyze = async function (file, ...rest) {
      const r = await orig(file, ...rest);
      if (r && r.c2pa && file && typeof file.arrayBuffer === 'function') { try { apply(r, await validate(file, r.format)); } catch (e) { r.c2paCheck = { state: 'unavailable', ok: false, actions: [], failures: [], error: String(e && e.message || e).slice(0, 120), line: 'Content Credentials found but could not be checked', observations: [] }; } }
      return r;
    };
    F.analyze.c2paWrapped = true;
  }
  document.addEventListener('sb:case', e => {
    const c = e.detail, s = c && c.forensics && c.forensics.c2paCheck;
    if (s && s.simple && window.ScamBunker && window.ScamBunker.addReasons) window.ScamBunker.addReasons(c, [{ ...s.simple, source: 'content credentials' }]);
  });
})();
