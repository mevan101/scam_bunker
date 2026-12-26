// Scam Bunker — AI provider registry and ensemble (docs/PRODUCT.md "AI in the platform").
// Providers (on-device, browser-direct cloud, the local server) register here; the rule engine stays the explanation
// of record. AI scores are added as clearly labelled extra reasons and never as the only reason for a scam verdict.
// Pure helpers are exported as window.ScamBunkerAI for tests; the live registry is ScamBunker.ai.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;
  const KINDS = ['local', 'cloud'];
  const rank = p => p.kind === 'local' ? 0 : p.via === 'server' ? 1 : 2; // on-device, then the local app, then cloud
  const CAPS = ['classify', 'explain', 'vision'];
  const SCAMMY = ['Scam', 'Likely scam'];
  const WARN = ['Scam', 'Likely scam', 'Suspicious', 'Misleading / manipulated', 'Coordinated / inauthentic'];

  // ---------- Registry ----------
  function createRegistry() {
    const providers = new Map(); let preferred = null;
    function register(p) {
      if (!p || typeof p.id !== 'string' || !p.id || !p.label) throw new Error('ai.register needs { id, label, kind, capabilities, available }');
      if (!KINDS.includes(p.kind)) throw new Error(`ai.register: kind must be one of ${KINDS.join(', ')}`);
      const caps = (p.capabilities || []).filter(c => CAPS.includes(c));
      if (!caps.length) throw new Error('ai.register: at least one capability (classify, explain, vision)');
      if (caps.includes('classify') && typeof p.classify !== 'function') throw new Error('ai.register: classify capability needs classify()');
      if ((caps.includes('explain') || caps.includes('vision')) && typeof p.generate !== 'function') throw new Error('ai.register: explain needs generate()');
      const had = providers.has(p.id);
      providers.set(p.id, { available: async () => true, ...p, capabilities: caps, order: had ? providers.get(p.id).order : providers.size });
      return p.id;
    }
    const unregister = id => providers.delete(id);
    const get = id => providers.get(id) || null;
    const list = () => [...providers.values()].sort((a, b) => a.order - b.order).map(p => ({ id: p.id, label: p.label, kind: p.kind, via: p.via || 'browser', capabilities: [...p.capabilities], model: typeof p.model === 'function' ? p.model() : p.model || '' }));
    async function isAvailable(p) { try { return !!(await p.available()); } catch { return false; } }
    // Available providers for a capability: the preferred one first, then on-device, the local server, cloud.
    async function available(cap) {
      const all = [...providers.values()].filter(p => !cap || p.capabilities.includes(cap));
      const ok = (await Promise.all(all.map(isAvailable))).map((v, i) => v && all[i]).filter(Boolean);
      return ok.sort((a, b) => (b.id === preferred) - (a.id === preferred) || rank(a) - rank(b) || a.order - b.order);
    }
    const best = async cap => (await available(cap))[0] || null;
    const prefer = id => { if (id !== undefined) preferred = id || null; return preferred; };
    return { register, unregister, get, list, available, best, prefer };
  }

  // ---------- Ensemble ----------
  // weights (public/shared/ensemble-weights.json, produced by the benchmark):
  // { bias, rules, providers: { id: w }, kinds: { local|server|cloud: w }, default: w }. Logistic combination in logit space.
  const logit = p => { const q = Math.min(0.99, Math.max(0.01, p)); return Math.log(q / (1 - q)); };
  const sigmoid = z => 1 / (1 + Math.exp(-z));
  function ensemble(ruleScore, layers, weights) {
    const rule = Math.max(0, Math.min(100, +ruleScore || 0));
    const used = (layers || []).filter(l => l && Number.isFinite(l.scam));
    if (!weights || typeof weights !== 'object' || !Number.isFinite(+weights.rules)) return { method: 'rules', risk: Math.round(rule), prob: rule / 100, layers: used };
    let z = (+weights.bias || 0) + (+weights.rules) * logit(rule / 100);
    for (const l of used) {
      const w = weights.providers?.[l.id] ?? weights.kinds?.[l.kind] ?? weights.default ?? 0;
      z += (+w || 0) * logit(l.scam);
    }
    const prob = sigmoid(z);
    return { method: 'ensemble', risk: Math.round(prob * 100), prob, layers: used };
  }
  // The rule engine keeps the verdict of record: AI can move the risk number, can lift a clean result to "Suspicious"
  // at most, and can never make or unmake a scam verdict on its own.
  function guardVerdict(ruleVerdict, risk) {
    if (SCAMMY.includes(ruleVerdict)) return { verdict: ruleVerdict, risk: Math.max(risk, 50) };
    if (!WARN.includes(ruleVerdict) && risk >= 50) return { verdict: 'Suspicious', risk: Math.min(risk, 69) };
    return { verdict: ruleVerdict, risk: Math.min(risk, 69) };
  }

  // ---------- Plain, labelled reasons ----------
  // Raw model scores are not probabilities. They are shown as strength bands; thresholds come from the benchmark
  // (ensemble-weights.json "bands": { default|<provider id>: { weak, moderate, strong } }). Without calibration a
  // model can only ever give a weak hint.
  const UNCALIBRATED = { weak: 0.8 };
  function band(l, weights) {
    const cal = weights?.bands?.[l.id] || weights?.bands?.default || null, t = cal || UNCALIBRATED;
    const b = Number.isFinite(t.strong) && l.scam >= t.strong ? 'strong' : Number.isFinite(t.moderate) && l.scam >= t.moderate ? 'moderate' : Number.isFinite(t.weak) && l.scam >= t.weak ? 'weak' : 'none';
    return { band: b, calibrated: !!cal };
  }
  const PHRASE = { strong: 'also found strong signs of a scam', moderate: 'also found signs of a scam', weak: 'found some signs of a scam (a weak hint, not proof)', none: 'found no clear signs of a scam' };
  const where = l => l.kind === 'local' ? (l.via === 'server' ? 'on this computer' : 'on this device') : (l.via === 'server' ? 'online, through the local app' : 'online');
  const who = l => `${l.label || l.id}${l.model ? `, ${l.model}` : ''}`;
  function aiReasons(layers, ruleVerdict, weights) {
    const out = [], rulesFound = WARN.includes(ruleVerdict);
    for (const l of layers || []) {
      if (!Number.isFinite(l.scam)) continue;
      const { band: b } = band(l, weights);
      const weight = b === 'none' ? 'info' : rulesFound ? b : 'weak'; // never more than a weak sign on its own
      out.push({ weight, quote: '', source: `ai:${l.id}`, band: b,
        text: `AI check (${who(l)}, ${where(l)}): ${PHRASE[b]}.${l.reason && b !== 'none' ? ` It says: “${l.reason}”` : ''}` });
    }
    if (out.some(r => r.weight === 'weak') && !rulesFound) out.push({ weight: 'ok', quote: '', source: 'ai', text: 'None of the scam patterns we know matched. An AI score on its own is not enough to call something a scam.' });
    return out;
  }

  // Message text an AI may receive for a case, and whether it may be sent without a click.
  // Text read from a user's image (OCR, QR) is never sent automatically.
  const AUTO_INTAKES = ['text', 'url', 'example'];
  const autoAllowed = c => !!c && (!c.intake || AUTO_INTAKES.includes(c.intake.adapter));
  const caseText = c => [c?.text || '', c?.url ? `Link: ${c.url}` : ''].filter(Boolean).join('\n').trim();

  // A lead model's reply is untrusted (a fetched page can steer it), so it is kept as plain JSON data only: strings,
  // numbers, booleans, arrays and plain objects without prototype keys; risk and confidence become numbers 0-100.
  function plainData(x, depth = 0) {
    if (typeof x === 'string') return x.slice(0, 4000);
    if (typeof x === 'number') return Number.isFinite(x) ? x : null;
    if (typeof x === 'boolean' || x === null) return x;
    if (depth > 4 || typeof x !== 'object') return null;
    if (Array.isArray(x)) return x.slice(0, 50).map(v => plainData(v, depth + 1));
    const o = {};
    for (const [k, v] of Object.entries(x).slice(0, 60)) if (!['__proto__', 'constructor', 'prototype'].includes(k)) o[k] = plainData(v, depth + 1);
    return o;
  }
  const pct = (x, d) => { const n = typeof x === 'number' || (typeof x === 'string' && x.trim()) ? Number(x) : NaN; return Number.isFinite(n) ? Math.max(0, Math.min(100, Math.round(n))) : d; };
  function leadVerdict(raw, fallbackRisk) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw) || typeof raw.verdict !== 'string' || !raw.verdict.trim()) return null;
    const v = plainData(raw);
    return { ...v, verdict: v.verdict.trim().slice(0, 80), risk: pct(raw.risk, pct(fallbackRisk, 0)), confidence: pct(raw.confidence, undefined),
      observations: Array.isArray(v.observations) ? v.observations.filter(o => o && typeof o === 'object' && !Array.isArray(o)) : [] };
  }

  // ---------- Consent & truthful privacy copy (pure, exported for tests) ----------
  const CONSENT_KEY = 'scambunker.ai.consent';
  function consentKey(s) {
    if (!s || !s.ai || !s.provider) return '';
    return `server:${s.provider}:${s.local ? 'local' : 'remote'}`;
  }
  function readConsentMap(storage) {
    try { const raw = storage.getItem(CONSENT_KEY); const o = raw ? JSON.parse(raw) : {}; return o && typeof o === 'object' ? o : {}; } catch { return {}; }
  }
  function writeConsentMap(storage, map) {
    try { storage.setItem(CONSENT_KEY, JSON.stringify(map)); return true; } catch { return false; }
  }
  function isConsentedIn(storage, key) { return !!key && !!readConsentMap(storage)[key]; }
  function setConsentIn(storage, key, val) {
    if (!key) return false;
    const m = readConsentMap(storage);
    if (val) m[key] = true; else delete m[key];
    return writeConsentMap(storage, m);
  }

  // Truthful privacy wording and quiet status line for every state:
  // 1. no provider  2. server provider available but not consented  3. consented local (device or this computer)  4. consented remote
  function privacyCopy({ server, activeProviders = [], staticMode = false, serverConsented = false, agentsRan = false, handedOff = false } = {}) {
    const active = (activeProviders || []).filter(Boolean);
    const isLocalP = p => (typeof p.isLocal === 'function' ? p.isLocal() : p.kind === 'local');
    const remotePs = active.filter(p => !isLocalP(p));
    const serverLocalPs = active.filter(p => isLocalP(p) && p.via === 'server');
    const devicePs = active.filter(p => isLocalP(p) && p.via !== 'server');
    const handoffNote = handedOff ? ' You sent this case to claude.ai.' : '';
    const unconsentedServer = !staticMode && !!(server && server.ai) && !serverConsented;

    if (remotePs.length) {
      const names = remotePs.map(p => p.shortLabel || p.label || p.id).join(', ');
      return {
        state: 'remote',
        homePrivacy: `Free. Built-in checks run on your device. Because you turned on ${names}, message text (with contacts removed) leaves your device to ${names}.`,
        aiStatus: `AI check: ${names} (leaves this device)`,
        footerPrivacy: handedOff
          ? `Built-in checks ran on your device. You sent this case to claude.ai.`
          : `Built-in checks ran on your device. Message text (with contacts removed) can leave your device to ${names}.`,
      };
    }
    if (serverLocalPs.length) {
      return {
        state: 'local-computer',
        homePrivacy: 'Free and private. Checked on your device and with an AI model on this computer; nothing leaves your computer.',
        aiStatus: 'AI check: an AI model on this computer',
        footerPrivacy: handedOff
          ? `Checked on your device and with an AI model on this computer. You sent this case to claude.ai.`
          : `Checked on your device and with an AI model on this computer. Nothing left your computer.${agentsRan ? ' Agents on this computer reviewed it too.' : ''}`,
      };
    }
    if (devicePs.length) {
      return {
        state: 'on-device',
        homePrivacy: 'Free and private. Everything is checked on your device; nothing is uploaded.',
        aiStatus: 'AI check: on this device',
        footerPrivacy: handedOff
          ? `${staticMode ? 'Checked in your browser.' : 'Checked on your device.'} You sent this case to claude.ai.`
          : `${staticMode ? 'Checked in your browser.' : 'Checked on your device.'} Nothing was uploaded.`,
      };
    }
    if (unconsentedServer) {
      return {
        state: 'unconsented',
        homePrivacy: 'Free and private. Everything is checked on your device; nothing is uploaded.',
        aiStatus: 'AI check: off',
        footerPrivacy: handedOff
          ? 'Checked on your device. You sent this case to claude.ai.'
          : 'Checked on your device. Nothing was uploaded. AI check is off until you approve it.',
      };
    }
    return {
      state: 'off',
      homePrivacy: 'Free and private. Everything is checked on your device; nothing is uploaded.',
      aiStatus: 'AI check: off',
      footerPrivacy: handedOff
        ? `${staticMode ? 'Checked in your browser.' : 'Checked on your device.'} You sent this case to claude.ai.`
        : `${staticMode ? 'Checked in your browser.' : 'Checked on your device.'} Nothing was uploaded.`,
    };
  }

  root.ScamBunkerAI = { leadVerdict, createRegistry, ensemble, guardVerdict, aiReasons, band, autoAllowed, caseText, logit, sigmoid, KINDS, CAPS, consentKey, isConsentedIn, setConsentIn, privacyCopy };
  const SB = root.ScamBunker;
  if (typeof document === 'undefined' || !SB) return; // tests / no app

  // ---------- Live registry ----------
  const reg = createRegistry();
  let weights = null;
  const weightsReady = fetch('shared/ensemble-weights.json', { cache: 'no-store' }).then(r => r.ok ? r.json() : null).then(w => { weights = w && typeof w === 'object' ? w : null; }).catch(() => { weights = null; });
  try { reg.prefer(localStorage.getItem('scambunker.ai.prefer') || null); } catch { }
  function prefer(id) { if (id !== undefined) { try { id ? localStorage.setItem('scambunker.ai.prefer', id) : localStorage.removeItem('scambunker.ai.prefer'); } catch { } } const p = reg.prefer(id); if (id !== undefined) document.dispatchEvent(new CustomEvent('sb:ai-change')); return p; }
  const register = p => { const id = reg.register(p); document.dispatchEvent(new CustomEvent('sb:ai-change')); return id; };
  const unregister = id => { const r = reg.unregister(id); document.dispatchEvent(new CustomEvent('sb:ai-change')); return r; };

  const isServerConsented = () => {
    try { return isConsentedIn(localStorage, consentKey(SB.server())); } catch { return false; }
  };
  const setServerConsent = val => {
    const k = consentKey(SB.server());
    if (!k) return false;
    try { setConsentIn(localStorage, k, !!val); } catch { }
    document.dispatchEvent(new CustomEvent('sb:ai-change'));
    return !!val;
  };
  root.ScamBunkerAI.isServerConsented = isServerConsented;
  root.ScamBunkerAI.setServerConsent = setServerConsent;

  // ---------- Consent before case content goes to a provider that needs approval ----------
  // The same dialog and redaction as the claude.ai handoff (public/handoff.js).
  // Remote providers always ask; server-configured providers (including localhost/127.0.0.1) ask on first use
  // and remember consent per provider in localStorage.
  const remote = p => !p || (typeof p.isLocal === 'function' ? !p.isLocal() : p.kind !== 'local');
  const HO = () => root.ScamBunkerHandoff;
  async function askToSend(c, p, build, extra, photo) {
    const needsFirstConsent = !!(p && p.needsConsent && !p.consented?.());
    if (!remote(p) && !needsFirstConsent) return { redact: false };
    const X = HO(); if (!X || !X.consent) throw new Error('Could not open the send dialog, so nothing was sent.');
    const notes = [...(extra || [])];
    if (!remote(p) && needsFirstConsent) {
      notes.push('Nothing leaves your computer. Your choice is remembered for this provider; you can change it anytime in AI settings.');
    } else if (needsFirstConsent) {
      notes.push('Your message text leaves this device. Your choice is remembered for this provider; you can change it anytime in AI settings.');
    }
    const o = await X.consent({ case: c, to: p.label, build, extra: notes, photo });
    if (!o) throw new Error(X.COPY['consent.cancelled']);
    if (needsFirstConsent && typeof p.setConsented === 'function') p.setConsented(true);
    return o;
  }

  // ---------- Classify a case ----------
  // Automatic checks go only to providers the user has consented to / turned on; server-configured providers stay off
  // until approved via the consent dialog. "Check it with AI" asks first and supports Cancel + timeout.
  let classifyCtrl = null;
  async function classifyCase(c, { manual = false } = {}) {
    const text = caseText(c); if (!text) return null;
    const allPs = (await reg.available('classify')).slice(0, 3);
    if (!allPs.length) return null;
    const consentedPs = allPs.filter(p => !p.needsConsent || p.consented?.());
    if (!manual) {
      if (!consentedPs.length) {
        c.ai = { ...(c.ai || {}), needsConsent: true, running: false, layers: [], errors: [] };
        showLayers(c); syncSimplePrivacy();
        return null;
      }
      if (!autoAllowed(c)) { c.ai = { ...(c.ai || {}), held: true, running: false, layers: [], errors: [] }; showLayers(c); syncSimplePrivacy(); return null; }
    }
    const ps = manual ? allPs : consentedPs;
    await weightsReady;
    const X = HO(), needAsk = ps.filter(p => remote(p) || (p.needsConsent && !p.consented?.()));
    let redact = true;
    if (manual && needAsk.length) {
      const anyRemote = needAsk.some(remote);
      const label = needAsk.map(p => p.label).join(', ');
      const extra = [anyRemote ? 'Your message text leaves this device. Your choice is remembered for this provider; you can change it anytime in AI settings.' : 'Nothing leaves your computer. Your choice is remembered for this provider; you can change it anytime in AI settings.'];
      const o = await askToSend(c, { label, kind: anyRemote ? 'cloud' : 'local', needsConsent: true, consented: () => false }, async x => x.redact ? X.redactText(text) : text, extra);
      redact = o.redact;
      needAsk.forEach(p => { if (p.needsConsent && typeof p.setConsented === 'function') p.setConsented(true); });
    }
    const redactedIds = new Set(manual && redact ? needAsk.map(p => p.id) : []);
    const toSend = p => (remote(p) || redactedIds.has(p.id)) ? (redact ? X?.redactText?.(text) : text) : text;
    if (classifyCtrl) { try { classifyCtrl.abort(); } catch { } }
    const ctrl = new AbortController();
    classifyCtrl = ctrl;
    const asking = ps.map(p => p.label).join(', ');
    c.ai = { running: true, asking, held: false, needsConsent: false, cancelled: false, timedOut: false, layers: [], errors: [] };
    showLayers(c); syncSimplePrivacy();
    const res = await Promise.allSettled(ps.map(p => {
      const t = toSend(p);
      return t ? p.classify(t, { lang: c.heuristics?.lang, signal: ctrl.signal, timeoutMs: 30000 }) : Promise.reject(new Error('Not sent: the privacy filter did not load.'));
    }));
    if (ctrl.signal.aborted) {
      if (classifyCtrl === ctrl) classifyCtrl = null;
      c.ai = { running: false, cancelled: true, layers: [], errors: [] };
      showLayers(c); syncSimplePrivacy();
      return c.ai;
    }
    if (classifyCtrl === ctrl) classifyCtrl = null;
    const layers = [], errors = [];
    let timedOut = false;
    res.forEach((r, i) => {
      const p = ps[i], model = typeof p.model === 'function' ? p.model() : p.model || r.value?.model || '';
      if (r.status === 'fulfilled' && r.value && Number.isFinite(r.value.scam)) layers.push({ id: p.id, label: p.label, kind: p.kind, via: p.via, model: r.value.model || model, scam: r.value.scam, labels: r.value.labels || {}, reason: r.value.reason || '' });
      else {
        const isTimeout = r.reason?.code === 'timeout' || r.reason?.code === 'ai_timeout' || /didn't answer in time|took too long/i.test(r.reason?.message || '');
        if (isTimeout) timedOut = true;
        errors.push({ id: p.id, label: p.label, timeout: isTimeout, message: isTimeout ? "The AI didn't answer in time. Your result above is from the built-in checks." : (r.reason?.message || 'No usable answer') });
      }
    });
    const base = c.local || {}, rule = c.heuristics?.score ?? base.risk ?? 0;
    const combined = ensemble(rule, layers, weights);
    c.ai = { running: false, timedOut, layers, errors, method: combined.method, rules: rule, risk: combined.risk };
    if (combined.method === 'ensemble' && c.local && !c.local.aiAdjusted) {
      const g = guardVerdict(c.local.verdict, combined.risk);
      c.local = { ...c.local, risk: g.risk, verdict: g.verdict, aiAdjusted: true, ruleRisk: c.local.risk, ruleVerdict: c.local.verdict };
    }
    showLayers(c); syncSimplePrivacy();
    const reasons = aiReasons(layers, (c.local || {}).ruleVerdict || base.verdict, weights);
    if (reasons.length && typeof SB.addReasons === 'function') SB.addReasons(c, reasons);
    else if (combined.method === 'ensemble') SB.renderAll();
    return c.ai;
  }

  function cancelClassify() {
    if (classifyCtrl) { try { classifyCtrl.abort(); } catch { } classifyCtrl = null; }
    if (SB.current && SB.current.ai && SB.current.ai.running) {
      SB.current.ai = { ...SB.current.ai, running: false, cancelled: true };
      showLayers(SB.current); syncSimplePrivacy();
    }
  }

  // ---------- Investigator: each layer's score and model ----------
  function showLayers(c) {
    const verdict = document.getElementById('verdict'); if (!verdict) return;
    let box = document.getElementById('ai-layers');
    if (!box) { box = document.createElement('div'); box.id = 'ai-layers'; box.className = 'callout'; box.setAttribute('role', 'status'); verdict.after(box); }
    if (c !== SB.current || !c.ai) { box.hidden = true; return; }
    const a = c.ai, esc = SB.esc; box.hidden = false;
    if (a.needsConsent) { box.innerHTML = `<b>AI check is off.</b> Nothing was sent to an AI provider. <button type="button" class="link" data-ai-classify>Check it with AI</button> <span class="muted">(asks before sending)</span>`; return; }
    if (a.held) { box.innerHTML = `<b>AI check not run.</b> This text was read from an image, so it is not sent anywhere automatically. <button type="button" class="link" data-ai-classify>Check it with AI</button>`; return; }
    if (a.running) { box.innerHTML = `<b>AI check:</b> asking ${esc(a.asking || 'AI')}… <button type="button" class="link" data-ai-cancel>Cancel</button>`; return; }
    if (a.cancelled) { box.innerHTML = `<b>AI check cancelled.</b> Your result above is from the built-in checks. <button type="button" class="link" data-ai-classify>Try again</button>`; return; }
    if (a.timedOut && !a.layers.length) { box.innerHTML = `<b>AI check:</b> The AI didn’t answer in time. Your result above is from the built-in checks. <button type="button" class="link" data-ai-classify>Try again</button>`; return; }
    const rows = [`Rules: ${a.rules}/100`, ...a.layers.map(l => { const b = band(l, weights); return `${esc(who(l))} (${esc(where(l))}): ${b.band === 'none' ? 'no clear signs' : `${b.band} signs`} (${b.calibrated ? 'calibrated band' : `uncalibrated model score ${l.scam.toFixed(2)}`})`; })];
    box.innerHTML = `<b>AI check</b> · ${rows.join(' · ')} · ${a.method === 'ensemble' ? `combined risk ${a.risk}/100 (benchmark weights)` : 'risk is the rule score (no benchmark weights yet)'}${a.errors.length ? `<br>${a.errors.map(e => `${esc(e.label)}: ${esc(e.message)}`).join('<br>')}` : ''}`;
  }

  // ---------- Simple mode: truthful privacy wording + quiet "AI check: ..." status line ----------
  // Hooks into Simple mode DOM without editing public/simple.js.
  // The status and home lines in the visitor's language, chosen by the same state as the English copy.
  const STATE_KEY = { remote: 'remote', 'local-computer': 'computer', 'on-device': 'device', unconsented: 'off', off: 'off' };
  const localCopy = (copy, names) => {
    const I = root.ScamBunkerI18n; if (!I) return copy;
    const k = STATE_KEY[copy.state] || 'off';
    return { ...copy, aiStatus: I.tx(`ai.status.${k}`, copy.aiStatus, { names }), homePrivacy: I.tx(['remote', 'computer'].includes(k) ? `ai.home.${k}` : 'home.privacy', copy.homePrivacy, { names }) };
  };
  let syncSeq = 0;
  async function syncSimplePrivacy() {
    const seq = ++syncSeq;
    const s = SB.server();
    const allPs = await reg.available('classify');
    if (seq !== syncSeq) return;
    const activePs = allPs.filter(p => !p.needsConsent || p.consented?.());
    const c = SB.current;
    const agentsRan = !!(c && Object.entries(c.agents || {}).some(([k, a]) => k !== 'heuristics' && k !== 'metadata' && a && (a.status === 'done' || a.status === 'run')));
    const handedOff = !!(c && root.ScamBunkerHandoff?.wasSent?.(c));
    const names = activePs.filter(p => !(typeof p.isLocal === 'function' ? p.isLocal() : p.kind === 'local')).map(p => p.shortLabel || p.label || p.id).join(', ');
    const copy = localCopy(privacyCopy({ server: s, activeProviders: activePs, staticMode: SB.isStatic(), serverConsented: isServerConsented(), agentsRan, handedOff }), names);

    // 1. Simple home privacy line + quiet AI status line
    const homePriv = document.querySelector('#simple .s-privacy:not(.s-share-hint)');
    if (homePriv) {
      const span = homePriv.querySelector('span');
      if (span) span.textContent = copy.homePrivacy;
      let st = document.getElementById('s-ai-status');
      if (!st) {
        st = document.createElement('p');
        st.id = 's-ai-status';
        st.className = 's-quiet s-ai-status';
        st.setAttribute('role', 'status');
        st.setAttribute('aria-live', 'polite');
        st.style.marginTop = '4px';
        homePriv.after(st);
      }
      st.textContent = copy.aiStatus;
      st.hidden = copy.state === 'off' || copy.state === 'unconsented'; // nothing to say on the home page while AI is off
    }

    // 2. Simple result footer: truthful privacy wording + live AI status / Cancel / timeout
    const foot = document.querySelector('#s-result .s-foot');
    if (foot && c) {
      const esc = SB.esc;
      const quiet = foot.querySelector('p.s-quiet:not(#s-result-ai-status)');
      if (quiet) {
        const isEn = (root.ScamBunkerI18n?.lang?.() || 'en') === 'en';
        if (isEn || copy.state === 'remote' || copy.state === 'local-computer' || copy.state === 'unconsented') {
          quiet.textContent = copy.footerPrivacy;
        }
      }
      let rst = document.getElementById('s-result-ai-status');
      if (!rst) {
        rst = document.createElement('p');
        rst.id = 's-result-ai-status';
        rst.className = 's-ai-status';
        rst.style.cssText = 'color:var(--muted);font-size:var(--fs-sm);margin:6px 0 0';
        rst.setAttribute('role', 'status');
        rst.setAttribute('aria-live', 'polite');
        foot.appendChild(rst);
      }
      const a = c.ai;
      const teamOn = !!SB.serverTeamRunning?.();
      const aiOn = !!(a && a.running);
      if (teamOn && aiOn) {
        rst.innerHTML = `AI check: asking ${esc(a.asking || 'AI')}… <button type="button" class="link" data-ai-cancel>Cancel</button> · The agent team is working… <button type="button" class="link" data-server-team-cancel>Cancel</button>`;
      } else if (teamOn) {
        rst.innerHTML = `The agent team is working… <button type="button" class="link" data-server-team-cancel>Cancel</button>`;
      } else if (aiOn) {
        rst.innerHTML = `AI check: asking ${esc(a.asking || 'AI')}… <button type="button" class="link" data-ai-cancel>Cancel</button>`;
      } else if (a && a.cancelled) {
        rst.innerHTML = `AI check cancelled. Your result above is from the built-in checks. <button type="button" class="link" data-ai-classify>Try again</button>`;
      } else if (a && a.timedOut && !a.layers?.length) {
        rst.innerHTML = `The AI didn’t answer in time. Your result above is from the built-in checks. <button type="button" class="link" data-ai-classify>Try again</button>`;
      } else if (a && a.errors?.length && !a.layers?.length) {
        rst.innerHTML = `${esc(a.errors[0].message)} <button type="button" class="link" data-ai-classify>Try again</button>`;
      } else if (a && a.needsConsent) {
        rst.innerHTML = `${esc(copy.aiStatus)} · <button type="button" class="link" data-ai-classify>Check it with AI</button>`;
      } else {
        rst.textContent = copy.aiStatus;
      }
    }
  }

  // Observe #s-result so every time public/simple.js re-renders a result, the privacy & AI status lines stay truthful.
  const sResultEl = document.getElementById('s-result');
  if (sResultEl && typeof MutationObserver === 'function') {
    new MutationObserver(() => { syncSimplePrivacy(); }).observe(sResultEl, { childList: true });
  }

  document.addEventListener('click', e => {
    if (e.target.closest('[data-ai-cancel]')) { e.preventDefault(); cancelClassify(); return; }
    if (e.target.closest('[data-ai-classify]') && SB.current) classifyCase(SB.current, { manual: true }).catch(err => SB.toast(err.message));
  });
  document.addEventListener('sb:ready', () => { syncSimplePrivacy(); });
  document.addEventListener('sb:ai-change', () => { syncSimplePrivacy(); });
  document.addEventListener('sb:lang', () => { syncSimplePrivacy(); });
  document.addEventListener('sb:handoff', () => { syncSimplePrivacy(); });
  document.addEventListener('sb:case-complete', () => { syncSimplePrivacy(); });
  document.addEventListener('sb:team-change', () => { syncSimplePrivacy(); });
  document.addEventListener('sb:case', e => { showLayers(e.detail); syncSimplePrivacy(); classifyCase(e.detail).catch(err => console.warn('AI check failed', err)); });
  document.addEventListener('sb:case-open', () => { showLayers(SB.current || {}); syncSimplePrivacy(); });

  // ---------- Explain and the agent team through any provider ----------
  async function explain(c, provider) {
    const P = root.ScamBunkerAIPrompt, p = provider || await reg.best('explain'); if (!p || !c) return null;
    const v = c.final || c.local || {};
    const findings = (v.observations || []).slice(0, 8).map(o => `- ${o.fact}: ${o.inference} (${o.weight})`).join('\n');
    const prompt = r => { const m = `MESSAGE\n"""${caseText(c).slice(0, P.MAX_TEXT)}"""\n\nRULE ENGINE VERDICT: ${v.verdict} (risk ${v.risk}/100)\nFINDINGS\n${findings || '- none'}`; return r ? HO().redactText(m) : m; };
    const { redact } = await askToSend(c, p, async o => prompt(o.redact));
    return p.generate(prompt(redact), { system: P.EXPLAIN_SYSTEM, maxTokens: 500 });
  }

  let teamBusy = false;
  async function runTeam(c, provider, onStep, opts = {}) {
    const PR = root.ScamBunkerPrompt, p = provider || await reg.best('explain');
    const signal = opts.signal;
    if (!c || !p || !PR) throw new Error('No AI model is turned on. Open AI settings to add one.');
    if (teamBusy) throw new Error('The agent team is already working on a case.');
    teamBusy = true;
    const step = m => { try { onStep && onStep(m); } catch { } };
    const finish = fresh => {
      document.dispatchEvent(new CustomEvent('sb:case-complete', { detail: c }));
      try { // update this case's saved entry in place so reopening it shows the new reports (and verdict, if any)
        const list = SB.store.get('scambunker.cases', []), i = list.findIndex(x => x.id === c.id);
        if (i >= 0) { list[i] = { ...list[i], agents: c.agents, ...(fresh ? { final: fresh, verdict: fresh.verdict, risk: fresh.risk, headline: fresh.headline || list[i].headline } : {}) }; SB.store.set('scambunker.cases', list); }
      } catch { }
      return fresh;
    };
    try {
      // The local app's own team (/api/agent, /api/lead: its lead model, the fetched page, the video, the photo).
      if (p.via === 'server' && SB.serverTeam && SB.teamCase) {
        const all = SB.teamCase(c), { imageData, ...rest } = all, X = HO();
        const { redact } = await askToSend(c, p, async o => JSON.stringify(o.redact ? X.redactDeep(rest) : rest, null, 2), [], !!imageData);
        const prev = c.final;
        step(`The agent team is working (${p.label})…`);
        // Contacts visible in a photo can't be removed from its pixels, so with removal on the photo is not sent.
        await SB.serverTeam(c, redact ? X.redactDeep(rest) : all, { signal });
        if (signal?.aborted) throw Object.assign(new Error('Agent team cancelled. Your result above is from the built-in checks.'), { code: 'cancelled' });
        return finish(c.final !== prev ? c.final : null);
      }
      const F = root.DeduceForensics, h = c.heuristics || {};
      const caseData = { persona: c.persona, platform: c.platform, url: c.url, text: c.text,
        heuristics: { score: h.score, verdict: h.verdict, category: h.category, hits: (h.hits || []).map(x => `${x.category}: ${x.label} ["${x.match}"]`), links: h.links, coordination: h.coordination, entities: h.entities, platform: h.platform },
        forensics: (() => { try { return c.forensics && F?.summarize && c.forensics.exif && c.forensics.segments ? F.summarize(c.forensics) : null; } catch { return null; } })(), corroboration: c.corroboration, ...(c.caseExtras || {}) };
      const fileOf = r => PR.caseFileText(r ? HO().redactDeep(caseData) : caseData, root.ScamBunkerClaims?.caseFileSections);
      const { redact } = await askToSend(c, p, async o => fileOf(o.redact));
      const file = fileOf(redact);
      const roster = ['scam', 'osint', 'factcheck']; if (c.forensics) roster.unshift('forensics');
      roster.forEach(a => { c.agents[a] = { status: 'wait' }; }); c.agents.lead = { status: 'wait' }; SB.renderAll();
      const reports = [];
      let fresh = null;
      const stillOn = async () => { try { return !!(await p.available()); } catch { return false; } };
      for (const a of roster) { // one at a time: free tiers allow only a few requests a minute
        if (signal?.aborted) { c.agents[a] = { status: 'err', report: 'Cancelled.' }; continue; }
        if (!await stillOn()) { c.agents[a] = { status: 'err', report: `${p.label} was turned off, so nothing more was sent.` }; continue; }
        c.agents[a] = { status: 'run' }; SB.renderAll(); step(`${PR.AGENTS[a].name} is working (${p.label})…`);
        try { const report = await p.generate(`CASE FILE\n\n${file}\n\nWrite your specialist report: findings with evidence, confidence per finding, and open questions. Under 400 words. Plain text, short headed sections.`, { system: PR.AGENTS[a].brief, maxTokens: 1400, signal, timeoutMs: 90000 }); c.agents[a] = { status: 'done', report }; reports.push({ name: PR.AGENTS[a].name, report }); }
        catch (e) { c.agents[a] = { status: 'err', report: e.message }; }
        SB.renderAll();
      }
      if (signal?.aborted) { c.agents.lead = { status: 'err', report: 'Cancelled.' }; SB.renderAll(); throw Object.assign(new Error('Agent team cancelled. Your result above is from the built-in checks.'), { code: 'cancelled' }); }
      if (!reports.length) { c.agents.lead = { status: 'err', report: 'No specialist report came back, so the lead investigator did not run.' }; SB.renderAll(); throw new Error(c.agents[roster[0]].report || 'No specialist report came back.'); }
      if (!await stillOn()) { c.agents.lead = { status: 'err', report: `${p.label} was turned off, so nothing more was sent.` }; SB.renderAll(); throw new Error(`${p.label} was turned off, so the agent team stopped.`); }
      c.agents.lead = { status: 'run' }; SB.renderAll(); step(`The lead investigator is writing the verdict (${p.label})…`);
      try {
        const raw = await p.generate(`CASE FILE\n\n${file}\n\nSPECIALIST REPORTS\n\n${reports.map(r => `=== ${r.name} ===\n${r.report}`).join('\n\n')}`, { system: PR.LEAD_BRIEF, maxTokens: 2500, signal, timeoutMs: 90000 });
        if (signal?.aborted) { c.agents.lead = { status: 'err', report: 'Cancelled.' }; SB.renderAll(); throw Object.assign(new Error('Agent team cancelled. Your result above is from the built-in checks.'), { code: 'cancelled' }); }
        let parsed = null; try { parsed = JSON.parse(raw.slice(raw.indexOf('{'), raw.lastIndexOf('}') + 1)); } catch { }
        const lv = leadVerdict(parsed, (c.local || {}).risk);
        if (lv) { fresh = { ...lv, source: p.label }; c.final = fresh; c.agents.lead = { status: 'done', report: String(lv.deduction ?? '') }; }
        else c.agents.lead = { status: 'done', report: raw };
      } catch (e) {
        if (signal?.aborted || e?.code === 'cancelled') { c.agents.lead = { status: 'err', report: 'Cancelled.' }; SB.renderAll(); throw Object.assign(new Error('Agent team cancelled. Your result above is from the built-in checks.'), { code: 'cancelled' }); }
        c.agents.lead = { status: 'err', report: e.message };
      }
      SB.renderAll();
      return finish(fresh);
    } finally { teamBusy = false; }
  }

  SB.ai = { register, unregister, list: reg.list, get: reg.get, available: reg.available, best: reg.best, prefer, ensemble, guardVerdict, classifyCase, cancelClassify, explain, runTeam, isServerConsented, setServerConsent, weights: () => weights, busy: () => teamBusy };
  document.dispatchEvent(new CustomEvent('sb:ai-ready', { detail: SB.ai }));
})();
