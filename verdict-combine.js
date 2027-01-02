// Scam Bunker: one verdict for both modes. The Investigator verdict (c.local / c.final) absorbs the findings that other
// checks report as plain reasons (sender check, link structure, timeline contradictions, provenance, image), with their
// honest strengths, so Simple and Investigator mode never disagree about the same case. Upgrade-only: a module signal can
// raise the verdict and risk, never lower them. Pure `combine` is unit-tested in node (test/investigator-qa.test.js).
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;
  const RANKW = { proof: 4, strong: 3, moderate: 2, weak: 1 };
  const CALM = ['No strong red flags', 'Likely legitimate', 'Insufficient evidence', 'Warning sign'];
  const FLOOR = { 1: 25, 2: 35, 3: 50, 4: 60 };
  // Reasons about the picture or video itself point to "misleading media", not to a scam.
  const MEDIA = r => /^reason\.(recycled|tl\.|c2pa|ai\.|edited|vid)/.test(r.key || '') || /^(image|timeline|video|content credentials)$/i.test(r.source || '');
  const short = (s, n = 90) => { s = String(s || '').replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

  // Signals the verdict must reflect: the same list Simple mode shows (ScamBunkerPlain.plainReasons), plus every module reason.
  function signals(c, P) {
    const out = [];
    let plain = []; try { plain = P && P.plainReasons ? P.plainReasons(c) : []; } catch { plain = []; }
    plain.forEach(r => { if (RANKW[r.weight]) out.push({ weight: r.weight, text: r.text, quote: r.quote, media: MEDIA(r), source: r.source }); });
    (c.simpleReasons || []).forEach(r => { if (RANKW[r.weight || 'moderate']) out.push({ weight: r.weight || 'moderate', text: r.text, quote: r.quote || '', media: MEDIA(r), source: r.source || 'module', module: true }); });
    (((c.heuristics || {}).links) || []).filter(l => l.risk >= 15 && l.risk < 25 && (l.flags || []).length).forEach(l => out.push({ weight: 'moderate', text: l.flags[0], quote: l.host || l.url, media: false, source: 'links', link: true }));
    return out;
  }

  // v: the verdict object (mutated). base: the verdict as the local engines first produced it. text: { headlineFor, adviceFor }.
  function combine(c, v, base, sigs, text = {}) {
    if (!v || !base) return false;
    const before = JSON.stringify([v.verdict, v.category, v.risk, v.headline, v.advice, v.deduction, (v.observations || []).length]);
    Object.assign(v, { verdict: base.verdict, category: base.category, risk: base.risk, headline: base.headline, advice: base.advice, deduction: base.deduction });
    v.observations = (v.observations || []).filter(o => !o.combined);
    const top = Math.max(0, ...sigs.map(s => RANKW[s.weight] || 0));
    if (top) {
      // A moderate sign about the picture means "misleading media"; a moderate message or link sign stays a warning sign
      // (Simple mode's own wording), and only strong or proof signals make it "Suspicious".
      const scamLike = sigs.some(s => RANKW[s.weight] && !s.media), mediaTop = Math.max(0, ...sigs.filter(s => s.media).map(s => RANKW[s.weight] || 0));
      const name = top >= 3 && scamLike ? 'Suspicious' : mediaTop >= 2 ? 'Misleading / manipulated' : 'Warning sign';
      if (CALM.includes(base.verdict)) {
        v.verdict = name;
        v.category = top === 1 ? 'Weak warning sign' : name !== 'Misleading / manipulated' ? (base.category && !/^(none|clean|camera original|metadata stripped)$/i.test(base.category) ? base.category : 'Warning signs from other checks') : 'Image or video out of context';
        if (text.headlineFor) v.headline = text.headlineFor(v.verdict, v.category, c);
        if (text.adviceFor) v.advice = text.adviceFor(v.verdict);
      }
      v.risk = Math.min(100, Math.max(+base.risk || 0, FLOOR[top]));
      // Evidence chain: module findings that the local engines did not list themselves.
      const have = new Set(v.observations.map(o => String(o.inference)));
      const add = sigs.filter(s => (s.module || s.link) && !have.has(String(s.text)));
      const seen = new Set();
      add.forEach(s => { if (seen.has(s.text)) return; seen.add(s.text); v.observations.push({ fact: s.quote ? short(s.quote, 60) : `Check: ${s.source}`, inference: s.text, weight: s.weight === 'proof' ? 'strong' : s.weight, combined: true }); });
      if (add.length) v.observations = v.observations.filter(o => o.fact !== 'No pattern matched');
      if (v.verdict !== base.verdict) {
        const nothing = /I see nothing that matches a known deception pattern\.[^]*?trust\./;
        const why = sigs.slice().sort((a, b) => RANKW[b.weight] - RANKW[a.weight]).map(s => s.text).filter((x, i, a) => a.indexOf(x) === i).slice(0, 2).map(x => short(x, 140).replace(/\.?$/, '.')).join(' ');
        const lead = `The other checks in this case found ${top === 1 ? 'a weak warning sign' : top === 2 ? 'moderate warning signs' : 'strong warning signs'}: ${why}`;
        v.deduction = String(base.deduction || '').replace(nothing, '').trim();
        v.deduction = (v.deduction ? v.deduction + ' ' : '') + lead + (top === 1 ? ' On its own that is not enough to call it a scam, but verify it through a channel you trust before you act.' : ' Treat it with caution until it is verified independently.');
      }
    }
    return JSON.stringify([v.verdict, v.category, v.risk, v.headline, v.advice, v.deduction, (v.observations || []).length]) !== before;
  }

  // Other modules may also change the verdict (sender check, video): whatever differs from what this module last wrote
  // becomes the new base.
  const state = new WeakMap();
  const snap = v => JSON.stringify([v.verdict, v.category, +v.risk || 0, v.headline, v.advice, v.deduction]);
  const baseOf = v => {
    const st = state.get(v);
    if (!st || st.out !== snap(v)) state.set(v, { base: { verdict: v.verdict, category: v.category, risk: +v.risk || 0, headline: v.headline, advice: v.advice, deduction: v.deduction } });
    return state.get(v);
  };
  function apply(c) {
    if (!c) return false;
    const P = root.ScamBunkerPlain, text = (root.ScamBunker && root.ScamBunker.verdictText) || {}, sigs = signals(c, P);
    let changed = false;
    [c.local, c.final].forEach(v => { if (!v || typeof v !== 'object') return; const st = baseOf(v); changed = combine(c, v, st.base, sigs, text) || changed; st.out = snap(v); });
    return changed;
  }

  const api = { combine, signals, apply, CALM };
  root.ScamBunkerVerdict = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof document === 'undefined' || !root.ScamBunker) return;

  // ======================= UI =======================
  const SB = root.ScamBunker;
  function persist(c) {
    const v = c.final || c.local, list = SB.store.get('scambunker.cases', []), x = list.find(i => i.id === c.id); if (!x || !v) return;
    if (x.verdict === v.verdict && x.risk === v.risk && x.headline === v.headline) return;
    Object.assign(x, { verdict: v.verdict, risk: v.risk, headline: v.headline, local: c.local, final: c.final || null }); SB.store.set('scambunker.cases', list);
  }
  // Module reasons arrive through ScamBunker.addReasons (public/simple.js): fold them into the verdict, then re-render both views.
  const orig = SB.addReasons;
  if (typeof orig === 'function') SB.addReasons = (c, list) => { orig(c, list); if (c && apply(c)) { persist(c); if (c === SB.current) { SB.renderAll(); orig(c, []); } } };
  document.addEventListener('sb:case-complete', e => { const c = e.detail; if (c && apply(c)) { if (c === SB.current) { SB.renderAll(); orig && orig(c, []); } } if (c) queueMicrotask(() => persist(c)); });
})();
