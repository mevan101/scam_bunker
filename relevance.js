// Show only what works for this case. Report tabs with nothing to show stay hidden until they become relevant
// (Image lab needs an image, Claims needs a checkable claim or an earlier-case match, Timeline needs a dated item, Events needs a listing
// or the "Event overlap" button). Video lab, Provenance and Contact hide themselves in their own modules.
(() => {
  const SB = window.ScamBunker; if (!SB) return;
  const $ = s => document.querySelector(s);
  let eventsOpened = false;
  const listings = () => { try { return SB.store.get('scambunker.events', []).length; } catch { return 0; } };
  const timelineRows = c => { try { return window.ScamBunkerTimeline?.rowsFor ? window.ScamBunkerTimeline.rowsFor(c).length : 1; } catch { return 1; } };
  const rules = {
    image: c => !!(c && c.forensics),
    claims: c => { const f = c && c.factcheck; return (c && c.similar || []).length > 0 || (!!f && (f.status === 'run' || !!f.error || (f.claims || []).length > 0)); },
    timeline: c => !!c && timelineRows(c) > 0,
    events: () => eventsOpened || listings() > 0,
  };
  function apply() {
    const c = SB.current, simple = typeof SB.mode === 'function' && SB.mode() === 'simple';
    for (const [tab, show] of Object.entries(rules)) {
      const b = document.getElementById('tab-' + tab); if (!b) continue;
      const on = !simple && show(c);
      b.hidden = !on;
      if (!on && b.getAttribute('aria-selected') === 'true') SB.showTab('deduction');
    }
  }
  const later = () => setTimeout(apply, 0);
  ['sb:ready', 'sb:mode', 'sb:case', 'sb:case-complete', 'sb:case-open', 'sb:provenance', 'sb:similar'].forEach(ev => document.addEventListener(ev, later));
  document.addEventListener('click', e => {
    if (e.target.closest('#btn-events')) { eventsOpened = true; apply(); }
    else if (e.target.closest('#history-list .hist, #ev-clear, #ev-demo, #ev-form button')) setTimeout(apply, 50);
  });
  document.addEventListener('submit', () => setTimeout(apply, 50));
  const count = $('#tab-events .count'), claims = $('#claims-count');
  [count, claims].forEach(n => n && new MutationObserver(apply).observe(n, { childList: true, characterData: true, subtree: true }));
  apply();
})();
