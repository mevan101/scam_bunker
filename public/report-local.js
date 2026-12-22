// Scam Bunker — local "Where to report" for Simple mode (docs/COMPETITORS.md section 4, item 3).
// Picks the country from the device time zone (Asia/Dhaka → Bangladesh), shows "Reporting in: <country> (change)",
// remembers the choice, and adds that country's routes to "What to do now" through ScamBunker.addActions.
// Data: public/shared/report-routes.js (shared with Investigator mode). No network, so it works offline and in static mode.
(function () {
  'use strict';
  const RR = window.ScamBunkerReportRoutes, SB = window.ScamBunker;
  if (!RR || !SB || !SB.addActions) return;
  const esc = SB.esc;
  const ls = () => { try { return window.localStorage; } catch (e) { return null; } };
  const SCAMMY = ['Scam', 'Likely scam', 'Suspicious'];
  const STR = {
    reportingIn: 'Reporting in:',
    change: 'change',
    changeLabel: 'Change the country for reporting',
    select: 'Country for reporting',
    other: 'Another country',
    done: 'Reporting routes updated for',
  };
  // English is the source; public/locales/<lang>.json has routes.ui.<name> for each.
  const L = k => (window.ScamBunkerI18n ? window.ScamBunkerI18n.tx('routes.ui.' + k, STR[k]) : STR[k]);
  const CN = k => (window.ScamBunkerI18n ? window.ScamBunkerI18n.tx('routes.country.' + k, RR.countryName(k)) : RR.countryName(k));
  let country = RR.currentCountry(ls());
  const subs = [];

  const scammy = c => { const v = c && (c.final || c.local); return !!v && SCAMMY.includes(v.verdict); };
  function apply(c) {
    if (!c) return;
    c.simpleActions = (c.simpleActions || []).filter(a => !a.local);
    const on = scammy(c);
    c.reportCountry = on && RR.ROUTES.countries[country] ? country : null;
    SB.addActions(c, on ? RR.localActions(c, country) : []);
  }
  ['sb:case', 'sb:case-complete', 'sb:case-open'].forEach(ev => document.addEventListener(ev, e => apply(e.detail)));

  // "Reporting in: Bangladesh (change)" with a native select behind the button.
  let seq = 0;
  function picker() {
    const id = 'rr-sel-' + (++seq);
    const opts = RR.countryList().map(o => `<option value="${esc(o.key)}"${o.key === country ? ' selected' : ''}>${esc(CN(o.key))}</option>`).join('') +
      `<option value="${RR.NONE}"${country === RR.NONE ? ' selected' : ''}>${esc(L('other'))}</option>`;
    return `<div class="rr-in" data-rr><p>${esc(L('reportingIn'))} <b>${esc(RR.ROUTES.countries[country] ? CN(country) : L('other'))}</b> (<button type="button" class="rr-change" data-rr-change aria-expanded="false" aria-controls="${id}-w" aria-label="${esc(L('changeLabel'))}">${esc(L('change'))}</button>)</p>
      <p class="rr-pick" id="${id}-w" hidden><label for="${id}">${esc(L('select'))}</label> <select id="${id}" data-rr-select>${opts}</select></p></div>`;
  }
  function set(k) {
    if (k !== RR.NONE && !RR.ROUTES.countries[k]) return;
    country = k; RR.saveCountry(ls(), k);
    if (SB.current) apply(SB.current);
    subs.forEach(f => { try { f(k); } catch (e) { console.error(e); } });
    const st = document.getElementById('s-status'); if (st) st.textContent = `${L('done')} ${RR.ROUTES.countries[k] ? CN(k) : L('other')}.`;
  }
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-rr-change]'); if (!b) return;
    const w = document.getElementById(b.getAttribute('aria-controls')); if (!w) return;
    const open = w.hidden; w.hidden = !open; b.setAttribute('aria-expanded', String(open));
    if (open) w.querySelector('select').focus();
  });
  document.addEventListener('change', e => {
    const s = e.target.closest('[data-rr-select]'); if (!s) return;
    const scope = s.closest('dialog') ? 'dialog' : '#s-result';
    set(s.value);
    // The result re-renders; once the line is back (MutationObserver), reopen the picker and keep focus on it.
    setTimeout(() => {
      const again = document.querySelector(`${scope} [data-rr-select]`);
      if (again) { again.closest('.rr-pick').hidden = false; again.closest('[data-rr]').querySelector('[data-rr-change]').setAttribute('aria-expanded', 'true'); again.focus(); }
    });
  });

  // Simple re-renders the result with innerHTML; put the line back under "What to do now" each time.
  const result = document.getElementById('s-result');
  if (result) new MutationObserver(() => {
    const sec = result.querySelector('[aria-labelledby="s-do-h"]');
    if (sec && scammy(SB.current) && !sec.querySelector('[data-rr]')) sec.querySelector('.s-actions').insertAdjacentHTML('afterend', picker());
  }).observe(result, { childList: true });

  window.ScamBunkerReportLocal = { country: () => country, set, picker, onChange: f => subs.push(f), STR };
})();
