// Scam Bunker — "Already paid or shared a code?" (docs/COMPETITORS.md section 4, item 6).
// One tap from the home page and from every Simple result. A short, shame-free panel: numbered urgent steps for the
// payment rail and the country (public/shared/report-routes.js), evidence to save, and a recovery-scam warning.
// Everything is local, so it works offline and in static mode.
(function () {
  'use strict';
  const RR = window.ScamBunkerReportRoutes, RL = window.ScamBunkerReportLocal, SB = window.ScamBunker;
  if (!RR || !RL || !SB) return;
  const esc = SB.esc;
  const STR = {
    button: 'Already paid or shared a code?',
    title: 'Already paid or shared a code?',
    lede: 'It can happen to anyone. Scammers are good at this. Acting fast gives you the best chance.',
    railLegend: 'What happened?',
    rails: { 'mobile-money': 'I sent money by mobile money (bKash, Nagad, Rocket)', bank: 'I paid by card or bank transfer', crypto: 'I sent crypto', 'gift-card': 'I paid with gift cards', code: 'I shared a code, PIN or password' },
    stepsH: 'Do this now',
    warningH: 'Watch out for a second scam',
    close: 'Close',
    newTab: ' (opens in a new tab)',
  };
  let rail = null, dlg = null;

  const btn = extra => `<button type="button" class="ghost s-btn s-paid-btn${extra || ''}" data-paid-open aria-haspopup="dialog">${esc(STR.button)}</button>`;

  function stepsHTML() {
    const p = RR.paidSteps(RL.country(), rail, SB.current);
    rail = p.rail;
    const links = s => { const ls = (s.links || []).filter(l => /^https?:\/\//i.test(l.href)); return ls.length ? `<span class="s-paid-links">${ls.map(l => `<a href="${esc(l.href)}" target="_blank" rel="noopener noreferrer">${esc(l.label)}<span class="sr-only">${esc(STR.newTab)}</span></a>`).join('')}</span>` : ''; };
    return `<ol class="s-paid-steps">${p.steps.map(s => `<li><p>${esc(s.text)}${links(s)}</p></li>`).join('')}</ol>
      <div class="s-paid-warn" role="note"><h3>${esc(STR.warningH)}</h3><p>${esc(p.warning)}</p></div>`;
  }
  function body() {
    const r = rail || RR.defaultRail(SB.current, RL.country());
    return `<div class="s-paid-head"><h2 id="s-paid-h">${esc(STR.title)}</h2><button type="button" class="ghost s-btn" data-paid-close>${esc(STR.close)}</button></div>
      <p class="s-paid-lede">${esc(STR.lede)}</p>
      ${RL.picker()}
      <fieldset class="s-paid-rails"><legend>${esc(STR.railLegend)}</legend>${RR.RAILS.map(k => `<label><input type="radio" name="s-paid-rail" value="${esc(k)}"${k === r ? ' checked' : ''}> ${esc(STR.rails[k])}</label>`).join('')}</fieldset>
      <h3 class="s-paid-sub">${esc(STR.stepsH)}</h3>
      <div data-paid-steps aria-live="polite">${stepsHTML()}</div>`;
  }
  function open(opener) {
    if (!dlg) {
      dlg = document.createElement('dialog');
      dlg.className = 's-paid'; dlg.setAttribute('aria-labelledby', 's-paid-h');
      document.body.appendChild(dlg);
      dlg.addEventListener('click', e => { if (e.target === dlg || e.target.closest('[data-paid-close]')) dlg.close(); });
      dlg.addEventListener('change', e => { if (e.target.name === 's-paid-rail') { rail = e.target.value; dlg.querySelector('[data-paid-steps]').innerHTML = stepsHTML(); } });
      dlg.addEventListener('close', () => { const o = dlg._opener && document.contains(dlg._opener) ? dlg._opener : document.querySelector(dlg._openerSel); if (o) o.focus(); });
    }
    rail = null; dlg._opener = opener; dlg._openerSel = opener.closest('.s-paid-home') ? '.s-paid-home [data-paid-open]' : '.s-paid-row [data-paid-open]';
    dlg.innerHTML = body();
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    dlg.querySelector('h2').setAttribute('tabindex', '-1'); dlg.querySelector('h2').focus();
  }
  RL.onChange(() => {
    if (!dlg || !dlg.open) return;
    const pick = dlg.querySelector('[data-rr]'); pick.outerHTML = RL.picker();
    dlg.querySelector('[data-paid-steps]').innerHTML = stepsHTML();
  });
  document.addEventListener('click', e => { const b = e.target.closest('[data-paid-open]'); if (b) open(b); });

  // Home: one tap, no check needed first.
  const home = document.querySelector('#simple .s-privacy');
  if (home) home.insertAdjacentHTML('afterend', `<p class="s-paid-home">${btn()}</p>`);
  // Every result: under "What to do now".
  const result = document.getElementById('s-result');
  if (result) new MutationObserver(() => {
    const sec = result.querySelector('[aria-labelledby="s-do-h"]');
    if (sec && !sec.querySelector('[data-paid-open]')) sec.insertAdjacentHTML('beforeend', `<p class="s-paid-row">${btn()}</p>`);
  }).observe(result, { childList: true });

  window.ScamBunkerAlreadyPaid = { open, STR };
})();
