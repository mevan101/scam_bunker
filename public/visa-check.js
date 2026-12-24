// Scam Bunker — "Visa, job abroad or admission?" (docs/VISA_JOB_ADMISSION.md).
// A guided check from the home page, plus a card in the Simple result when a message is about going abroad: what the
// official source says, and where to check for yourself. Facts and logic: public/shared/visa-core.js.
// No network and nothing is stored or sent, so it works offline and in static mode.
(function () {
  'use strict';
  const V = window.ScamBunkerVisa, SB = window.ScamBunker;
  if (!V || !SB) return;
  const esc = SB.esc;
  const STR = {
    button: 'Visa, job abroad or admission offer? Check it here', title: 'Check a visa, job abroad or admission offer', close: 'Close', newTab: ' (opens in a new tab)',
    lede: 'Answer three short questions. Nothing you tick leaves your device.',
    kind: 'What are they offering?', place: 'Which country?', choose: 'Choose a country', signs: 'Tick everything that is true',
    facts: 'What the official source says', factsNews: 'What to know', lookups: 'Official places to check', source: 'Source: {name}', read: 'read {date}',
    help: 'Ask the government helpline', helpText: 'Probashbondhu call centre, free inside Bangladesh: {phone}. From abroad: {abroad}.', helpAct: 'Ask the government’s overseas-worker helpline before you pay: {phone} (free).', helpLabel: 'Ministry of Expatriates’ Welfare',
    paid: 'Already paid?', paidText: 'Call your bank, bKash, Nagad or Rocket now, keep every receipt and chat, and tell the police.',
    card: 'Visa, job abroad or admission: check this first', more: 'Answer a few questions about this offer',
  };
  const KIND = { job: 'A job abroad', study: 'University admission or a scholarship', visa: 'A visa or permit' };
  const tx = (k, en, vars) => window.ScamBunkerI18n ? window.ScamBunkerI18n.tx(k, en, vars) : en.replace(/\{(\w+)\}/g, (m, n) => vars && n in vars ? vars[n] : m);
  const L = (k, vars) => tx('visa.ui.' + k, STR[k], vars);
  const date = iso => { const lang = document.documentElement.lang === 'bn' ? 'bn-BD' : 'en-GB'; return new Intl.DateTimeFormat(lang, { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).format(new Date(iso)); };
  const link = (href, label) => /^https?:\/\//i.test(href) ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(label)}<span class="sr-only">${esc(L('newTab'))}</span></a>` : esc(label);
  const tel = n => `<a href="tel:${esc(n.replace(/[^\d+]/g, ''))}">${esc(n)}</a>`;
  let dlg = null, opener = null, st = { kind: 'job', place: '', ticked: [] };

  const factsHTML = (list, h) => list.length ? `<h${h} class="s-paid-sub">${esc(L(list.every(f => f.news) ? 'factsNews' : 'facts'))}</h${h}>
    <ul class="s-visa-facts">${list.map(f => `<li><p>${esc(tx('visa.fact.' + f.id, f.text))}</p><p class="s-visa-src">${link(f.url, L('source', { name: tx('visa.src.' + f.id, f.source) }))}, ${esc(L('read', { date: date(f.checked) }))}</p></li>`).join('')}</ul>` : '';
  const lookupsHTML = (list, h) => list.length ? `<h${h} class="s-paid-sub">${esc(L('lookups'))}</h${h}><p class="s-visa-type">${esc(tx('visa.type', V.TYPE_IT))}</p>
    <ul class="s-visa-look">${list.map(l => `<li>${link(l.url, tx(`visa.look.${l.id}`, l.label))}<span>${esc(tx(`visa.look.${l.id}.how`, l.how))}</span></li>`).join('')}</ul>` : '';
  const helpHTML = kind => kind === 'job' ? `<p class="s-visa-help"><b>${esc(L('help'))}</b> ${esc(L('helpText', { phone: '\u0001', abroad: '\u0002' })).replace('\u0001', tel(V.HOTLINE.phone)).replace('\u0002', tel(V.HOTLINE.abroad))}</p>` : '';

  // ---------- The guided check ----------
  function answerHTML() {
    const o = V.outcome(st.ticked, st.kind), c = V.OUTCOME[o];
    return `<div class="s-visa-out is-${o}"><h3>${esc(tx(`visa.out.${o}.title`, c.title))}</h3><p>${esc(tx(`visa.out.${o}.text`, c.text))}</p></div>`;
  }
  const detailHTML = () => factsHTML(V.factsFor(st.kind, st.place || null), 3) + lookupsHTML(V.lookupsFor(st.kind, st.place || null), 3) + helpHTML(st.kind) +
    `<p class="s-visa-help"><b>${esc(L('paid'))}</b> ${esc(L('paidText'))}</p>`;
  const signsHTML = () => V.signsFor(st.kind).map(s => `<label><input type="checkbox" name="s-visa-sign" value="${esc(s.id)}"${st.ticked.includes(s.id) ? ' checked' : ''}> <span>${esc(tx('visa.sign.' + s.id, s.text))}</span></label>`).join('');
  function body() {
    return `<div class="s-paid-head"><h2 id="s-visa-h" tabindex="-1">${esc(L('title'))}</h2><button type="button" class="ghost s-btn" data-visa-close>${esc(L('close'))}</button></div>
      <p class="s-paid-lede">${esc(L('lede'))}</p>
      <fieldset class="s-paid-rails"><legend>${esc(L('kind'))}</legend>${V.KINDS.map(k => `<label><input type="radio" name="s-visa-kind" value="${k}"${k === st.kind ? ' checked' : ''}> ${esc(tx('visa.kind.' + k, KIND[k]))}</label>`).join('')}</fieldset>
      <p class="s-visa-place"><label for="s-visa-place">${esc(L('place'))}</label> <select id="s-visa-place"><option value="">${esc(L('choose'))}</option>${Object.entries(V.PLACES).map(([k, n]) => `<option value="${k}"${k === st.place ? ' selected' : ''}>${esc(tx('visa.place.' + k, n))}</option>`).join('')}</select></p>
      <fieldset class="s-paid-rails" ><legend>${esc(L('signs'))}</legend><div data-visa-signs>${signsHTML()}</div></fieldset>
      <div data-visa-answer role="status">${answerHTML()}</div>
      <div data-visa-detail>${detailHTML()}</div>`;
  }
  const refresh = (...parts) => parts.forEach(p => { dlg.querySelector(`[data-visa-${p}]`).innerHTML = { answer: answerHTML, detail: detailHTML, signs: signsHTML }[p](); });
  function open(from, start) {
    if (!dlg) {
      dlg = document.createElement('dialog');
      dlg.className = 's-paid s-visa'; dlg.setAttribute('aria-labelledby', 's-visa-h');
      document.body.appendChild(dlg);
      dlg.addEventListener('click', e => { if (e.target === dlg || e.target.closest('[data-visa-close]')) dlg.close(); });
      dlg.addEventListener('change', e => {
        if (e.target.name === 's-visa-kind') { st.kind = e.target.value; refresh('signs', 'answer', 'detail'); }
        else if (e.target.id === 's-visa-place') { st.place = e.target.value; refresh('detail'); }
        else if (e.target.name === 's-visa-sign') { st.ticked = [...dlg.querySelectorAll('[name="s-visa-sign"]:checked')].map(i => i.value); refresh('answer'); }
      });
      dlg.addEventListener('close', () => { const o = opener && document.contains(opener) ? opener : document.querySelector('[data-visa-open]'); if (o) o.focus(); });
    }
    st = { kind: 'job', place: '', ticked: [], ...(start || {}) }; opener = from;
    dlg.innerHTML = body();
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    dlg.scrollTop = 0; dlg.querySelector('h2').focus();
  }
  document.addEventListener('click', e => { const b = e.target.closest('[data-visa-open]'); if (b) { const t = b.dataset.visaOpen === 'case' && topicOf(SB.current); open(b, t ? { kind: t.kind, place: t.place || '' } : null); } });

  const home = document.querySelector('#simple .s-paid-home') || document.querySelector('#simple .s-privacy');
  if (home) home.insertAdjacentHTML('afterend', `<p class="s-paid-home s-visa-home"><button type="button" class="ghost s-btn" data-visa-open="home" aria-haspopup="dialog">${esc(L('button'))}</button></p>`);

  // ---------- In the result ----------
  const ruleIds = c => ((c && c.heuristics && c.heuristics.hits) || []).map(h => h.id);
  const topicOf = c => c && c.text ? V.topic(c.text, ruleIds(c)) : null;
  function cardHTML(c) {
    const t = topicOf(c); if (!t) return '';
    return `<section class="s-card s-sec s-visa-card" data-visa-card aria-labelledby="s-visa-card-h"><h3 id="s-visa-card-h">${esc(L('card'))}</h3>
      ${factsHTML(V.factsFor(t.kind, t.place, ruleIds(c)).slice(0, 3), 4)}${lookupsHTML(V.lookupsFor(t.kind, t.place).slice(0, 3), 4)}${helpHTML(t.kind)}
      <p class="s-paid-row"><button type="button" class="ghost s-btn" data-visa-open="case" aria-haspopup="dialog">${esc(L('more'))}</button></p></section>`;
  }
  const result = document.getElementById('s-result');
  function place() {
    const why = result.querySelector('[aria-labelledby="s-why-h"]');
    if (!why || result.querySelector('[data-visa-card]')) return;
    const html = cardHTML(SB.current); if (html) why.insertAdjacentHTML('afterend', html);
  }
  if (result) new MutationObserver(place).observe(result, { childList: true });
  // Overseas-job messages that look wrong: the government helpline joins "What to do now".
  document.addEventListener('sb:case', e => {
    const c = e.detail, t = topicOf(c), v = c && (c.final || c.local);
    if (!t || t.kind !== 'job' || !v || !['Scam', 'Likely scam', 'Suspicious'].includes(v.verdict)) return;
    SB.addActions(c, [{ first: true, key: 'visa.ui.helpAct', vars: { phone: V.HOTLINE.phone }, text: STR.helpAct.replace('{phone}', V.HOTLINE.phone), href: V.HOTLINE.url, label: STR.helpLabel, labelKey: 'visa.ui.helpLabel' }]);
  });

  const relang = () => {
    const h = document.querySelector('[data-visa-open="home"]'); if (h) h.textContent = L('button');
    if (dlg && dlg.open) dlg.innerHTML = body();
    const old = result && result.querySelector('[data-visa-card]'); if (old) { old.remove(); place(); }
  };
  document.addEventListener('sb:lang', relang); document.addEventListener('sb:lang-ready', relang);
  window.ScamBunkerVisaCheck = { open, STR, KIND };
})();
