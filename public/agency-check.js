// Scam Bunker: "Check an agency" (docs/AGENCIES.md). Looks a recruiting agency up in a dated copy of the government list,
// on the device, and points to the official place to check travel, education and immigration agencies.
// Also reads licence numbers in a checked message. Logic: public/shared/agency-core.js. Nothing is sent or stored.
(function () {
  'use strict';
  const A = window.ScamBunkerAgency, SB = window.ScamBunker; if (!A || !SB) return;
  const esc = SB.esc;
  const STR = {
    button: 'Going through an agency? Check it here', title: 'Check an agency', close: 'Close', newTab: ' (opens in a new tab)', lede: 'What you type stays on your device.', kind: 'What kind of agency?',
    job: 'Jobs abroad (recruiting agency)', travel: 'Travel agency', study: 'Education or student consultancy', visa: 'Immigration or visa adviser',
    q: 'Licence number (RL) or name in English', go: 'Look it up', wait: 'Looking…', short: 'Type a licence number, or at least three letters of the name.', error: 'The list did not load. Use the government page below.',
    found: 'On the government list', similar: 'Similar names on the list', similarNote: 'These are not the same as what you typed. Compare every letter with their papers.', many: 'Showing {n} of {total}. Type more of the name, or the licence number.', twins: 'More than one agency matches. Compare the licence number with their papers.',
    noNumber: '{q} is not on the government list we copied on {date}. Do not pay. Check the government page yourself first.', noName: 'We did not find that name on the government list we copied on {date}. Check the spelling, or ask for their licence (RL) number.',
    active: 'Active on {date}', expired: 'Licence expired, on {date}', cancelled: 'Licence cancelled, on {date}', suspended: 'Licence suspended, on {date}', locked: 'Locked in the government system, on {date}', old: 'Look up today’s status on the government page.',
    today: 'A licence can change any day. See today’s status on the government list', beforeH: 'A licence is not enough', b1: 'Anyone can copy a licence number. Call or visit the agency using the phone number and address on the government list, and ask if this person works for them.', b2: 'Pay only into the agency’s own bank account, and get a receipt with its name on it.', b3: 'Do not hand over your passport until you have a written contract with the employer’s name and your salary.',
    caseText: 'In November 2026 the government sealed an office in Dhaka. The ministry said two agencies there were using one licence and had collected about 2,000 passports.', caseSrc: 'New Age, 30 November 2026',
    travelText: 'Travel agencies must be registered with the civil aviation ministry. Search the name on its site, and check that the registration has not expired. A travel agency licence does not allow it to send people to jobs abroad.', travelLink: 'Government travel agency register',
    studyText: 'We found no government licence just for education agents in Bangladesh. An association’s membership shows only that a firm joined. Write to the university, using the address on its own website, and ask if this agent represents it.', studyLink: 'Look up a member of the education agents’ association (FACD-CAB)', studyPay: 'Pay tuition straight to the university, never to an agent’s own account.',
    visaText: 'No one can sell or guarantee a visa. Some countries keep an official list of people allowed to give paid immigration advice. If the adviser is not on it, do not pay.', visaGb: 'United Kingdom: find an immigration adviser', visaCa: 'Canada: licensed consultants', visaAu: 'Australia: registered migration agents',
    helpH: 'Already cheated by a recruiting agency?', help: 'You can complain to BMET through your account on the government’s overseas employment site. Keep every receipt, chat and paper. The free helpline is {phone}.', helpLink: 'Overseas employment site',
    cardH: 'The licence number in this message', sMissing: '{no} is not on the government list of recruiting agencies we copied on {date}.', sOther: '{no} belongs to {name} on the government list. This message uses another name, {said}. Ask why.', sInactive: '{no} ({name}) was not active on the government list on {date}.', sSame: '{no} is {name} on the government list. Anyone can copy a licence number, so check that this message really comes from them.', sListed: '{no} belongs to {name} on the government list. Check that this is the agency you are dealing with.', more: 'Check this agency', learn: 'How visa and job scams work',
  };
  const LINK = { oep: 'https://www.oep.gov.bd/agencies', travel: 'https://www.regtravelagency.gov.bd/', study: 'https://www.facdcab.org/verify', gb: 'https://www.gov.uk/find-an-immigration-adviser', ca: 'https://college-ic.ca/protecting-the-public/find-an-immigration-consultant', au: 'https://portal.mara.gov.au/search-the-register-of-migration-agents/', news: 'https://www.newagebd.net/post/law-order/324817/recruiting-agency-sealed-over-alleged-migration-fraud', help: 'https://employee.oep.gov.bd/' };
  const PHONE = '16135', KINDS = ['job', 'travel', 'study', 'visa'], MAX = 8;
  const V = window.ScamBunkerVisa; if (V) for (const [k, id] of [['ca', 'ca-consultant'], ['au', 'au-agent']]) { const l = V.LOOKUPS.find(x => x.id === id); if (l) LINK[k] = l.url; }
  const fill = (s, v) => s.replace(/\{(\w+)\}/g, (m, k) => v && k in v ? v[k] : m);
  const L = (k, v) => window.ScamBunkerI18n ? window.ScamBunkerI18n.tx('agency.' + k, STR[k], v) : fill(STR[k], v);
  const bn = () => document.documentElement.lang === 'bn', num = n => new Intl.NumberFormat(bn() ? 'bn-BD' : 'en-GB').format(n);
  const date = (iso = A.listed()) => iso ? new Intl.DateTimeFormat(bn() ? 'bn-BD' : 'en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).format(new Date(iso)) : '';
  const link = (href, k) => `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(L(k))}<span class="sr-only">${esc(L('newTab'))}</span></a>`;

  // The list is 85 KB, so it is loaded the first time someone needs it.
  let loading = null;
  const load = () => A.listed() ? Promise.resolve() : loading = loading || new Promise((ok, no) => { const s = document.createElement('script'); s.src = 'shared/agency-list.js'; s.onload = () => A.listed() ? ok() : no(new Error('list')); s.onerror = () => { loading = null; s.remove(); no(new Error('list')); }; document.head.append(s); });

  // ---------- Dialog ----------
  let dlg = null, opener = null, st = { kind: 'job', q: '', out: null };
  const item = r => `<li><b>${esc(r.name)}</b> <span>${esc(r.no)}</span><span class="s-agency-st is-${esc(r.status || 'old')}">${esc(r.status ? L(r.status, { date: date() }) : L('old'))}</span></li>`;
  function resultHTML() {
    const o = st.out; if (!o) return ''; if (typeof o === 'string') return `<p>${esc(L(o))}</p>`;
    const list = (a, h, note) => a.length ? `<h3 class="s-paid-sub">${esc(L(h))}</h3>${note ? `<p class="s-visa-type">${esc(L(note))}</p>` : ''}<ul class="s-visa-look s-agency-list">${a.slice(0, MAX).map(item).join('')}</ul>${a.length > MAX ? `<p class="s-visa-src">${esc(L('many', { n: num(MAX), total: num(a.length) }))}</p>` : ''}` : '';
    const none = !o.exact.length ? `<div class="s-visa-out is-${o.number ? 'stop' : 'check'}"><p>${esc(L(o.number ? 'noNumber' : 'noName', { q: st.q, date: date() }))}</p></div>` : '';
    return none + list(o.exact, 'found', o.exact.length > 1 && o.exact.length <= MAX ? 'twins' : '') + (o.exact.length ? '' : list(o.similar, 'similar', 'similarNote'));
  }
  const jobHTML = () => `<form data-agency-form class="s-agency-form"><label for="s-agency-q">${esc(L('q'))}</label><div><input id="s-agency-q" type="search" maxlength="120" autocomplete="off" spellcheck="false" value="${esc(st.q)}"><button class="primary s-btn">${esc(L('go'))}</button></div></form>
      <div data-agency-out role="status">${resultHTML()}</div><p class="s-visa-help">${link(LINK.oep, 'today')}</p>
      <h3 class="s-paid-sub">${esc(L('beforeH'))}</h3><ul class="s-offer-money">${['b1', 'b2', 'b3'].map(k => `<li>${esc(L(k))}</li>`).join('')}</ul>
      <p class="s-visa-src">${esc(L('caseText'))} ${link(LINK.news, 'caseSrc')}</p>
      <h3 class="s-paid-sub">${esc(L('helpH'))}</h3><p>${esc(L('help', { phone: '\u0001' })).replace('\u0001', `<a href="tel:${PHONE}">${PHONE}</a>`)} ${link(LINK.help, 'helpLink')}</p>`;
  const PART = {
    job: jobHTML,
    travel: () => `<p>${esc(L('travelText'))}</p><p>${link(LINK.travel, 'travelLink')}</p>`,
    study: () => `<p>${esc(L('studyText'))}</p><p>${link(LINK.study, 'studyLink')}</p><p>${esc(L('studyPay'))}</p>`,
    visa: () => `<p>${esc(L('visaText'))}</p><ul class="s-visa-look"><li>${link(LINK.gb, 'visaGb')}</li><li>${link(LINK.ca, 'visaCa')}</li><li>${link(LINK.au, 'visaAu')}</li></ul>`,
  };
  const body = () => `<div class="s-paid-head"><h2 id="s-agency-h" tabindex="-1">${esc(L('title'))}</h2><button type="button" class="ghost s-btn" data-agency-close>${esc(L('close'))}</button></div>
      <p class="s-paid-lede">${esc(L('lede'))}</p>
      <fieldset class="s-paid-rails"><legend>${esc(L('kind'))}</legend>${KINDS.map(k => `<label><input type="radio" name="s-agency-kind" value="${k}"${k === st.kind ? ' checked' : ''}> ${esc(L(k))}</label>`).join('')}</fieldset>
      <div data-agency-part class="s-agency-part">${PART[st.kind]()}</div>`;
  const part = () => { dlg.querySelector('[data-agency-part]').innerHTML = PART[st.kind](); };
  async function look() {
    const q = dlg.querySelector('#s-agency-q').value.trim(), show = o => { st.out = o; const el = dlg.querySelector('[data-agency-out]'); if (el) el.innerHTML = resultHTML(); };
    st.q = q; if (q.replace(/[^\p{L}\p{N}]/gu, '').length < (/[\d০-৯]/.test(q) ? 1 : 3)) return show('short');
    show('wait'); try { await load(); } catch { return show('error'); } if (st.q === q) show(A.search(q));
  }
  function open(from, q) {
    if (!dlg) {
      dlg = document.createElement('dialog'); dlg.className = 's-paid s-visa s-agency'; dlg.setAttribute('aria-labelledby', 's-agency-h'); document.body.appendChild(dlg);
      dlg.addEventListener('click', e => { if (e.target === dlg || e.target.closest('[data-agency-close]')) dlg.close(); });
      dlg.addEventListener('change', e => { if (e.target.name === 's-agency-kind') { st.kind = e.target.value; part(); } });
      dlg.addEventListener('submit', e => { e.preventDefault(); look(); });
      dlg.addEventListener('close', () => { const o = opener && document.contains(opener) ? opener : document.querySelector('[data-agency-open]'); if (o) o.focus(); });
    }
    st = { kind: 'job', q: q || '', out: null }; opener = from; dlg.innerHTML = body();
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    dlg.scrollTop = 0; dlg.querySelector('h2').focus(); if (q) look();
  }
  document.addEventListener('click', e => { const b = e.target.closest('[data-agency-open]'); if (b) open(b, b.dataset.agencyOpen === 'home' ? '' : b.dataset.agencyOpen); });
  const home = document.querySelector('#simple .s-visa-home') || document.querySelector('#simple .s-paid-home') || document.querySelector('#simple .s-privacy');
  if (home) home.insertAdjacentHTML('afterend', `<p class="s-paid-home s-agency-home"><button type="button" class="ghost s-btn" data-agency-open="home" aria-haspopup="dialog">${esc(L('button'))}</button></p><p class="s-paid-home"><a class="s-learn" href="going-abroad.html">${esc(L('learn'))}</a></p>`);

  // ---------- A licence number in a checked message ----------
  const found = new WeakMap(), result = document.getElementById('s-result'), HAS = /(?:R\.?\s?L|আর\.?\s?এল|[Ll]icen[cs]e|লাইসেন্স)[^\n]{0,14}[\d০-৯]{3}/;
  const key = r => 's' + r.state[0].toUpperCase() + r.state.slice(1), vars = r => ({ no: r.no, name: r.name, said: r.said, date: date() });
  const lines = r => r.state === 'inactive' && r.said ? ['sInactive', 'sOther'] : [key(r)];
  function place() {
    const c = SB.current, l = c && found.get(c), why = result && result.querySelector('[aria-labelledby="s-why-h"]'); if (!l || !why || result.querySelector('[data-agency-card]')) return;
    const say = l.filter(r => r.state === 'same' || r.state === 'listed'); // the other states are already listed as reasons
    why.insertAdjacentHTML('afterend', `<section class="s-card s-sec" data-agency-card aria-labelledby="s-agency-ch"><h3 id="s-agency-ch">${esc(L('cardH'))}</h3>${say.length ? `<ul class="s-offer-money">${say.map(r => `<li>${esc(L(key(r), vars(r)))}</li>`).join('')}</ul>` : ''}<p class="s-visa-help">${link(LINK.oep, 'today')}</p><p class="s-paid-row"><button type="button" class="ghost s-btn" data-agency-open="${esc(l[0].no)}" aria-haspopup="dialog">${esc(L('more'))}</button></p></section>`);
  }
  async function read(c, fresh) {
    if (!c || !c.text || !HAS.test(c.text)) return; try { await load(); } catch { return; }
    const l = A.inText(c.text); if (!l.length) return; found.set(c, l);
    if (fresh) { const bad = l.filter(r => ['missing', 'other', 'inactive'].includes(r.state)); if (bad.length) SB.addReasons(c, bad.flatMap(r => lines(r).map(k => ({ text: fill(STR[k], vars(r)), key: 'agency.' + k, vars: vars(r), weight: 'moderate', source: 'government agency list' })))); }
    if (SB.current === c) place();
  }
  document.addEventListener('sb:case', e => read(e.detail, true)); document.addEventListener('sb:case-open', e => read(e.detail, false));
  if (result) new MutationObserver(place).observe(result, { childList: true });
  const relang = () => { const h = document.querySelector('[data-agency-open="home"]'); if (h) h.textContent = L('button'); const g = document.querySelector('.s-learn'); if (g) g.textContent = L('learn'); if (dlg && dlg.open) dlg.innerHTML = body(); const o = result && result.querySelector('[data-agency-card]'); if (o) { o.remove(); place(); } };
  document.addEventListener('sb:lang', relang); document.addEventListener('sb:lang-ready', relang);
  const linked = () => { if (location.hash === '#agency') { history.replaceState(null, '', location.pathname + location.search); open(document.querySelector('[data-agency-open="home"]')); } }; // from going-abroad.html
  addEventListener('hashchange', linked); if (document.readyState === 'complete') linked(); else addEventListener('load', linked);
  window.ScamBunkerAgencyCheck = { open, STR, LINK };
})();
