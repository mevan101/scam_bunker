// "Search Bangladeshi fact-checkers": for every Google Fact Check Explorer link the app shows (Claims tab and
// Simple mode), adds a disclosure with search links to six Bangladeshi fact-checkers, prefilled with the same
// claim query. Plain links only: nothing is requested until the user clicks, and each opens in a new tab.
(() => {
  // Search URL formats checked by hand (see the PR). AFP Bangla's own site search returns no results for any
  // query, so its link uses a Bing site search, which does return its articles.
  const SITES = [
    { id: 'rumorscanner', name: 'Rumor Scanner', url: q => `https://rumorscanner.com/?s=${encodeURIComponent(q)}` },
    { id: 'dismislab', name: 'Dismislab', url: q => `https://dismislab.com/?s=${encodeURIComponent(q)}` },
    { id: 'factwatch', name: 'FactWatch', url: q => `https://www.fact-watch.org/?s=${encodeURIComponent(q)}` },
    { id: 'boombd', name: 'BOOM Bangladesh', url: q => `https://www.boombd.com/search?q=${encodeURIComponent(q)}` },
    { id: 'jachai', name: 'Jachai', url: q => `https://jachai.org/fact-checks/search?q=${encodeURIComponent(q)}` },
    { id: 'afpbangla', name: 'AFP Bangla', url: q => `https://www.bing.com/search?q=${encodeURIComponent('site:factcheckbangla.afp.com ' + q)}` },
  ];
  const EXPLORER = /^https:\/\/toolbox\.google\.com\/factcheck\/explorer\/search\/([^;?#]+)/;
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const clean = q => String(q || '').replace(/…/g, ' ').replace(/\s+/g, ' ').trim();

  function queryFromExplorer(href) {
    const m = EXPLORER.exec(String(href || ''));
    if (!m) return '';
    try { return clean(decodeURIComponent(m[1])); } catch { return ''; }
  }
  const tx = (k, f) => (typeof window !== 'undefined' && window.ScamBunkerI18n ? window.ScamBunkerI18n.tx(k, f) : f);
  const links = q => (q = clean(q)) ? SITES.map(s => ({ id: s.id, name: s.name, href: s.url(q) })) : [];
  function html(q) {
    const L = links(q);
    if (!L.length) return '';
    return `<details class="fc-bd"><summary><span data-i18n="factcheckbd.search">${esc(tx('factcheckbd.search', 'Search Bangladeshi fact-checkers'))}</span><span class="sr-only"> <span data-i18n="factcheckbd.sr">${esc(tx('factcheckbd.sr', 'for this claim'))}</span></span></summary>`
      + `<p class="fc-bd-note" data-i18n="factcheckbd.note">${esc(tx('factcheckbd.note', 'Opens the fact-checker’s own search in a new tab. Nothing is sent until you click.'))}</p>`
      + `<ul>${L.map(l => `<li><a href="${esc(l.href)}" target="_blank" rel="noopener noreferrer" data-fc-bd="${esc(l.id)}">${esc(l.name)}<span class="sr-only"> <span data-i18n="a11y.newTab">${esc(tx('a11y.newTab', '(opens in a new tab)'))}</span></span> ↗</a></li>`).join('')}</ul></details>`;
  }

  const api = { SITES, links, html, queryFromExplorer };
  if (typeof module === 'object' && module.exports) { module.exports = api; return; }
  window.ScamBunkerFactcheckBD = api;

  const style = document.createElement('style');
  style.textContent = '.fc-bd{margin:.35rem 0 .1rem;min-width:0;max-width:100%;flex:1 1 100%;overflow-wrap:anywhere}.fc-bd summary{cursor:pointer;color:var(--blue);font-weight:600;width:max-content;max-width:100%}.fc-bd ul{list-style:none;padding:0;margin:.3rem 0 0;display:flex;flex-wrap:wrap;gap:.35rem 1rem}.fc-bd a{color:var(--blue)}.fc-bd-note{margin:.25rem 0 0;font-size:.85em;color:var(--muted,inherit)}';
  document.head.appendChild(style);

  function decorate(root) {
    (root.querySelectorAll ? root : document).querySelectorAll('a[href^="https://toolbox.google.com/factcheck/explorer/search/"]').forEach(a => {
      const host = a.closest('li') || a.parentElement;
      if (!host || host.querySelector(':scope > .fc-bd')) return;
      const q = queryFromExplorer(a.getAttribute('href'));
      if (!q) return;
      host.insertAdjacentHTML('beforeend', html(q));
      // data-i18n keeps the text in step with the language switch and tags it lang=bn inside English-only regions.
      if (window.ScamBunkerI18n && window.ScamBunkerI18n.apply) window.ScamBunkerI18n.apply(host.lastElementChild);
    });
  }
  let queued = false;
  new MutationObserver(() => { if (queued) return; queued = true; requestAnimationFrame(() => { queued = false; decorate(document); }); })
    .observe(document.body, { childList: true, subtree: true });
  decorate(document);
})();
