// "Your recent checks" for Simple mode: reopen something you checked before on this device.
// Saved cases live only in this browser (scambunker.cases); nothing here is sent anywhere.
(function () {
  'use strict';
  const SB = window.ScamBunker;
  if (!SB || typeof document === 'undefined') return;
  const $ = s => document.querySelector(s);
  const esc = SB.esc;
  const MAX = 12;

  const STR = {
    en: {
      button: n => `Your recent checks (${n})`,
      title: 'Your recent checks',
      lede: 'Saved only on this device. Choose one to see its answer again.',
      close: 'Close',
      clear: 'Clear this list',
      cleared: 'Your recent checks were cleared from this device',
      photo: 'A picture or file you checked',
      empty: 'Nothing checked yet.',
    },
    bn: {
      button: n => `আপনার আগের যাচাই (${n.toLocaleString('bn-BD', { useGrouping: false })})`,
      title: 'আপনার আগের যাচাই',
      lede: 'শুধু এই ডিভাইসে রাখা আছে। আবার উত্তর দেখতে একটি বেছে নিন।',
      close: 'বন্ধ করুন',
      clear: 'তালিকা মুছে ফেলুন',
      cleared: 'আপনার আগের যাচাইগুলো এই ডিভাইস থেকে মুছে ফেলা হয়েছে',
      photo: 'আপনার যাচাই করা একটি ছবি বা ফাইল',
      empty: 'এখনো কিছু যাচাই করা হয়নি।',
    },
  };
  const s = (k, ...a) => { const L = STR[window.ScamBunkerI18n?.lang?.()] || STR.en, v = L[k] ?? STR.en[k]; return typeof v === 'function' ? v(...a) : v; };
  const saved = () => { const l = SB.store.get('scambunker.cases', []); return Array.isArray(l) ? l.filter(x => x && x.id) : []; };

  // Plain title for a saved verdict, in the current language, from the same copy Simple mode uses.
  function title(x) {
    try { const vc = window.ScamBunkerSimple?.verdictCopy?.({ verdict: x.verdict, risk: x.risk || 0, category: x.local?.category || '' }, x.heuristics ? x : { text: x.text, url: x.url, heuristics: { hits: [], links: [], entities: {} } }); if (vc?.title) return { title: vc.title, tone: vc.tone }; } catch { }
    return { title: x.verdict || '', tone: 'info' };
  }
  const when = at => { try { return new Date(at).toLocaleString(window.ScamBunkerI18n?.lang?.() === 'bn' ? 'bn-BD' : undefined, { dateStyle: 'medium', timeStyle: 'short' }); } catch { return ''; } };
  const snippet = x => { const t = String(x.text || x.url || '').replace(/\s+/g, ' ').trim(); return t ? (t.length > 90 ? t.slice(0, 89) + '…' : t) : s('photo'); };

  // ---------- Button under the examples ----------
  const btn = document.createElement('button');
  btn.type = 'button'; btn.id = 's-recent'; btn.className = 'link s-recent-btn';
  btn.setAttribute('aria-haspopup', 'dialog');
  const anchor = $('#simple .s-chips');
  if (!anchor) return;
  anchor.insertAdjacentElement('afterend', btn);
  function refreshButton() { const n = saved().length; btn.hidden = !n; btn.textContent = s('button', n); }

  // ---------- Dialog ----------
  const dlg = document.createElement('dialog');
  dlg.className = 'drawer s-recent'; dlg.id = 'dlg-recent'; dlg.setAttribute('aria-labelledby', 's-recent-h');
  document.body.appendChild(dlg);
  function renderDialog() {
    const list = saved().slice(0, MAX);
    dlg.innerHTML = `<form method="dialog">
      <header role="none"><h3 id="s-recent-h">${esc(s('title'))}</h3><button class="x" value="close" aria-label="${esc(s('close'))}">×</button></header>
      <p class="muted">${esc(s('lede'))}</p>
      ${list.length ? `<ul class="s-recent-list">${list.map(x => { const v = title(x); return `<li><button type="button" class="hist" data-recent="${esc(x.id)}"><span class="d tone-${esc(v.tone)}" aria-hidden="true"></span><span class="t"><b>${esc(v.title)}</b><span class="muted">${esc(snippet(x))}</span><small class="muted">${esc(when(x.at))}</small></span></button></li>`; }).join('')}</ul>` : `<p class="empty">${esc(s('empty'))}</p>`}
      <footer role="none">${list.length ? `<button type="button" class="ghost" data-recent-clear>${esc(s('clear'))}</button>` : ''}<button class="primary sm" value="close">${esc(s('close'))}</button></footer>
    </form>`;
  }
  btn.addEventListener('click', () => { renderDialog(); dlg.showModal(); dlg.querySelector('[data-recent]')?.focus(); });
  dlg.addEventListener('click', e => {
    const open = e.target.closest('[data-recent]');
    if (open) {
      opening = true; dlg.close();
      if (SB.openCase(open.dataset.recent)) { SB.setMode?.('simple'); requestAnimationFrame(() => $('#s-verdict-h')?.focus()); }
      return;
    }
    if (e.target.closest('[data-recent-clear]')) {
      SB.store.set('scambunker.cases', []);
      refreshButton(); dlg.close(); SB.toast?.(s('cleared'));
    }
  });
  let opening = false;
  dlg.addEventListener('close', () => { if (opening) { opening = false; return; } (btn.hidden ? $('#s-text') : btn)?.focus(); });

  refreshButton();
  ['sb:case-complete', 'sb:case', 'sb:lang', 'sb:lang-ready', 'sb:mode'].forEach(ev => document.addEventListener(ev, () => setTimeout(refreshButton, 0)));
  window.ScamBunkerRecent = { refresh: refreshButton };
})();
