// Scam Bunker: tiny zero-dependency i18n layer. Strings live in public/locales/<lang>.json (flat "dotted.keys").
// English is the source of truth; every key in en.json must exist in every other locale (test/i18n.test.js).
// Other modules add keys under their own prefix (e.g. "plain.<rule-id>", "advice.<key>", "intake.<id>") and read them
// with ScamBunkerI18n.t(key, vars) or tx(key, englishFallback, vars). The choice is remembered in
// localStorage['scambunker.lang'] (try/catch) and defaults to the browser language. 'sb:lang' fires on change.
// Markup: data-i18n="key" (text), data-i18n-html="key" (trusted locale HTML), data-i18n-attr="attr:key;attr:key",
// data-lang-set="en|bn" (switch buttons), data-i18n-region="en" (content that stays English: gets lang="en").
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;
  const KEY = 'scambunker.lang';
  const LANGS = { en: { name: 'English', locale: 'en-GB' }, bn: { name: 'বাংলা', locale: 'bn-BD' } };
  const dicts = {};
  let cur = 'en', loaded = false;

  const valid = l => Object.prototype.hasOwnProperty.call(LANGS, l);
  function detect(store, languages) {
    try { const s = store && store.getItem(KEY); if (valid(s)) return s; } catch (e) { }
    const list = [].concat(languages || []).filter(Boolean).map(String);
    for (const l of list) { const base = l.toLowerCase().split('-')[0]; if (valid(base)) return base; }
    return 'en';
  }
  const has = (key, lang = cur) => !!dicts[lang] && Object.prototype.hasOwnProperty.call(dicts[lang], key);
  const num = (v, lang) => typeof v === 'number' && lang !== 'en' ? v.toLocaleString(LANGS[lang].locale, { useGrouping: false }) : v;
  const fill = (s, vars, lang) => vars ? String(s).replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(num(vars[k], lang)) : m)) : String(s);
  function t(key, vars) {
    const lang = has(key, cur) ? cur : 'en';
    return has(key, lang) ? fill(dicts[lang][key], vars, cur) : key;
  }
  // Translation when the current language has the key, otherwise the given (English) text.
  const tx = (key, fallback, vars) => (key && has(key, cur) ? t(key, vars) : fill(fallback, vars, cur));
  function add(lang, dict) { dicts[lang] = Object.assign(dicts[lang] || {}, dict || {}); return api; }

  // use(): switch language without touching the page or storage (tests, workers). Pages call setLang().
  const use = l => { if (valid(l)) cur = l; return api; };
  const api = { KEY, LANGS, detect, has, t, tx, add, use, lang: () => cur, isLoaded: () => loaded, dicts };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.ScamBunkerI18n = api;
  if (typeof document === 'undefined') return;

  const html = document.documentElement;
  const store = (() => { try { return root.localStorage; } catch (e) { return null; } })();
  const fetched = new Set();
  const fetchDict = lang => fetched.has(lang) ? Promise.resolve() : fetch(`locales/${lang}.json`, { cache: 'no-cache' })
    .then(r => { if (!r.ok) throw new Error(`locales/${lang}.json: ${r.status}`); return r.json(); })
    .then(d => { add(lang, d); fetched.add(lang); })
    .catch(e => { console.error(e); });

  function apply(scope = document) {
    const all = sel => [...(scope.matches && scope.matches(sel) ? [scope] : []), ...scope.querySelectorAll(sel)];
    all('[data-i18n-region]').forEach(el => { if (cur === el.dataset.i18nRegion) el.removeAttribute('lang'); else el.setAttribute('lang', el.dataset.i18nRegion); });
    all('[data-i18n]').forEach(el => { const k = el.dataset.i18n; if (has(k, 'en') || has(k)) el.textContent = t(k); });
    all('[data-i18n-html]').forEach(el => { const k = el.dataset.i18nHtml; if (has(k, 'en') || has(k)) el.innerHTML = t(k); });
    all('[data-i18n-attr]').forEach(el => el.dataset.i18nAttr.split(';').forEach(p => {
      const [a, k] = p.split(':').map(s => s && s.trim()); if (a && k && (has(k, 'en') || has(k))) el.setAttribute(a, t(k));
    }));
    // Translated text inside an English-only region carries its own lang.
    all('[data-i18n], [data-i18n-html]').forEach(el => {
      if (el === html) return;
      const outer = el.parentElement && el.parentElement.closest('[lang]');
      if (outer && outer.getAttribute('lang') !== cur) el.setAttribute('lang', cur); else if (!el.hasAttribute('data-lang-set')) el.removeAttribute('lang');
    });
    all('[data-lang-set]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.langSet === cur)));
  }

  function finish() { loaded = true; html.lang = cur; apply(); delete html.dataset.i18nLoading; }
  async function setLang(lang, { silent } = {}) {
    if (!valid(lang)) return;
    const changed = lang !== cur;
    try { if (store) store.setItem(KEY, lang); } catch (e) { }
    await Promise.all([fetchDict('en'), fetchDict(lang)]);
    cur = lang; finish();
    if (changed && !silent) document.dispatchEvent(new CustomEvent('sb:lang', { detail: { lang } }));
  }

  cur = detect(store, navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language]);
  // Settles once every script on the page has run, however late the words arrive (asking readyState later can miss the moment).
  const pageReady = new Promise(r => document.readyState === 'complete' ? r() : document.addEventListener('DOMContentLoaded', () => r(), { once: true }));
  const ready = Promise.all([fetchDict('en'), cur === 'en' ? null : fetchDict(cur)]).then(() => {
    const go = () => { finish(); document.dispatchEvent(new CustomEvent('sb:lang-ready', { detail: { lang: cur } })); };
    pageReady.then(go);
  });
  document.addEventListener('click', e => { const b = e.target.closest('[data-lang-set]'); if (b) setLang(b.dataset.langSet); });
  Object.assign(api, { apply, setLang, ready });
})();
