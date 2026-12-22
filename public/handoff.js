// Scam Bunker — consent before any case leaves the device for claude.ai (docs/COMPETITORS.md §4 item 5).
// Every [data-handoff] button (Simple and Investigator mode) opens this dialog first. Nothing is copied or opened
// until the person presses "Send"; phone numbers, emails and names are removed first unless they untick the box.
// Pure helpers (redaction, what-is-sent list) are exported as window.ScamBunkerHandoff for tests.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;

  // ---------- Copy (new strings; keys for public/locales once i18n lands) ----------
  const COPY = {
    'handoff.title': 'Send this case to claude.ai?',
    'handoff.body': 'This sends the message text, links and any numbers in it to claude.ai, a service run by Anthropic. It will be in your Claude history and in this browser’s history. Your Claude plan applies.',
    'handoff.redact': 'Remove phone numbers, emails and names first',
    'handoff.includes': 'What will be sent:',
    'handoff.item.text': 'The message text',
    'handoff.item.links': 'The links in it',
    'handoff.item.contacts': 'Phone numbers and email addresses in it',
    'handoff.item.contactsRemoved': 'Phone numbers, emails and names: removed',
    'handoff.item.page': 'Text from the web page the link opens',
    'handoff.item.photo': 'Details read from the photo (such as its date and camera). The photo itself is not sent.',
    'handoff.item.photoSent': 'The photo itself, and details read from it (such as its date and camera)',
    'handoff.item.video': 'Details read from the video. The video itself is not sent.',
    'handoff.item.results': 'Scam Bunker’s own findings about it',
    'handoff.long': 'This case is too long for a link, so it will be copied and you paste it into the new Claude chat yourself.',
    'handoff.preview': 'See exactly what will be sent',
    'handoff.previewLabel': 'Text that will be sent to claude.ai',
    'handoff.building': 'Preparing…',
    'handoff.send': 'Send',
    'handoff.cancel': 'Cancel',
    'handoff.sentToast': 'Opened in Claude',
    'handoff.sentToastImage': 'Opened in Claude. Attach the image there too, so Claude can examine it',
    'handoff.copiedToast': 'Case copied. Paste it into the new Claude chat (⌘V)',
    'handoff.copiedToastImage': 'Case copied. Paste it into the new Claude chat (⌘V), then attach the image',
    'handoff.blockedToast': 'Clipboard blocked. Use Copy summary instead',
    'handoff.buildFailed': 'Could not build the prompt: ',
    'consent.title': 'Send this case to {to}?',
    'consent.body': 'This sends the message text, links and any numbers in it to {to}. What happens to it there depends on {to}’s own policy. Nothing is sent until you press Send.',
    'consent.previewLabel': 'Text that will be sent to {to}',
    'consent.cancelled': 'Nothing was sent.',
  };
  const t = (k, vars) => root.ScamBunkerI18n?.tx ? root.ScamBunkerI18n.tx(k, COPY[k], vars) : vars ? COPY[k].replace(/\{(\w+)\}/g, (m, v) => v in vars ? vars[v] : m) : COPY[k];

  // ---------- Redaction ----------
  const PH = { phone: '[phone number removed]', email: '[email removed]', name: '[name removed]' };
  const EMAIL = /[\w.+-]+(?:@|%40)[\w-]+\.[\w.-]*\w/gi;
  // Same shape as the phone extractor in public/scam.js, plus Bangla digits; at least 7 digits; dates are kept.
  const PHONE = /(?:(?<![\w+.:/]|[\w.=/&?#]-)|(?<=-)(?=\+)|(?<=\b(?:phone|tel|telephone|mobile|mob|cell|call|whatsapp|viber|contact|number|no|fax|sms|hotline)\.?[ \t]*:-?[ \t]*))\+?\(?[\d০-৯][\d০-৯ \t\u00a0\u2007\u2009\u202f().-]{5,}[\d০-৯](?!\w|[-.][\d০-৯])/gi;
  const DATE = /^(?:\d{4}[-./]\d{1,2}[-./]\d{1,2}|\d{1,2}[-./]\d{1,2}[-./]\d{2,4})(?![-./]?\d)/;
  // Only a labelled reference ("Order #20241126103", "Tracking number #…") is kept; "my new number #07700900123" is not.
  const ID_HASH = /\b(?:order|ref|reference|tracking|invoice|booking|confirmation|conf|reservation|delivery|shipping|waybill|awb|pnr|policy|application|request|incident|ticket|case|claim|account|acct|customer|member|voucher|parcel|package|shipment|consignment|transaction|txn|receipt|item)(?:\s+(?:no|number|id|code))?\.?:?\s*#$/i;
  // Numbers inside links (wa.me/447700900123, tel:+…, ?phone=…).
  const LINK_PHONE = /(?<=(?:wa\.me\/|t\.me\/\+?|signal\.me\/#p\/|tel:|sms:|callto:|[?&](?:phone|tel|mobile|number|msisdn)=))(?:\+|%2B)?\d{7,15}(?!\w)/gi;
  // Metadata fields that hold a person's name (EXIF Artist, XMP dc:creator, PNG Author…).
  const NAME_KEY = /^(?!.*tool).*(?:artist|creator|author|copyright|credit|owner)/i;
  const NAME = '\\p{Lu}[\\p{Ll}\'’-]+(?:\\s\\p{Lu}[\\p{Ll}\'’-]+){0,2}';
  const NOT_NAMES = new Set(['Customer', 'Customers', 'Sir', 'Madam', 'Mum', 'Mom', 'Mummy', 'Mommy', 'Mama', 'Dad', 'Daddy', 'Papa', 'Mother', 'Father', 'Friend', 'Friends', 'Dear', 'User', 'Member', 'Valued', 'Team', 'There', 'All', 'Everyone', 'Guys', 'Support', 'Admin', 'Manager', 'Recruiter', 'Client', 'Beneficiary', 'Winner', 'Applicant', 'Candidate', 'Account', 'Holder', 'Here', 'Not', 'The', 'Your', 'This', 'Sorry', 'From', 'Just', 'So', 'Very', 'Happy', 'Interested', 'Available', 'Ready', 'Back', 'Busy', 'Fine', 'Good', 'Glad', 'Sure']);
  const NAME_CTX = [
    new RegExp(`\\b(?:Dear|Hi|Hello|Hey|Mr|Mrs|Ms|Miss|Dr|Prof)\\.?[ \\t]+(${NAME})`, 'gu'),
    new RegExp(`\\b(?:[Mm]y name is|[Nn]ame:|I am|I'm|I’m|[Tt]his is|[Ii]t's|[Ii]t’s)[ \\t]+(${NAME})`, 'gu'),
    new RegExp(`\\b(?:Regards|Best regards|Kind regards|Thanks|Thank you|Sincerely|Cheers|Love|Yours)[,!.]?[ \\t]*\\n?[ \\t]*(${NAME})`, 'gu'),
    new RegExp(`^(?:From|To|Reply-To|Sender|Cc):[ \\t]*"?(${NAME})"?[ \\t]*<`, 'gmu'),
  ];
  function namesIn(s) {
    const out = new Set();
    for (const re of NAME_CTX) for (const m of String(s).matchAll(re)) {
      const words = m[1].split(/\s+/); while (words.length && NOT_NAMES.has(words[0])) words.shift();
      const kept = []; for (const w of words) { if (NOT_NAMES.has(w)) break; kept.push(w); }
      if (kept.length) out.add(kept.join(' '));
    }
    return [...out];
  }
  const digits = s => (String(s).match(/[\d০-৯]/g) || []).length;
  function redactText(s, names = namesIn(s)) {
    const phone = (m, at, str) => {
      if (digits(m) < 7) return m;
      // Decimals are not phones: an amount (≤ 8 decimals, 0.01234567 BTC), a coordinate (≤ 180, no leading 0) in a pair (-33.868820, 151.209290) or in a link.
      if (/^\d\.\d{1,8}$/.test(m) || /^(?:0|[1-9]\d{0,2})\.\d{4,8}$/.test(m) && +m <= 180 && (/https?:\/\/\S*$/i.test(str.slice(0, at)) || /^\s*,\s*-?\d{1,3}\.\d/.test(str.slice(at + m.length)) || /\d\.\d+\s*,\s*-?$/.test(str.slice(0, at)))) return m;
      // Keep a leading date or order ID; still remove a number that follows it. When an ID and a phone can't be told
      // apart ("#1234-07700-900123"), privacy wins: only the first group of a short hyphenated ID is kept.
      const isId = str[at - 1] === '#' && ID_HASH.test(str.slice(Math.max(0, at - 32), at));
      // More than 15 digits (E.164 max) cannot be one phone number: keep the whole reference (e.g. 123-4567890-1234567) only when every later group has 7–9 digits (phones are split into shorter groups).
      const whole = isId && m.match(/^[\d০-৯]+(?:[-.][\d০-৯]+)*/);
      const id = whole && digits(whole[0]) > 15 && whole[0].split(/[-.]/).slice(1).every(g => g.length >= 7 && g.length < 10) ? whole : isId && m.match(/^[\d০-৯]+/);
      // A national-format phone ("Delivery #07700900123", "#01712345678") or an international 00-prefixed one ("Ref #00298123456") is removed even after a reference label.
      const lead = id && id[0].match(/^[\d০-৯]+/)[0]; // the first group decides: a phone can't hide inside a long grouped reference
      const d = m.match(DATE) || (id && !(/^[0০][1-9১-৯]/.test(lead) && digits(lead) >= 10 && digits(lead) <= 11) && !(/^[0০]{2}[1-9১-৯]/.test(lead) && digits(lead) <= 17) && id); if (!d) return PH.phone;
      const rest = m.slice(d[0].length); return d[0] + (digits(rest) >= 7 ? rest.match(/^\D*/)[0] + PH.phone : rest);
    };
    let out = String(s).replace(EMAIL, PH.email).replace(PHONE, phone).replace(LINK_PHONE, PH.phone);
    for (const n of names.sort((a, b) => b.length - a.length)) out = out.replace(new RegExp(`(?<![\\p{L}])${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\p{L}])`, 'gu'), PH.name);
    return out;
  }
  // Redacts every string in a case object (text, links, page text, extracted entities…), using names found anywhere in it.
  function redactDeep(obj) {
    const names = new Set(), named = k => NAME_KEY.test(k);
    const collect = (v, k = '') => { if (typeof v === 'string') { namesIn(v).forEach(n => names.add(n)); if (named(k) && /\p{L}/u.test(v)) names.add(v.trim()); } else if (v && typeof v === 'object') Object.entries(v).forEach(([kk, x]) => collect(x, Array.isArray(v) ? k : kk)); };
    collect(obj);
    const list = [...names].filter(Boolean);
    const walk = (v, k = '') => typeof v === 'string' ? (named(k) && /\p{L}/u.test(v) ? PH.name : redactText(v, list)) : Array.isArray(v) ? v.map(x => walk(x, k)) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([kk, x]) => [kk, walk(x, kk)])) : v;
    return walk(obj);
  }

  // Plain list of what a case would send.
  function whatIsSent(kase, { redact, photo } = {}) {
    const c = kase || {}, e = c.heuristics?.entities || {}, items = [];
    if (String(c.text || '').trim()) items.push(t('handoff.item.text'));
    if (c.url || (e.urls || []).length) items.push(t('handoff.item.links'));
    if ((e.phones || []).length || (e.emails || []).length || redact) items.push(t(redact ? 'handoff.item.contactsRemoved' : 'handoff.item.contacts'));
    if (c.page && !c.page.error && String(c.page.markdown || '').trim()) items.push(t('handoff.item.page'));
    if (c.forensics) items.push(t(photo ? 'handoff.item.photoSent' : 'handoff.item.photo'));
    if (c.video) items.push(t('handoff.item.video'));
    items.push(t('handoff.item.results'));
    return items;
  }

  const URL_LIMIT = 7000; // longer prompts go through the clipboard instead of the URL
  const claudeUrl = p => p.length < URL_LIMIT ? 'https://claude.ai/new?q=' + encodeURIComponent(p) : 'https://claude.ai/new';

  // Cases handed off are remembered (ids only) so the footer stays honest when a case is reopened.
  const SENT_KEY = 'scambunker.sent';
  const sentIds = () => { try { return JSON.parse(localStorage.getItem(SENT_KEY) || '[]'); } catch { return []; } };
  const wasSent = c => !!c && (!!c.sentTo || (!!c.id && sentIds().includes(c.id)));
  function markSent(c, to = 'claude.ai') {
    if (!c) return; c.sentTo = to;
    if (c.id) try { localStorage.setItem(SENT_KEY, JSON.stringify([c.id, ...sentIds().filter(x => x !== c.id)].slice(0, 500))); } catch { }
  }

  // Anything that is not on this device or this computer is remote, and needs consent first (ScamBunker.ai providers).
  const isRemote = p => !p || (typeof p.isLocal === 'function' ? !p.isLocal() : p.kind !== 'local');
  const api = { COPY, PH, URL_LIMIT, namesIn, redactText, redactDeep, whatIsSent, claudeUrl, wasSent, markSent, isRemote };
  root.ScamBunkerHandoff = api;
  if (typeof document === 'undefined') return;

  // ---------- Dialog ----------
  const esc = s => String(s).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
  let dlg = null;
  function ensureDialog() {
    if (dlg) return dlg;
    dlg = document.createElement('dialog');
    dlg.id = 'dlg-handoff'; dlg.className = 'drawer handoff-dlg';
    dlg.setAttribute('aria-labelledby', 'handoff-h'); dlg.setAttribute('aria-describedby', 'handoff-body');
    dlg.innerHTML = `<form method="dialog">
      <header role="none"><h3 id="handoff-h">${esc(t('handoff.title'))}</h3></header>
      <p id="handoff-body">${esc(t('handoff.body'))}</p>
      <label class="handoff-redact"><input type="checkbox" id="handoff-redact" checked> <span>${esc(t('handoff.redact'))}</span></label>
      <div><p class="handoff-inc">${esc(t('handoff.includes'))}</p><ul id="handoff-items" class="handoff-items"></ul></div>
      <p id="handoff-long" class="muted" hidden>${esc(t('handoff.long'))}</p>
      <details><summary>${esc(t('handoff.preview'))}</summary><label class="sr-only" for="handoff-preview">${esc(t('handoff.previewLabel'))}</label><textarea id="handoff-preview" readonly rows="8"></textarea></details>
      <footer role="none"><button type="button" class="ghost" value="cancel" data-handoff-cancel>${esc(t('handoff.cancel'))}</button><button type="button" class="primary sm" data-handoff-send>${esc(t('handoff.send'))}</button></footer>
    </form>`;
    document.body.appendChild(dlg);
    // Keep Tab inside the dialog (showModal makes the page inert; this also stops focus escaping to the browser UI).
    dlg.addEventListener('keydown', e => {
      if (e.key !== 'Tab') return;
      const f = [...dlg.querySelectorAll('button, input, textarea, summary')].filter(x => !x.disabled && x.offsetParent !== null);
      if (!f.length) return;
      const first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    });
    return dlg;
  }

  // opts: { case, build({ redact }) -> Promise<string> }. Resolves true once sent, false if cancelled.
  // to: a provider label for the AI paths (public/ai.js, app.js, video.js); default claude.ai opens a new chat.
  // extra: more "What will be sent" lines (e.g. a video frame). Resolves true once sent, false if cancelled;
  // with onSend, Send calls onSend({ redact }) instead of opening claude.ai.
  function confirm({ case: kase, build, to, extra = [], photo = false, onSend: deliver }) {
    const d = ensureDialog(), opener = document.activeElement;
    d.querySelector('#handoff-h').textContent = to ? t('consent.title', { to }) : t('handoff.title');
    d.querySelector('#handoff-body').textContent = to ? t('consent.body', { to }) : t('handoff.body');
    d.querySelector('label[for="handoff-preview"]').textContent = to ? t('consent.previewLabel', { to }) : t('handoff.previewLabel');
    const box = d.querySelector('#handoff-redact'), send = d.querySelector('[data-handoff-send]'), cancel = d.querySelector('[data-handoff-cancel]');
    const items = d.querySelector('#handoff-items'), preview = d.querySelector('#handoff-preview'), long = d.querySelector('#handoff-long');
    box.checked = true;
    let prompt = null, seq = 0;
    const refresh = async () => {
      const my = ++seq; prompt = null; send.disabled = true; send.textContent = t('handoff.building');
      items.innerHTML = [...extra, ...whatIsSent(kase, { redact: box.checked, photo: photo && !box.checked })].map(x => `<li>${esc(x)}</li>`).join('');
      try {
        const p = await build({ redact: box.checked });
        if (my !== seq) return;
        prompt = p; preview.value = p; long.hidden = !!to || p.length < URL_LIMIT;
        send.disabled = false; send.textContent = t('handoff.send');
      } catch (err) { if (my === seq) { root.ScamBunker?.toast?.(t('handoff.buildFailed') + err.message); d.close('cancel'); } }
    };
    return new Promise(resolve => {
      const done = async ok => {
        box.removeEventListener('change', refresh); send.removeEventListener('click', onSend); cancel.removeEventListener('click', onCancel); d.removeEventListener('close', onClose);
        if (d.open) d.close();
        const back = opener?.isConnected ? opener : [...document.querySelectorAll('[data-handoff]')].find(b => b.offsetParent !== null);
        back?.focus({ preventScroll: true });
        resolve(ok);
      };
      const onSend = async () => {
        if (!prompt) return;
        if (deliver) { const redact = box.checked; done(true); deliver({ redact }); return; }
        const p = prompt;
        let copied = false; try { await navigator.clipboard.writeText(p); copied = true; } catch { }
        window.open(claudeUrl(p), '_blank', 'noopener');
        const img = !!kase?.forensics, short = p.length < URL_LIMIT;
        if (short) markSent(kase);
        root.ScamBunker?.toast?.(t(short ? (img ? 'handoff.sentToastImage' : 'handoff.sentToast') : copied ? (img ? 'handoff.copiedToastImage' : 'handoff.copiedToast') : 'handoff.blockedToast'));
        document.dispatchEvent(new CustomEvent('sb:handoff', { detail: { case: kase, to: 'claude.ai', sent: short } }));
        done(true);
      };
      const onCancel = () => done(false);
      const onClose = () => done(false);
      box.addEventListener('change', refresh); send.addEventListener('click', onSend); cancel.addEventListener('click', onCancel); d.addEventListener('close', onClose);
      d.showModal();
      d.querySelector('details').open = false;
      cancel.focus();
      refresh();
    });
  }
  api.confirm = confirm;
  // For the AI paths: resolves { redact } once the person presses Send, or null if they cancel. Nothing is sent before.
  api.consent = ({ case: kase, to, build, extra, photo }) => new Promise(resolve => {
    confirm({ case: kase, to, extra, photo, build, onSend: o => resolve(o) }).then(ok => { if (!ok) resolve(null); });
  });
})();
