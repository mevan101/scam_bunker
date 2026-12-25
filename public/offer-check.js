// Scam Bunker — "Offer letter or email?" (docs/OFFER_LETTERS.md).
// Reads PDF, Word and saved email files on the device, checks a letter against itself, its file and its sender, and shows
// what was found with how to confirm the offer. Reading: public/shared/doc-read.js, eml-read.js. Checks: offer-core.js.
// Only two things use the network, each behind its own button that says what it sends: the email's signing key, and the
// age of the organisation's website.
(function () {
  'use strict';
  const P = window.ScamBunkerPii, G = window.ScamBunkerPdfSign, W = window.ScamBunkerSender, O = window.ScamBunkerOffer, D = window.ScamBunkerDoc, E = window.ScamBunkerEml, SB = window.ScamBunker;
  if (!O || !D || !E || !SB) return;
  const esc = SB.esc, $ = s => document.querySelector(s);
  const STR = {
    button: 'Offer letter or email? Check it here', title: 'Check an offer letter or email', close: 'Close',
    lede: 'Choose the letter or the email they sent you. It is read on your device and is not uploaded.',
    choose: 'Choose a file', kinds: 'PDF, Word (.docx), saved email (.eml), or a clear photo or screenshot.',
    emailH: 'How to save an email as a file', emailWhy: 'The saved email shows who really sent it. A forwarded copy or a screenshot does not.',
    gmail: 'Gmail, on a computer: open the email, press ⋮ next to Reply, then “Download message”.', outlook: 'Outlook on the web: open the email, press ⋯, then “Download” or “Save as”.', apple: 'Apple Mail: File, “Save As…”, then “Raw Message Source”.',
    phone: 'On a phone: save the attached letter and choose it here, or take a screenshot of the email with the sender’s full address showing.',
    cardLetter: 'Offer letter check', cardEmail: 'About this email', cardFile: 'About this file',
    fDate: 'Date on the letter', fSender: 'Email sent from', fEmails: 'Email addresses in it', fSites: 'Websites in it', fTool: 'File made with', fAuthor: 'Author in the file', fMade: 'File made on', fChanged: 'File changed on', fSigned: 'Digital signature', signedYes: 'The file has one of a kind we cannot check here. Open it in Adobe Reader to see who signed it.', psValid: 'Signed with a certificate in the name of {name}, issued by {issuer}. The signed part has not been changed.', psSelf: 'Signed, but the signer made the certificate themselves, with the name {name}. Anyone can do that, so the name proves nothing.', psIssuer: 'We cannot check here if {issuer} is a trusted company. Adobe Reader can.', psLater: 'Something was added to the file after it was signed, so what you see may not be what was signed.', psChanged: 'The file was changed after it was signed, or the signature is not real. The signature is in the name of {name}.', noName: 'no name', fMark: 'Watermark text', markNote: 'A watermark, logo or stamp proves nothing. Anyone can copy one.', markSample: 'The letter has “{word}” across the page. A final letter would not normally have that.', fReply: 'Replies go to', fRoute: 'Handed over by', none: 'None found',
    confirm: 'Confirm it with the organisation', step1: 'Find their official website yourself. Do not use a link, phone number or email address from the letter.', step2: 'Ask them if the offer is real. You can send this message:', step3: 'Do not pay, and do not send your passport, until they reply.',
    msg: 'Hello. I received a letter in your organisation’s name, dated {date}, offering me {what}. Could you please confirm whether you sent it? I can send you a copy. Thank you.', msgJob: 'a job', msgStudy: 'a place to study', msgPlain: 'Hello. I received a letter in your organisation’s name, offering me {what}. Could you please confirm whether you sent it? I can send you a copy. Thank you.',
    copy: 'Copy the message', copied: 'Copied', act: 'Ask the organisation if the offer is real, using contact details you find yourself, not the ones in the letter.',
    money: 'Money in this letter', moneyQ: 'We cannot always tell a fee from a benefit, so read these yourself. If any of them asks you to pay someone, stop and confirm it first.', moneyNone: 'We found no sentence about a fee. If anyone asks you to pay by phone or message, treat that as a warning sign.',
    sndH: 'Who sent this email', sndConfirmed: 'Confirmed: it came through {domain}', sndFree: 'It came from a free {domain} account, which anyone can open', sndForged: 'The sender address looks forged', sndDoubt: 'There is a reason to doubt the sender', sndUnknown: 'We cannot confirm the sender yet',
    byTwoFrom: 'The email has more than one “From” line. That is a trick to show you one address and hide another.', byAlikeLetters: 'It was sent from {domain}, which looks almost the same as {real}, the website in the letter. Look at each letter.', byAlikeEnding: 'It was sent from {domain}, but the letter names {real}. Same name, different ending. They can belong to different people.', byAlikeAdded: 'It was sent from {domain}, but the letter names {real}. Anyone can register a name with an extra word in it.', byNoMail: '{domain} is not set up to receive email, so a real organisation would not normally write from it.', byServiceFail: 'The mail service that received this email wrote that it failed the check for forged senders.', byStrict: '{domain} tells mail services to stop email that is not proven to be theirs, and we found no valid signature from them here. Copying or forwarding an email can also remove it.', byOpen: '{domain} has not published a rule against forged email, so other people can put this address on their email.',
    sig: 'Check who really sent it', sigNote: 'This asks Google’s public DNS for the signing key and email rules of {domain}. Only that name is sent.', sigNone: 'This email has no signature to check, or it was lost when the email was saved.',
    sigPass: 'The signature is valid: this email really came through {domain}, and it was not changed. That does not prove the offer is real. An account can be hacked, and anyone can buy a website name.', sigFree: 'The signature is valid: this email really came from a {domain} account. Anyone can open one, so it says nothing about the organisation.',
    sigOther: 'The email is signed by {domain}, not by the address it says it is from. Mailing services do this too, so it settles nothing.', sigFail: 'The signature does not match. The email may have been changed or faked, but saving or forwarding an email can also break it.', sigNokey: 'The signing key is no longer published, so the signature cannot be checked. That is normal for older emails.', sigUnsupported: 'This kind of signature cannot be checked here.', sigError: 'The lookup did not work. Check your internet connection and try again.',
    age: 'Check how old {domain} is', ageNote: 'This sends only the website name to a public registration lookup.', ageOut: '{domain} was registered on {date}.', ageNew: '{domain} was registered on {date}, less than six months ago. An established employer or university would normally have an older one.', ageNone: 'Could not find when {domain} was registered. Many .bd names are not in the public lookup.', wait: 'Checking…',
    more: 'Did we miss a personal detail? Type it to remove it from this result and from your saved copy', moreDo: 'Remove', moreDone: 'Removed.', moreNone: 'We did not find that in this result.',
    hid: 'Personal details replaced with made-up ones such as John Doe: {n}. We can miss some, so check before you share.',
    read: 'Read on this device: {what}.', words: '{n} words', scanned: 'The letter is a scanned picture, so its text was read from the picture. Some words may be wrong.', partly: 'Some of the text in this file could not be read. A screenshot of the letter may work better.', pictures: 'The file also has pictures whose text was not read.',
    eLocked: 'This PDF needs a password, so we can’t read it. Open it, take a screenshot of the letter, and add that.', eDoc: 'We can’t read this older Word format. Save it as PDF or .docx, or add a screenshot.', eMsg: 'We can’t read Outlook .msg files. In Outlook on the web, download the email as .eml, or copy its text here.', eBig: 'This file is too big to read here. Add a screenshot of the letter instead.', eEmpty: 'We couldn’t find any text in this file. Add a screenshot of the letter instead.', eBad: 'We couldn’t read this file. Add a screenshot of the letter, or paste its text.',
  };
  const OUT = {
    partly: { title: 'We could not read all of this letter', text: 'So we cannot say whether anything is wrong with it. Take a clear screenshot of each page and check that instead.' },
    stop: { title: 'Stop. This letter has a serious warning sign', text: 'Do not pay, and do not send documents. Confirm it with the organisation first.' },
    check: { title: 'Some points to check first', text: 'Each one can have an honest reason. Confirm the offer with the organisation before you act.' },
    none: { title: 'We found nothing that does not match', text: 'That does not prove the letter is real. Logos, stamps and signatures are easy to copy. Only the organisation can confirm it.' },
  };
  const tx = (k, en, vars) => window.ScamBunkerI18n ? window.ScamBunkerI18n.tx(k, en, vars) : en.replace(/\{(\w+)\}/g, (m, n) => vars && n in vars ? vars[n] : m);
  const L = (k, vars) => tx('offer.ui.' + k, STR[k], vars);
  const loc = () => document.documentElement.lang === 'bn' ? 'bn-BD' : 'en-GB';
  const date = v => { const t = new Date(v); return Number.isFinite(+t) ? new Intl.DateTimeFormat(loc(), { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).format(t) : ''; };
  const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  const pretty = vars => vars && Object.fromEntries(Object.entries(vars).map(([k, v]) => [k, /^\d{4}-\d\d-\d\d$/.test(v) ? date(v) : DAYS.includes(v) ? new Intl.DateTimeFormat(loc(), { weekday: 'long', timeZone: 'UTC' }).format(new Date(Date.UTC(2023, 0, 1 + DAYS.indexOf(v)))) : v]));
  const isFree = d => { const e = window.ScamBunkerContact && window.ScamBunkerContact.analyzeEmail('x@' + d); return !!e && e.kind === 'Free personal account'; };

  // ---------- Reading ----------
  const chosen = new Set(), keyOf = f => `${f.name}|${f.size}|${f.lastModified}`; // files picked as "a letter": a photo of paper is read too
  const isImage = f => !!f && (/^image\//.test(f.type || '') || /\.(png|jpe?g|webp|heic|avif)$/i.test(f.name || ''));
  const isDoc = f => !!f && (/^(application\/pdf|message\/rfc822|application\/msword|application\/vnd\.(openxmlformats-officedocument\.wordprocessingml\.document|ms-outlook))$/.test(f.type || '') || /\.(pdf|docx?|eml|msg)$/i.test(f.name || ''));
  const rawEmail = t => !!window.ScamBunkerContact && window.ScamBunkerContact.headerScore(t) >= 0.7 && /^mime-version\s*:/im.test(t) && /^content-type\s*:\s*multipart\//im.test(t);
  const words = t => (String(t).match(/[\p{L}\p{N}]+/gu) || []).length;
  const ERR = { 'too-big': 'eBig', msg: 'eMsg', doc: 'eDoc', locked: 'eLocked' };
  let pending = null; // what the last file gave, picked up by its own case

  async function ocr(file) {
    const Media = window.ScamBunkerIntakeMedia; if (!Media || !Media.process) return '';
    const r = await Media.process(file, { ocr: true }); return (r && r.ocr && r.ocr.text) || '';
  }
  async function readDoc(u8, name, notes) {
    const doc = await D.read(u8, name); if (doc.kind === 'pdf' && doc.signed) doc.signatures = await G.verify(u8).catch(() => []); if (doc.encrypted) throw Object.assign(new Error('locked'), { code: 'locked' });
    if (words(doc.text) < 15 && doc.images.length) {
      const got = []; for (const [i, im] of doc.images.entries()) got.push(await ocr(new File([im.jpeg], `page-${i + 1}.jpg`, { type: 'image/jpeg' })));
      doc.text = [doc.text, ...got].filter(Boolean).join('\n\n'); doc.scanned = !!got.join('').trim(); if (doc.scanned) notes.push(L('scanned'));
    } else if (doc.unreadable > 0.1) notes.push(L('partly'));
    else if (doc.images.length || doc.unreadImages || doc.hasPictures) notes.push(L('pictures'));
    return doc;
  }
  async function readEmail(u8, notes) {
    const mail = E.parse(u8), docs = [];
    for (const f of mail.files.slice(0, 5)) {
      const inner = f.type === 'message/rfc822' || /\.eml$/i.test(f.name) ? E.parse(f.bytes) : null; // a forwarded email, attached whole
      if (inner) { mail.text += '\n\n' + inner.text; for (const g of inner.files.slice(0, 3)) if (/\.(pdf|docx)$/i.test(g.name)) mail.files.push(g); continue; }
      if (!/\.(pdf|docx)$/i.test(f.name) && !/pdf|wordprocessingml/.test(f.type)) continue;
      try { docs.push({ name: f.name, doc: await readDoc(f.bytes, f.name, notes) }); } catch (e) { notes.push(`${f.name}: ${L(ERR[e.code] || 'eBad')}`); }
    }
    return { mail, docs };
  }
  async function extract(input) {
    const f = input.file, notes = [], p = { doc: null, mail: null, text: '', body: '', chosen: !!f && chosen.has(keyOf(f)) && !/\.eml$/i.test(f.name) }; pending = null;
    try {
      if (f && isImage(f)) { p.text = await ocr(f); p.image = true; }
      else if (!f && !rawEmail(input.text)) p.text = input.text;
      else {
        const u8 = f ? new Uint8Array(await f.arrayBuffer()) : new TextEncoder().encode(input.text);
        if (u8.length > D.MAX.file) throw Object.assign(new Error('too big'), { code: 'too-big' });
        if (!f || D.sniff(u8, f.name) === 'eml') {
          const { mail, docs } = await readEmail(u8, notes); p.mail = mail;
          const main = docs.find(d => O.isLetter(d.doc.text)) || docs[0]; p.doc = main ? main.doc : null; p.body = mail.text; p.text = main ? main.doc.text : mail.text;
          const subject = (mail.headers.find(h => /^subject$/i.test(h[0])) || [])[1] || '';
          p.all = [window.ScamBunkerContact.decodeWords(subject), mail.text, ...docs.map(d => d.doc.text)].filter(Boolean).join('\n\n');
        } else { p.doc = await readDoc(u8, f.name, notes); p.text = p.doc.text; }
      }
    } catch (e) { console.debug('offer-check: could not read the file', e); return { text: f ? '' : undefined, attachments: [], error: L(ERR[e.code] || 'eBad') }; }
    // Passport and ID numbers are hidden here, before the text is shown, saved in the history or given to anything else.
    const to = p.mail ? receiver(p.mail) : []; let hid = 0;
    ['text', 'body', 'all'].forEach(k => { if (p[k]) { const r = P.standIn(p[k].slice(0, 20000), { to }); p[k] = r.text; if (k === 'all' || !p.all) hid = r.total; } });
    // The sender check gets the header lines without the reader's own address, which also appears in "Received: … for <…>".
    if (p.mail) { let head = p.mail.head.replace(/^(?:to|cc|bcc|delivered-to|x-original-to|envelope-to|x-forwarded-(?:to|for))[ \t]*:.*(?:\r?\n[ \t].*)*\r?\n?/gim, ''); for (const t of to) head = P.hide(head, t.address); window.ScamBunkerContact.fromFile(head + '\n\n' + p.body); }
    const all = p.all || p.text; if (!all.trim()) { if (window.ScamBunkerContact) window.ScamBunkerContact.fromFile(null); return { text: '', attachments: [], error: L('eEmpty') }; }
    if (hid) notes.push(L('hid', { n: hid }));
    p.all = all; p.notes = notes.slice(); pending = p; notes.unshift(L('read', { what: L('words', { n: words(all) }) }));
    // A photo still goes through the picture checks. Pasted text is replaced by what was read from it.
    if (!f) input.text = '';
    return { text: all, attachments: p.image ? [f] : [], notes };
  }
  const receiver = mail => mail.headers.filter(x => /^(?:to|delivered-to|cc)$/i.test(x[0])).flatMap(x => x[1].split(',')).slice(0, 10).map(v => window.ScamBunkerContact.parseAddress(v)).filter(Boolean);
  SB.registerIntake({ id: 'offer-file', label: 'Letter or email file', detect: i => i.file ? (isDoc(i.file) || (isImage(i.file) && chosen.has(keyOf(i.file))) ? 0.99 : 0) /* a pasted letter comes here too, so personal details are hidden before it is saved */ : rawEmail(String(i.text || '')) || O.isLetter(String(i.text || '')) && window.ScamBunkerContact.headerScore(i.text) < 0.5 && P.standIn(i.text).total ? 0.99 : 0, extract });

  // ---------- Checking ----------
  const senderOf = mail => { const h = mail && mail.headers.find(x => /^from$/i.test(x[0])), a = h && window.ScamBunkerContact.parseAddress(h[1]); return a ? a.address : ''; };
  function check(p) {
    const email = p.mail ? { from: senderOf(p.mail), links: p.mail.links } : null, kind = O.kindOf(p.all || p.text) || (p.chosen ? 'job' : null);
    const a = O.analyze({ text: p.text, doc: p.doc, email, kind, asLetter: !!p.chosen });
    const cover = p.body && p.doc ? O.analyze({ text: p.body, kind }) : null; if (cover) { a.money = [...new Set([...cover.money, ...a.money])].slice(0, 8); for (const s of cover.signals) if ((s.strength === 'strong' || ['holdPassport', 'sureVisa'].includes(s.id)) && !a.signals.some(x => x.id === s.id)) a.signals.unshift(s); }
    if (a.signals.some(s => s.strength === 'strong')) a.outcome = 'stop';
    Object.assign(a, { from: email ? email.from : '', mail: p.mail, doc: p.doc, notes: p.notes || [] });
    if (a.mail && a.from) { a.dom = a.from.split('@')[1]; a.head = window.ScamBunkerContact.analyzeHeaders(a.mail.head); who(a); }
    return a;
  }
  const found = new WeakMap();
  function apply(c, p, fresh) {
    const a = check(p); if (!a.letter && !p.doc && !p.mail) return;
    found.set(c, a);
    if (fresh) {
      // A weak sign alone is common in honest letters: it is shown, and does not change the answer.
      if (a.signals.length) SB.addReasons(c, a.signals.slice(0, 4).map(s => ({ text: s.text, key: s.key, vars: pretty(s.vars), weight: s.strength === 'weak' ? 'info' : s.strength, quote: s.quote, source: 'offer letter' })));
      if (a.dom) sayWho(c, a);
      const mark = a.doc && (a.doc.watermarks || []).map(w => /\b(sample|specimen|draft|void|demo|trial|not valid|unregistered|evaluation)\b|নমুনা|খসড়া/iu.exec(w)).find(Boolean), broken = a.doc && (a.doc.signatures || []).find(s => s.state === 'changed');
      if (mark) { SB.addReasons(c, [{ text: STR.markSample.replace('{word}', mark[0]), key: 'offer.ui.markSample', vars: { word: mark[0] }, weight: 'moderate', source: 'watermark' }]); if (a.outcome === 'none') a.outcome = 'check'; }
      if (broken) { const name = broken.signer || STR.noName; SB.addReasons(c, [{ text: STR.psChanged.replace('{name}', name), key: 'offer.ui.psChanged', vars: { name }, weight: 'strong', source: 'digital signature' }]); a.outcome = 'stop'; }
      if (a.kind) SB.addActions(c, [{ first: true, key: 'offer.ui.act', text: STR.act }]);
    }
    place();
  }
  document.addEventListener('sb:case', e => {
    const c = e.detail, p = pending; if (!c) return; pending = null;
    if (p && String(c.text || '').startsWith(p.all.trim().slice(0, 200))) { apply(c, p, true); return; }
    if (O.isLetter(c.text)) { apply(c, { text: c.text }, true); return; }
    // A screenshot of a letter: its text was read by the screenshot reader and is not part of the case.
    const img = c.intake && (c.intake.attachments || [])[0], M = window.ScamBunkerIntakeMedia;
    if (img && isImage(img) && M && M.process) Promise.resolve(M.process(img)).then(r => { const t = r && r.ocr && r.ocr.text; if (t && O.isLetter(t)) apply(c, { text: P.standIn(t).text }, true); }).catch(() => { });
  });
  document.addEventListener('sb:case-open', e => { const c = e.detail; if (c && !found.has(c) && O.isLetter(c.text)) apply(c, { text: c.text }, false); });

  // ---------- The card ----------
  const row = (k, v) => v ? `<div><dt>${esc(L(k))}</dt><dd>${esc(v)}</dd></div>` : '';
  const message = a => L(a.facts.date ? 'msg' : 'msgPlain', { date: a.facts.date && date(a.facts.date), what: L(a.kind === 'study' ? 'msgStudy' : 'msgJob') });
  function cardHTML(c, a) {
    const f = a.facts, v = c.final || c.local, bad = v && ['Scam', 'Likely scam', 'Suspicious'].includes(v.verdict);
    const half = a.doc && a.doc.unreadable > 0.1 && !a.doc.scanned, o = a.outcome === 'none' && bad ? 'check' : a.outcome === 'none' && half ? 'partly' : a.outcome, sigs = a.mail ? E.signatures(a.mail) : [], doms = [...new Set([...f.domains, ...(a.from ? [window.ScamBunkerContact.regDomain(a.from.split('@')[1])] : [])])].filter(d => !isFree(d)).slice(0, 2);
    const outT = o === 'check' && a.outcome === 'none' ? { title: tx('offer.out.verdict.title', VERDICT.title), text: tx('offer.out.verdict.text', VERDICT.text) } : { title: tx(`offer.out.${o}.title`, OUT[o].title), text: tx(`offer.out.${o}.text`, OUT[o].text) };
    return `<section class="s-card s-sec s-offer-card" data-offer-card aria-labelledby="s-offer-h"><h3 id="s-offer-h">${esc(L(a.letter ? 'cardLetter' : a.mail ? 'cardEmail' : 'cardFile'))}</h3>
      ${a.kind ? `<div class="s-visa-out is-${o}"><h4>${esc(outT.title)}</h4><p>${esc(outT.text)}</p></div>` : ''}
      ${a.notes.map(n => `<p class="s-visa-src">${esc(n)}</p>`).join('')}
      <dl class="s-offer-facts">${row('fSender', a.from)}${a.head ? row('fReply', a.head.replyTo && a.head.replyTo.address !== a.from ? a.head.replyTo.address : '') + row('fRoute', route(a.head)) : ''}${a.letter ? row('fDate', f.date ? date(f.date) : f.dateText || L('none')) : ''}${a.letter ? row('fEmails', f.emails.join(', ') || L('none')) + row('fSites', f.sites.join(', ') || L('none')) : ''}${row('fTool', f.tool)}${row('fMark', a.doc && (a.doc.watermarks || []).join(' · '))}${row('fAuthor', f.author)}${row('fMade', f.made && date(f.made))}${row('fChanged', f.changed && f.changed.slice(0, 10) !== f.made.slice(0, 10) ? date(f.changed) : '')}</dl>
      ${a.kind ? `<h4 class="s-paid-sub">${esc(L('money'))}</h4>${a.money.length ? `<p>${esc(L('moneyQ'))}</p><ul class="s-offer-money">${a.money.map(x => `<li><q>${esc(x)}</q></li>`).join('')}</ul>` : half ? '' : `<p>${esc(L('moneyNone'))}</p>`}` : ''}
      ${a.doc && (a.doc.watermarks || []).length ? `<p class="s-visa-src">${esc(L('markNote'))}</p>` : ''}${signHTML(a.doc)}
      ${a.mail && a.from ? `<h4 class="s-paid-sub">${esc(L('sndH'))}</h4><p><b>${esc(L('snd' + cap(a.who.state), { domain: a.sig && a.sig.domain || a.dom }))}</b></p>${a.who.why.length ? `<ul class="s-offer-money">${a.who.why.map(k => `<li>${esc(whyText(a, k).text)}</li>`).join('')}</ul>` : ''}
      <div class="s-offer-net"><button type="button" class="ghost s-btn" data-offer-sig>${esc(L('sig'))}</button><p class="s-visa-src">${esc(L('sigNote', { domain: [...new Set([...sigs.map(s => s.t.d), a.dom])].join(', ') }))}</p><p role="status" data-offer-sig-out>${a.sig ? esc(sigText(a.sig)) : ''}</p></div>` : ''}
      ${doms.map(d => `<div class="s-offer-net"><button type="button" class="ghost s-btn" data-offer-age="${esc(d)}">${esc(L('age', { domain: d }))}</button><p class="s-visa-src">${esc(L('ageNote'))}</p><p role="status">${a.ages && a.ages[d] ? esc(ageText(d, a.ages[d])) : ''}</p></div>`).join('')}
      <form class="s-offer-hide" data-offer-hide><label for="s-offer-hide-i">${esc(L('more'))}</label><div><input id="s-offer-hide-i" type="text" autocomplete="off" maxlength="80"><button type="submit" class="ghost s-btn">${esc(L('moreDo'))}</button></div><p role="status"></p></form>
      ${a.kind ? `<h4 class="s-paid-sub">${esc(L('confirm'))}</h4><ol class="s-offer-steps"><li>${esc(L('step1'))}</li><li>${esc(L('step2'))}<blockquote>${esc(message(a))}</blockquote><button type="button" class="ghost s-btn" data-offer-copy>${esc(L('copy'))}</button></li><li>${esc(L('step3'))}</li></ol>` : ''}</section>`;
  }
  const VERDICT = { title: 'The rest of the check found warning signs', text: 'See the reasons above. Confirm the offer with the organisation before you act.' };
  const result = document.getElementById('s-result');
  function place() {
    if (!result) return; const c = SB.current, a = c && found.get(c), old = result.querySelector('[data-offer-card]');
    if (old || !a) return; const why = result.querySelector('[aria-labelledby="s-why-h"]'); if (why) why.insertAdjacentHTML('afterend', cardHTML(c, a));
  }
  const redraw = () => { const old = result && result.querySelector('[data-offer-card]'); if (old) old.remove(); place(); };
  if (result) new MutationObserver(place).observe(result, { childList: true });

  // ---------- The two lookups ----------
  const cap = s => s[0].toUpperCase() + s.slice(1);
  // The server that handed the email to the receiving service. That line is the last one written, by the receiver, so the sender cannot fake it in a fresh download.
  const route = h => { const x = [...h.hops].reverse().find(x => x.ip && x.from && !/^(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01])|f[cde])[.:\da-f]*/i.test(x.ip)); return x ? `${x.from} (${x.ip})`.slice(0, 160) : ''; };
  // Where it was sent from, joined into one answer. Runs once without the network, and again after the lookup.
  function who(a) {
    const real = a.facts.domains.filter(d => d !== a.dom && !isFree(d));
    a.who = W.judge({ domain: a.dom, free: isFree(a.dom), froms: E.fromOf(a.mail).length, dkim: a.sig ? a.sig.result : 'error', dmarc: a.head && a.head.auth.dmarc, policy: a.net ? a.net.policy : undefined, mail: a.net ? a.net.mail : undefined, real });
  }
  function whyText(a, k) {
    const id = k === 'alike' ? 'byAlike' + cap(a.who.alike.how === 'close' ? 'letters' : a.who.alike.how) : 'by' + cap(k), vars = { domain: a.dom, real: a.who.alike ? a.who.alike.real : '' };
    return { id, vars, text: L(id, vars), en: STR[id].replace(/\{(\w+)\}/g, (m, v) => vars[v] || m), weight: { twoFrom: 'strong', serviceFail: 'moderate', noMail: 'moderate', strict: 'moderate', open: 'info' }[k] || (a.who.alike && a.who.alike.how === 'letters' ? 'strong' : 'moderate') };
  }
  function sayWho(c, a) { // each point reaches the main result once
    a.said = a.said || new Set(); const fresh = a.who.why.filter(k => !a.said.has(k) && k !== 'open'); fresh.forEach(k => a.said.add(k));
    if (a.who.state === 'forged') a.outcome = 'stop'; else if (fresh.length && a.outcome === 'none') a.outcome = 'check';
    if (fresh.length) SB.addReasons(c, fresh.map(k => { const w = whyText(a, k); return { text: w.en, key: 'offer.ui.' + w.id, vars: w.vars, weight: w.weight, source: 'sender' }; }));
  }
  function signHTML(doc) {
    const l = doc && doc.signatures || []; if (!l.length) return doc && doc.signed ? `<h4 class="s-paid-sub">${esc(L('fSigned'))}</h4><p>${esc(L('signedYes'))}</p>` : '';
    return `<h4 class="s-paid-sub">${esc(L('fSigned'))}</h4><ul class="s-offer-money">${l.map((s, i) => { const v = { name: [...new Set([s.signer, s.org].filter(Boolean))].join(', ') || L('noName'), issuer: s.issuer || L('noName') };
      return `<li>${esc(s.state === 'unknown' ? L('signedYes') : s.state === 'changed' ? L('psChanged', v) : s.self ? L('psSelf', v) : L('psValid', v) + ' ' + L('psIssuer', v))}${s.state === 'valid' && !s.whole && i === l.length - 1 ? ' ' + esc(L('psLater')) : ''}</li>`; }).join('')}</ul>`;
  }
  async function dns(name, type) {
    const bad = () => Object.assign(new Error('lookup'), { code: 'lookup' }); let j;
    try { const r = await fetch(`https://dns.google/resolve?type=${type}&name=${encodeURIComponent(name)}`, { credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(9000) }); if (!r.ok) throw bad(); j = await r.json(); } catch { throw bad(); }
    if (j.Status !== 0 && j.Status !== 3) throw bad();
    return (j.Answer || []).filter(x => x.type === { TXT: 16, MX: 15, A: 1 }[type]).map(x => type === 'TXT' && /^"/.test(x.data) ? x.data.replace(/^"|"$/g, '').replace(/"\s*"/g, '') : String(x.data));
  }
  // What the sender's domain has published: its rule about forged email, and whether it can receive email at all.
  async function published(d) {
    const top = window.ScamBunkerContact.regDomain(d), rule = async n => W.policy((await dns('_dmarc.' + n, 'TXT')).find(x => /DMARC1/i.test(x)));
    const [policy, mx] = await Promise.all([rule(d).then(p => p || (top !== d ? rule(top) : p)), dns(d, 'MX')]), real = mx.filter(x => !/^\d+\s+\.?$/.test(x.trim()));
    return { policy, mail: real.length > 0 || (!mx.length && (await dns(d, 'A')).length > 0) };
  }
  const sigText = r => r.result === 'pass' ? L(isFree(r.domain) ? 'sigFree' : 'sigPass', { domain: r.domain }) : L({ other: 'sigOther', fail: 'sigFail', nokey: 'sigNokey', unsupported: 'sigUnsupported', none: 'sigNone' }[r.result] || 'sigError', { domain: r.domain || '' });
  const txt = async name => (await dns(name, 'TXT')).find(x => /(?:^|;)\s*p\s*=/.test(x)) || '';
  const ageText = (d, r) => { if (!r.date) return L('ageNone', { domain: d }); return L(r.days < 183 ? 'ageNew' : 'ageOut', { domain: d, date: date(r.date) }); };
  document.addEventListener('submit', e => {
    const form = e.target.closest && e.target.closest('[data-offer-hide]'); if (!form) return; e.preventDefault();
    const c = SB.current, word = form.querySelector('input').value.trim(), say = k => { const n = document.querySelector('[data-offer-hide] [role="status"]'); if (n) n.textContent = L(k); }; if (!c || word.length < 2) return;
    const before = JSON.stringify([c.text, c.simpleReasons, found.get(c)?.money]);
    for (const k of Object.keys(c)) if (typeof c[k] === 'string' && k !== 'id' || Array.isArray(c[k]) || c[k] && Object.getPrototypeOf(c[k]) === Object.prototype) c[k] = P.hide(c[k], word);
    const a = found.get(c); if (a) for (const k of ['from', 'facts', 'signals', 'money', 'notes']) a[k] = P.hide(a[k], word);
    // The text is kept in more than one place (saved cases, the index of similar scams), so every saved entry of the app is cleaned.
    for (const k of Object.keys(localStorage).filter(k => /^scambunker\./.test(k))) { const v = SB.store.get(k, null); if (v && typeof v === 'object') { const h = P.hide(v, word); if (JSON.stringify(h) !== JSON.stringify(v)) SB.store.set(k, h); } }
    const box = document.getElementById('s-text'); if (box) box.value = P.hide(box.value, word);
    const hit = before !== JSON.stringify([c.text, c.simpleReasons, a?.money]); SB.addReasons(c, []); redraw();
    const next = document.getElementById('s-offer-hide-i'); if (next) next.focus({ preventScroll: true }); say(hit ? 'moreDone' : 'moreNone');
  });
  document.addEventListener('click', async e => {
    const t = e.target.closest && e.target.closest('[data-offer-sig],[data-offer-age],[data-offer-copy],[data-offer-open]'); if (!t) return;
    if (t.dataset.offerOpen) { open(t); return; }
    const c = SB.current, a = c && found.get(c); if (!a) return;
    if ('offerCopy' in t.dataset) { try { await navigator.clipboard.writeText(message(a)); t.textContent = L('copied'); } catch { SB.toast(tx('toast.copyBlocked', 'Clipboard blocked')); } return; }
    const out = t.parentElement.querySelector('[role="status"]'); if (t.getAttribute('aria-disabled') === 'true') return; t.setAttribute('aria-disabled', 'true'); out.textContent = L('wait');
    if ('offerSig' in t.dataset) {
      const [sg, net] = await Promise.all([E.verify(a.mail, txt).catch(() => ({ result: 'error' })), published(a.dom).catch(() => null)]); a.sig = sg; a.net = net; who(a); sayWho(c, a);
      if (a.sig.result === 'fail' && !a.sigSaid) { a.sigSaid = true; SB.addReasons(c, [{ text: STR.sigFail, key: 'offer.ui.sigFail', weight: 'info', source: 'email signature' }]); }
    } else {
      const d = t.dataset.offerAge, M = window.ScamBunkerIntakeMedia, r = M && M.domainAgeFor ? await M.domainAgeFor(d).catch(() => null) : null;
      const days = r && r.ageDays != null ? r.ageDays : null; (a.ages = a.ages || {})[d] = days === null ? {} : { days, date: Date.now() - days * 864e5 };
      a.agesSaid = a.agesSaid || new Set();
      if (days !== null && days < 183 && !a.agesSaid.has(d)) { a.agesSaid.add(d); SB.addReasons(c, [{ text: STR.ageNew.replace(/\{domain\}/g, d).replace('{date}', date(a.ages[d].date)), key: 'offer.ui.ageNew', vars: { domain: d, date: date(a.ages[d].date) }, weight: 'moderate', source: 'website age' }]); }
    }
    if (SB.current !== c) return; const sel = 'offerSig' in t.dataset ? '[data-offer-sig]' : `[data-offer-age="${CSS.escape(t.dataset.offerAge)}"]`; redraw(); const b = result.querySelector(sel); if (b) b.focus({ preventScroll: true });
  });

  // ---------- Home button and dialog ----------
  let dlg = null, opener = null;
  const body = () => `<div class="s-paid-head"><h2 id="s-offer-dh" tabindex="-1">${esc(L('title'))}</h2><button type="button" class="ghost s-btn" data-offer-close>${esc(L('close'))}</button></div>
      <p class="s-paid-lede">${esc(L('lede'))}</p>
      <p class="s-paid-row"><label class="primary s-btn s-offer-pick"><input type="file" class="sr-only" data-offer-file accept="image/*,.pdf,.docx,.eml"><span>${esc(L('choose'))}</span></label></p><p class="s-visa-src">${esc(L('kinds'))}</p>
      <h3 class="s-paid-sub">${esc(L('emailH'))}</h3><p class="s-visa-type">${esc(L('emailWhy'))}</p><ul class="s-offer-how">${['gmail', 'outlook', 'apple', 'phone'].map(k => `<li>${esc(L(k))}</li>`).join('')}</ul>`;
  function open(from) {
    if (!dlg) {
      dlg = document.createElement('dialog'); dlg.className = 's-paid s-visa s-offer'; dlg.setAttribute('aria-labelledby', 's-offer-dh'); document.body.appendChild(dlg);
      dlg.addEventListener('click', e => { if (e.target === dlg || e.target.closest('[data-offer-close]')) dlg.close(); });
      dlg.addEventListener('change', e => {
        const f = e.target.matches('[data-offer-file]') && e.target.files[0], input = $('#s-fileinput'); if (!f || !input) return;
        chosen.add(keyOf(f)); opener = null; dlg.close(); $('#s-text').value = '';
        const dt = new DataTransfer(); dt.items.add(f); input.files = dt.files; input.dispatchEvent(new Event('change', { bubbles: true })); $('#s-form').requestSubmit();
      });
      dlg.addEventListener('close', () => { if (opener && document.contains(opener)) opener.focus(); });
    }
    opener = from; dlg.innerHTML = body(); if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    dlg.scrollTop = 0; dlg.querySelector('h2').focus();
  }
  const home = $('#simple .s-visa-home') || $('#simple .s-paid-home') || $('#simple .s-privacy');
  if (home) home.insertAdjacentHTML('afterend', `<p class="s-paid-home s-visa-home"><button type="button" class="ghost s-btn" data-offer-open="home" aria-haspopup="dialog">${esc(L('button'))}</button></p>`);
  const relang = () => { const h = $('[data-offer-open="home"]'); if (h) h.textContent = L('button'); if (dlg && dlg.open) dlg.innerHTML = body(); redraw(); };
  document.addEventListener('sb:lang', relang); document.addEventListener('sb:lang-ready', relang);
  window.ScamBunkerOfferCheck = { STR, OUT, VERDICT };
})();
