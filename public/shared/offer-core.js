// Scam Bunker: checks an offer letter or admission letter against itself, its file and its sender (docs/OFFER_LETTERS.md).
// It can find what does not match. It can never show that a letter is genuine, so no result says so.
// Pure: works in the browser and in Node.
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;
  const C = () => root.ScamBunkerContact;
  const reg = d => C() ? C().regDomain(d) : String(d || '').toLowerCase();
  const free = d => { const e = C() && C().analyzeEmail('x@' + d); return !!e && e.kind !== 'Own domain'; };

  // Every sentence shown to a person, so both locale files can be checked against it.
  const TEXT = {
    pay: 'This letter may be asking you to pay. Employers do not normally charge you to be hired. Read this sentence again, and ask the employer itself before you pay.',
    payAgent: 'This letter wants money to go through an agent or another person. Pay only the organisation itself, through an official website or account that you find yourself.',
    wallet: 'This letter asks for money in cash, by mobile money, by money transfer or to a personal account. That is very hard to get back, and employers and universities rarely collect fees that way.',
    secrets: 'This letter asks for a PIN, password or code. No employer or university needs one.',
    wrongVisa: 'This letter suggests working on a visit or tourist visa, or hiding the job from officials. That can lead to arrest or deportation, and trafficking gangs use it.',
    fakePapers: 'This letter offers to make up papers for you, such as a bank statement. False papers can get you banned for years.',
    holdPassport: 'Someone wants to take or keep your original passport. Only an embassy or visa centre needs to hold it, and only for the application.',
    sureVisa: 'This letter promises that you will get the visa. Only the government of that country decides.',
    noTest: 'This letter says no interview, experience or language test is needed. Some real offers say this too.',
    freeOnly: 'The only email address in this letter is a free personal one ({email}). Most employers and universities write from their own domain, though some small firms do not.',
    senderFree: 'The letter gives {domain} as the organisation’s address, but the email came from a free personal account ({email}). Ask the organisation itself whether this person works for it.',
    senderOther: 'The email came from {from}, but the letter gives a different address: {domain}. An agent may have passed it on. Ask the organisation itself.',
    placeholder: 'The letter still has an unfilled blank in it. That happens when a template is copied in a hurry.',
    weekday: 'The letter says {date} is a {said}, but it is a {real}. This can be a simple mistake.',
    future: 'The letter is dated {date}, but the file was made earlier, on {made}. Letters are sometimes dated ahead, so ask why.',
    late: 'The letter is dated {date}, but the file was made later, on {made}. It may have been scanned or saved again, or the date may be wrong.',
    editor: 'The file was last made or saved with {tool}, a program for editing documents or pictures. Many people use it honestly, but employers rarely send letters from it.',
    changed: 'The file was changed after it was made: made {made}, changed {changed}.',
    generic: 'The letter does not name the person it is for. A real offer is made to one named person.',
    runs: 'This PDF tries to start something on your device when it opens. Offer letters do not need that. Do not open it.',
    linkOther: 'A link shows {shown} but opens {real}.',
  };
  const MONTHS = 'january february march april may june july august september october november december'.split(' '), DAYS = 'Sunday Monday Tuesday Wednesday Thursday Friday Saturday'.split(' ');
  const mon = s => MONTHS.findIndex(m => m.startsWith(s.toLowerCase().slice(0, 3)));
  const M = '(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)';
  const DATE = new RegExp(`(?:\\b(sun|mon|tues?|wed(?:nes)?|thu(?:rs)?|fri|sat(?:ur)?)(?:day)?,?\\s{1,3})?(?:\\b(\\d{1,2})(?:st|nd|rd|th)?\\s{0,3}(?:of\\s)?${M}\\.?,?\\s{1,3}(20\\d\\d)\\b|\\b${M}\\.?\\s{1,3}(\\d{1,2})(?:st|nd|rd|th)?,?\\s{1,3}(20\\d\\d)\\b|\\b(20\\d\\d)-(\\d\\d)-(\\d\\d)\\b)`, 'gi');
  const BN_MONTHS = 'জানুয়ারি ফেব্রুয়ারি মার্চ এপ্রিল মে জুন জুলাই আগস্ট সেপ্টেম্বর অক্টোবর নভেম্বর ডিসেম্বর'.split(' ').map(x => x.normalize('NFC')), BN_DATE = new RegExp(`([০-৯\\d]{1,2})(?:ই|শে|লা|রা|ঠা)?\\s{0,3}(${BN_MONTHS.join('|')}),?\\s{1,3}([২2][০-৯\\d]{3})`, 'gu');
  const latinDigits = s => s.replace(/[০-৯]/g, d => d.charCodeAt(0) - 0x09E6);
  // Dates written so they can only be read one way (03/04/2026 cannot, so it is left out).
  function dates(text) {
    const out = [];
    for (const m of text.matchAll(DATE)) {
      const [y, mo, d] = m[2] ? [+m[4], mon(m[3]), +m[2]] : m[5] ? [+m[7], mon(m[5]), +m[6]] : [+m[8], +m[9] - 1, +m[10]];
      const t = new Date(Date.UTC(y, mo, d)); if (t.getUTCMonth() !== mo || t.getUTCDate() !== d) continue;
      out.push({ time: +t, at: m.index, text: m[0].trim(), day: m[1] ? DAYS.findIndex(x => x.toLowerCase().startsWith(m[1].toLowerCase().slice(0, 3))) : null }); if (out.length > 40) break;
    }
    for (const m of text.matchAll(BN_DATE)) { out.push({ time: Date.UTC(+latinDigits(m[3]), BN_MONTHS.indexOf(m[2]), +latinDigits(m[1])), at: m.index, text: m[0], day: null }); if (out.length > 40) break; }
    return out.sort((a, b) => a.at - b.at);
  }
  const STUDY = /\b(?:offer of (?:a )?(?:admission|place|study)|(?:conditional|unconditional) offer|letter of (?:acceptance|admission|offer for study)|office of admissions?|admission(?:s)? (?:office|letter|offer)|(?:your|offer you|granted|given) admission|you (?:are|have been) (?:admitted|accepted|enrolled)|confirmation of (?:acceptance|enrolment)|tuition (?:fee|deposit)|scholarship award|(?:your|the) (?:degree )?programme of study)\b|ভর্তির (?:অফার|চিঠি)|অফার লেটার.{0,40}বিশ্ববিদ্যালয়/iu;
  const JOB = /\b(?:offer (?:letter|of employment|of appointment)|job offer|employment (?:offer|contract|agreement)|appointment letter|letter of appointment|offer you (?:the|a) (?:position|post|job|role)|(?:pleased|delighted|happy) to (?:offer|appoint|inform you that you have been (?:selected|appointed))|contract of employment|(?:basic|monthly|annual|gross) salary|probation(?:ary)? period|you (?:are|have been|were) (?:hereby )?(?:selected|chosen|appointed|hired|recruited)|your (?:selection|appointment|employment) as|we (?:offer|confirm) you|lmia|certificate of sponsorship)\b|নিয়োগ ?পত্র|চাকরির (?:অফার|চুক্তি)|চুক্তিপত্র/iu;
  const FORMAL = /\bdear\b|\byours (?:sincerely|faithfully|truly)\b|\b(?:kind |best |warm )?regards\b|\bsincerely\b|\bref(?:erence)?(?: no| number)?\s{0,2}[:.#]|\bsubject\s{0,2}:|\bto whom it may concern\b|জনাব|বিনীত|বিষয় ?:|সূত্র ?:/iu;
  function kindOf(text) { text = String(text || ''); const s = STUDY.test(text), j = JOB.test(text); return s && !(j && !/tuition|admission|scholarship|ভর্তি/iu.test(text)) ? 'study' : j ? 'job' : null; }
  // Long enough, and worded like a letter. A two-line job text is a message, and the message rules handle it.
  const isLetter = text => String(text || '').trim().length > 150 && !!kindOf(text) && FORMAL.test(text);

  const EMAIL = /[\w.+-]{1,64}@((?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24})\b/gi, SITE = /\b(?:https?:\/\/|www\.)((?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24})\b/gi;
  const SHARED = /(?:^|\.)(?:google|youtube|facebook|fb|linkedin|instagram|twitter|x|whatsapp|wa|zoom|goo|bit|tinyurl|t|adobe|microsoft)\.(?:com|me|us|ly|gl|co)$|(?:^|\.)gov(?:\.|$)|\.gc\.ca$|(?:^|\.)canada\.ca$|\.europa\.eu$/i;
  // ---------- Is the reader asked for money? ----------
  // Read one sentence at a time: a cost, plus words that put it on the reader, minus pay, benefits, costs the organisation
  // carries, and payments made to an official body. The wording of a fee changes in every letter; these parts do not.
  const COST = /\b(?:fees?|charges?|costs?|deposit|balance|advance|invoice|amount|money|payment|dues?|expenses?|instal?lment|guarantee money)\b|(?:[$£€৳]|\b(?:usd|cad|aud|nzd|gbp|eur|euros?|aed|sar|qar|kwd|kd|omr|bhd|myr|rm|sgd|pln|ron|jod|bdt|tk|taka|dollars?|pounds?|dirhams?|riyals?|rials?|lakhs?|yen|jpy|krw|won)\b)\.?\s{0,2}\d|\d[\d,.]{0,12}\s{0,2}(?:[$£€৳]|(?:us |canadian |australian )?(?:usd|cad|aud|nzd|gbp|eur|euros?|aed|sar|qar|kwd|kd|omr|bhd|myr|rm|sgd|pln|ron|jod|bdt|tk|taka|dollars?|pounds?|dirhams?|riyals?|rials?|lakhs?|yen|jpy|krw|won)\b)|\b(?:lakh|thousand|hundred) (?:taka|dollars?|pounds?|euros?|riyals?|dirhams?)\b|টাকা|ফি(?![\p{L}\p{M}])|চার্জ|খরচ|জামানত|অগ্রিম/iu;
  const ASK = /\b(?:pay(?:able|ment)?|paid|send|remit|transfer|deposit|settled?|clear(?:ing|ed)?|arrange|contribute|bring|submit|hand over|needs?|required?|must|due|advance|reserves?|owe|cost you|will cost|bear|responsible for|collect(?:s|ed)?|invoice|refund(?:ed|able)?|returned|before (?:your|the|we)|in cash)\b|(?:দিতে|দিয়ে|পাঠা|জমা|পরিশোধ|নিয়ে (?:আসুন|আসবেন|আগামী)|বাবদ|লাগবে|অগ্রিম|বাকি টাকা)/iu;
  const WAGE = /\b(?:salary|salaries|wages?|earn(?:s|ings?)?|remuneration|stipend|bonus(?:es)?|allowances?|per (?:hour|month|week|year|annum|parcel)|an hour|a (?:month|year)|monthly|annual(?:ly)?|gross|overtime|pension|scholarship covers|housing)\b|বেতন|ভাতা|বোনাস|মজুরি/iu;
  const THEIRS = /\b(?:no|not|never|without|nor|don't|won't|doesn't|cannot|can't|nobody)\b(?! be refunded)|\b(?:company|employer|we|us|university|sponsor|hospital|trust|firm|agency|school|college|foundation|hotel)\s(?:(?:will|shall|also|holds?)\s(?:\w+\s){0,6}?)?(?:pays?|covers?|bears?|reimburses?|meets?|provides?)\b|\b(?:paid|borne|covered|met|reimbursed|provided|arranged)\s(?:\w+\s){0,3}by\s|\bat its own cost\b|\bfree of (?:charge|cost)\b|\bhas been paid\b|\bif you leave\b|\brepay\b|\bfrom your (?:first )?(?:salary|wages?)\b|\btaken from\b|\bsubsidi[sz]ed\b|লাগবে না|দিতে হবে না|নেওয়া হয় না|কোনো (?:টাকা|ফি|খরচ)|(?:কোম্পানি|নিয়োগকর্তা|প্রতিষ্ঠান)[^।\n]{0,20}(?:বহন|দেবে|দিবে)/iu;
  const OFFICIAL = /\b(?:portal|online (?:payment|account)|student account|myexample|official (?:government )?(?:website|site)|government website|directly to the (?:college|university|school|institute|council|embassy)|to the (?:college|university|bar council|board) directly|accounts office|any branch|deposit slip|boesl|to the university|council)\b/i;
  const GO_BETWEEN = /\b(?:agent|representative|coordinator|consultant|counsell?or|partner|officer|broker|personal account|middleman|our (?:dhaka|bangladesh|local) office)\b|এজেন্ট|প্রতিনিধি|ব্যক্তিগত/iu;
  const RAIL = /\bb-?kash\b|\bnagad\b|\brocket (?:number|account)\b|western union|money ?gram|\bpersonal (?:account|number)\b|\bbitcoin\b|\busdt\b|\bcrypto(?:currency)?\b|\bgift cards?\b|\bin cash\b|বিকাশ|রকেট (?:নম্বর|নাম্বার)|নগদে|নগদ (?:নম্বর|নাম্বার|টাকা|অ্যাকাউন্ট|একাউন্ট)/iu;
  // One long line can be a whole letter, so sentences are cut at a full stop followed by a space. Lines wrap, so a single newline is a space.
  const sentences = t => t.replace(/\b(mr|mrs|ms|mst|dr|no|co|ltd|inc|st|tk|rs)\./gi, '$1').split(/\n{2,}|(?<=[.!?।])\s+|\n(?=[-•*]\s)/).map(x => x.replace(/\s+/g, ' ').trim()).filter(x => x.length > 5).slice(0, 600).map(x => x.slice(0, 600));
  // Telling a request from a statement is right only part of the time (docs/OFFER_LETTERS.md), so an ordinary request is a
  // point to check, and only money that goes through a person or cannot be traced is a serious sign.
  // → { pay, wallet, agent, lines }: the sentences that ask, or null, and every sentence about money that is not plainly pay.
  function moneyAsked(text, kind) {
    let pay = null, wallet = null, agent = null; const lines = [];
    for (const x of sentences(text)) {
      if (!COST.test(x)) continue;
      const wage = WAGE.test(x) && !/\b(?:returned|refunded|adjusted)\b/i.test(x); if (wage && !ASK.test(x)) continue;
      if (lines.length < 8) lines.push(short(x, 220));
      if (wage || !ASK.test(x) || THEIRS.test(x)) continue;
      const rail = RAIL.test(x), between = GO_BETWEEN.test(x); if (rail && !wallet) wallet = x;
      if (between && !agent && !OFFICIAL.test(x)) agent = x;
      if (pay || (OFFICIAL.test(x) && !between)) continue;
      // A place to study does cost money, so there only the person who collects it is a sign.
      if (kind === 'job' || between) pay = x;
    }
    return { pay, wallet, agent, lines };
  }
  // ---------- Other things no honest offer says ----------
  const CLAIMS = [
    ['secrets', 'strong', /\b(?:reply with|send|give|share|provide|tell)\b[^.\n]{0,100}\b(?:pin|otp|password|passcode|cvv)\b|(?:পিন|ওটিপি|পাসওয়ার্ড)[^।\n]{0,40}(?:দিন|পাঠা|জানা)/iu],
    ['wrongVisa', 'strong', /\b(?:tourist|visit(?:or)?|business) visa\b[^.\n]{0,120}\b(?:change|convert|later|work|job|switch)|\b(?:do not|don't|never) (?:tell|mention|say|inform)\b[^.\n]{0,60}\b(?:immigration|officer|embassy|airport|police)|(?:ভিজিট|টুরিস্ট|ট্যুরিস্ট) ভিসা[^।\n]{0,80}(?:কাজ|পরে|চাকরি)/iu],
    ['fakePapers', 'strong', /\b(?:prepare|arrange|make|provide|manage|create|supply)\b[^.\n]{0,50}\b(?:bank (?:statement|balance|solvency)|sponsor(?:ship)? (?:papers?|documents?)|experience (?:certificate|letter)|ielts certificate)\b[^.\n]{0,30}\bfor you\b|\bour (?:team|agent|office|consultant)\b[^.\n]{0,40}\b(?:prepare|arrange|make|manage|create|supply)\b[^.\n]{0,50}\b(?:bank (?:statement|balance|solvency)|sponsor(?:ship)? (?:papers?|documents?)|certificates?)\b/iu],
    ['holdPassport', 'moderate', /\b(?:original )?passport\b[^.\n]{0,80}\b(?:keep it|kept|hold|held|hand(?:ed)? over|surrender|deposit(?:ed)?)\b|\b(?:bring|send|submit|hand over|surrender|deposit)\b[^.\n]{0,20}\boriginal passport\b|মূল পাসপোর্ট[^।\n]{0,40}(?:জমা|দিন|পাঠা)/iu],
    ['sureVisa', 'moderate', /\bvisa\b[^.\n]{0,40}\b(?:guarantee[ds]?|100 ?%|(?:one )?hundred (?:percent|per cent)|certain|assured)|\b(?:guaranteed|100 ?%|assured)\b[^.\n]{0,20}\bvisa\b|(?:ভিসা[^।\n]{0,20}(?:গ্যারান্টি|নিশ্চিত|১০০)|(?:গ্যারান্টি|১০০ ?%|শতভাগ)[^।\n]{0,20}ভিসা)/iu],
    ['noTest', 'weak', /\bno (?:interview|experience|ielts)\b|\b(?:interview|experience|ielts)\b[^.\n]{0,30}\b(?:not (?:required|needed|necessary)|waived)\b|\bwithout (?:an? )?(?:interview|ielts)\b/i],
  ];
  const BLANK = /\[(?:\s?(?:insert|enter|your|candidate|applicant|employee|company|employer|student|recipient|job|position|start|date|name|salary|address|amount|title|university)\b[^\]\n]{0,40})\]|<<[^<>\n]{2,40}>>|\{\{?[a-z_ ]{3,40}\}?\}|\blorem ipsum\b|\b(?:DD|XX)\/(?:MM|XX)\/(?:YYYY|XXXX)\b/i;
  const TOOLS = /\b(ilovepdf|smallpdf|sejda|pdfescape|pdffiller|dochub|pdf-?xchange editor|foxit phantompdf|foxit pdf editor|nitro pro|wondershare pdfelement|pdfelement|soda pdf|canva|photoshop|illustrator|gimp|coreldraw|picsart|photopea|inkscape)\b/i;
  const short = (s, n = 90) => { s = String(s).replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
  const day = t => new Date(t).toISOString().slice(0, 10);

  // doc: what doc-read.js returned (optional). email: { from: address, links } (optional).
  // kind: what the rest of the email is about, for a covering note that does not say so itself.
  function analyze({ text = '', doc = null, email = null, kind: hint = null, asLetter = false } = {}) {
    text = String(text).slice(0, 60000).normalize('NFC'); const kind = kindOf(text) || hint; let money = []; const signals = [], meta = (doc && doc.meta) || {};
    const add = (id, strength, vars, quote) => signals.push({ id, strength, text: TEXT[id].replace(/\{(\w+)\}/g, (m, k) => vars && k in vars ? vars[k] : m), key: 'offer.sig.' + id, vars, quote: quote ? short(quote) : '' });
    const emails = [...new Set([...text.matchAll(EMAIL)].map(m => m[0].toLowerCase().replace(/^[.+-]+/, '')))].slice(0, 10);
    const own = emails.filter(e => !free(e.split('@')[1])), sites = [...new Set([...text.matchAll(SITE)].map(m => m[1].toLowerCase()).filter(h => !SHARED.test(h)))].slice(0, 10);
    // Domains the letter itself gives for the organisation, official pages and social networks left out.
    const domains = [...new Set([...own.map(e => e.split('@')[1]).filter(h => !SHARED.test(h)), ...sites].map(reg))];
    const letter = asLetter || isLetter(text); // asLetter: the person told us it is one
    if (kind) {
      const m = moneyAsked(text, kind); money = m.lines; if (m.agent) add('payAgent', 'strong', null, m.agent); else if (m.pay && !m.wallet) add('pay', 'moderate', null, m.pay); if (m.wallet) add('wallet', 'strong', null, m.wallet);
      for (const [id, w, re] of CLAIMS) { const h = re.exec(text); if (h) add(id, w, null, h[0]); }
    }
    if (email && email.from && domains.length) {
      const fd = email.from.split('@')[1] || '';
      if (free(fd)) add('senderFree', 'moderate', { domain: domains[0], email: email.from });
      else if (!domains.includes(reg(fd))) add('senderOther', 'weak', { domain: domains[0], from: reg(fd) });
    }
    if (letter && emails.length && !own.length && !domains.length) add('freeOnly', /\b(?:visa|permit|passport|sponsor\w*|abroad|overseas|embassy)\b|ভিসা|পাসপোর্ট|বিদেশ/iu.test(text) ? 'moderate' : 'weak', { email: emails[0] }, emails[0]);
    if (kind) { const b = BLANK.exec(text); if (b) add('placeholder', 'moderate', null, b[0]); }
    const ds = dates(text); // the letter's own date is the first one near the top, unless a sentence is about something else
    const own1 = ds.find(d => d.at < 500 && !/\b(?:from|by|before|until|start(?:ing|s)?|commenc\w+|valid|expir\w+|born|birth|on)\W{0,4}$/i.test(text.slice(Math.max(0, d.at - 25), d.at)));
    const loose = own1 ? null : /(?<![\d\/.-])[\d০-৯]{1,2}[\/.-][\d০-৯]{1,2}[\/.-](?:[২2][০0])?[\d০-৯]{2}(?![\d\/-])/u.exec(text.slice(0, 500)); // day and month can be swapped, so it is shown as written and not compared
    if (letter) for (const d of ds) if (d.day !== null && d.day >= 0 && new Date(d.time).getUTCDay() !== d.day) { add('weekday', 'weak', { date: d.text.replace(/^[a-z]+,?\s+/i, ''), said: DAYS[d.day], real: DAYS[new Date(d.time).getUTCDay()] }, d.text); break; }
    const made = meta.created ? Date.parse(meta.created) : null, mod = meta.modified ? Date.parse(meta.modified) : null;
    // Word writes its template's date into some files, so only a plausible one is compared.
    if (letter && own1 && made && made > Date.UTC(2015, 0, 1) && (!doc || doc.kind === 'pdf')) {
      if (own1.time - made > 7 * 864e5) add('future', 'weak', { date: day(own1.time), made: day(made) }); else if (made - own1.time > 30 * 864e5) add('late', 'weak', { date: day(own1.time), made: day(made) });
    }
    const tool = TOOLS.exec(`${meta.producer || ''} ${meta.creator || ''}`);
    if (letter && tool) add('editor', 'weak', { tool: tool[1] });
    if (letter && doc && doc.kind === 'pdf' && made && mod && mod - made > 864e5) add('changed', 'weak', { made: day(made), changed: day(mod) });
    if (letter && /\bdear (?:sir|madam|sir ?\/ ?madam|sir or madam|candidate|applicant|student|employee|customer|friend|job ?seeker|selected candidate|successful candidate)\b/i.test(text)) { const g = /\bdear [a-z /]{3,30}/i.exec(text); add('generic', 'weak', null, g && g[0]); }
    if (doc && doc.runs) add('runs', 'strong');
    for (const l of (email && email.links) || []) { const s = /^(?:https?:\/\/)?((?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24})(?:\/|$)/i.exec(l.text || ''); let h = ''; try { h = new URL(l.href).hostname; } catch { } if (s && h && reg(s[1]) !== reg(h)) { add('linkOther', 'weak', { shown: s[1].toLowerCase(), real: h }, l.text); break; } }
    const rank = { strong: 0, moderate: 1, weak: 2 }; signals.sort((a, b) => rank[a.strength] - rank[b.strength]);
    const outcome = signals.some(s => s.strength === 'strong') ? 'stop' : signals.length ? 'check' : 'none';
    return { kind, letter, signals, outcome, money, facts: { date: own1 ? day(own1.time) : '', dateText: loose ? loose[0] : '', emails, domains, sites, tool: [meta.creator, meta.producer].filter(Boolean).join(', '), author: meta.author || '', made: meta.created || '', changed: meta.modified || '', saves: doc ? doc.saves : 0, signed: !!(doc && doc.signed) } };
  }
  // Passport, national ID and birth date, hidden before the text is shown, saved, or handed to anything else.
  const maskIds = t => String(t)
    .replace(/((?:passport|পাসপোর্ট)[^\n]{0,30}?)\b([A-Z]{1,2}\d{6,8}|\d{9})\b/giu, '$1•••••••')
    .replace(/((?:\bnid\b|national id|এনআইডি|জাতীয় পরিচয়)[^\n]{0,30}?)(?<!\d)(?:\d{17}|\d{13}|\d{10})(?!\d)/giu, '$1•••••••')
    .replace(/((?:date of birth|\bdob\b|born on|জন্ম ?তারিখ)[^\n\d]{0,12})(\d{1,2}[\/. -](?:\d{1,2}|[a-z]{3,9})[\/. -]\d{2,4})/giu, '$1•••••••');
  const api = { analyze, isLetter, kindOf, dates, maskIds, TEXT };
  root.ScamBunkerOffer = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
