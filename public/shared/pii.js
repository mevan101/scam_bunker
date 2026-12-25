// Scam Bunker: replaces the reader's own details in a letter or email with made-up ones ("John Doe"), on the device,
// before the text is shown, saved or passed to anything else. Works in the browser and in Node.
// The sender's name, address and phone number stay: they are what is being checked. Exports: window.ScamBunkerPii.
(() => {
  const root = typeof window !== 'undefined' ? window : globalThis;
  const FAKE = {
    en: { name: 'John Doe', relative: 'Sam Doe', address: '123 Sample Road, Sample Town', passport: 'X0000000', id: '0000000000', phone: '01000000000', email: '[email removed]', birth: '[birth date removed]' },
    bn: { name: 'জন ডো', relative: 'স্যাম ডো', address: '১২৩ নমুনা সড়ক, নমুনা শহর', passport: 'X0000000', id: '০০০০০০০০০০', phone: '০১০০০০০০০০০', email: '[ইমেইল সরানো হয়েছে]', birth: '[জন্ম তারিখ সরানো হয়েছে]' },
  };
  const D = '[0-9০-৯]', bangla = s => /[\u0980-\u09ff]/.test(s), esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // Words that follow "Dear" or "To" without being a person, and words that make a line an organisation or a place in the letter.
  const NOT_NAME = new Set(('sir madam sirs candidate candidates applicant applicants student students customer client friend friends brother sister worker workers driver nurse employee colleague colleagues member members winner beneficiary user all everyone team hiring manager human resources hr admissions admission office department director selected valued prospective future parent parents guardian ' +
    'mr mrs ms miss dr prof professor engr md md. mst mohammad and or the our your whom it may concern visa officer embassy congratulations re ref subject offer letter স্যার ম্যাডাম মহোদয় জনাব জনাবা শিক্ষার্থী প্রার্থী আবেদনকারী ভাই বোন বন্ধু গ্রাহক সদস্য').split(' '));
  const ORG = /\b(?:ltd|limited|llc|inc|plc|gmbh|pvt|pte|sdn|bhd|corp|corporation|company|group|university|college|school|institute|academy|bank|hospital|hotel|embassy|high commission|ministry|department|office|agency|agencies|overseas|travels?|services|foundation|trust|council|airlines?|board|centre|center|manager|director|officer|recruitment|admissions)\b|লিমিটেড|বিশ্ববিদ্যালয়|কলেজ|ব্যাংক|দূতাবাস|মন্ত্রণালয়|অফিস|এজেন্সি|ট্রাভেলস|বিভাগ/iu;
  const TITLE = '(?:(?:Mr|Mrs|Ms|Miss|Dr|Prof|Professor|Engr|Eng)\\b\\.?[ \\t]*(?:(?:and|&)[ \\t]*(?:Mrs|Ms)\\b\\.?[ \\t]*)?)?';
  const WORD = "(?:Md\\.|Mst\\.|[A-Z]\\.|\\p{Lu}[\\p{L}'’-]{0,24})", NAME = `${WORD}(?:[ \\t]{1,3}${WORD}){0,5}`, BN = '[\\u0980-\\u09ff.]{2,24}(?:[ \\t][\\u0980-\\u09ff.]{2,24}){0,4}';
  const OWN = "(?:(?:full|candidate|applicant|employee|worker|student|passport holder|recipient|beneficiary|given|first|last|family)(?:['’]?s)?[ \\t]{0,3})?(?:sur)?name(?:[ \\t]{0,3}of[ \\t]{0,3}(?:the[ \\t]{0,3})?(?:candidate|applicant|employee|worker|student))?";
  const LABEL = { // each finds "label: value" on one line
    name: new RegExp(`^([ \\t]*(?:\\d[.)][ \\t]*)?(?:${OWN}|candidate|applicant|employee|student|worker|নাম|প্রার্থীর নাম|আবেদনকারীর নাম|শিক্ষার্থীর নাম)[ \\t]{0,8}[:：|-][ \\t]{0,8})([^\\n]{2,80})$`, 'gimu'),
    relative: /^([ \t]*(?:\d[.)][ \t]*)?(?:(?:father|mother|husband|wife|spouse|guardian|next of kin|sponsor|nominee|emergency contact)(?:['’]?s)?(?:[ \t]{0,3}name)?|(?:পিতা|মাতা|স্বামী|স্ত্রী|অভিভাবক)(?:র|ের)?(?: নাম)?)[ \t]{0,8}[:：|-][ \t]{0,8})([^\n]{2,80})$/gimu,
    address: /^([ \t]*(?:(?:present|permanent|current|home|residential|mailing|postal|candidate|applicant|student)(?:['’]?s)?[ \t]{0,3}address|(?:বর্তমান|স্থায়ী) ঠিকানা)[ \t]{0,8}[:：|-][ \t]{0,8})([^\n]{4,200})$/gimu,
  };
  const NEAR = { // only counted close to the person's name or passport number, because the sender has these too
    address: /^([ \t]*(?:address|ঠিকানা)[ \t]{0,8}[:：|-][ \t]{0,8})([^\n]{4,200})$/iu,
    phone: new RegExp(`^([ \\t]*(?:phone|mobile|cell|tel|telephone|contact|whatsapp|মোবাইল|ফোন)(?:[ \\t]{0,3}(?:no|number|নম্বর)\\.?)?[ \\t]{0,8}[:：|-][ \\t]{0,8})(\\+?${D}[${'0-9০-৯'} ()-]{6,20})[ \\t]*$`, 'iu'),
    email: /^([ \t]*e-?mail(?:[ \t]{0,3}address)?[ \t]{0,8}[:：|-][ \t]{0,8})([\w.+-]{1,64}@[\w.-]{3,100})[ \t]*$/iu,
  };
  const clean = s => s.replace(/[ \t]+$/, '').replace(/^[ \t"“]+|["”,.;:]+$/g, '').trim();
  function person(s) { // a name without its title, or '' when it is not one
    let w = clean(s).replace(new RegExp('^' + TITLE, 'u'), '').replace(/[ \t]+/g, ' ').split(' ').filter(Boolean);
    if (!w.length || w.length > 6 || ORG.test(s) || /\d|@|[_[\]{}<>…]|\.{3}/.test(s)) return '';
    if (w.every(x => NOT_NAME.has(x.toLowerCase()))) return '';
    if (!bangla(s) && !w.every(x => /^\p{Lu}/u.test(x))) return '';
    if (w.some(x => NOT_NAME.has(x.toLowerCase()) && !/^(?:md\.?|mst|mohammad|dr)$/i.test(x))) return '';
    const p = w.join(' '); return [FAKE.en.name, FAKE.en.relative, FAKE.bn.name, FAKE.bn.relative].includes(p) ? '' : p; // our own stand-ins
  }

  // → { text, counts: { name, relative, address, passport, id, birth, phone, email }, total }
  // `to`: the To line of an email, { name, address }, so the reader's name is known for certain.
  function standIn(input, { to = [] } = {}) {
    let s = String(input || ''); const F = bangla(s) && (s.match(/[\u0980-\u09ff]/g).length > s.length / 4) ? FAKE.bn : FAKE.en;
    const n = { name: 0, relative: 0, address: 0, passport: 0, id: 0, birth: 0, phone: 0, email: 0 }, names = new Set();
    const put = k => { n[k]++; return F[k]; };
    // Numbers first: they have a fixed shape.
    s = s.replace(/^[ \t]*P[A-Z<][A-Z<]{3}[A-Z<]{20,45}[ \t]*(?:\n[A-Z0-9< ]{28,60})?$/gm, () => put('passport')) // the two code lines at the foot of a passport page
      .replace(/((?:passport|পাসপোর্ট)[^\n]{0,40}?)(?<![A-Za-z0-9])([A-Z]{1,2}[ -]?\d{6,8}|\d{9})(?![A-Za-z0-9])/giu, (m, a) => a + put('passport'))
      .replace(/(?<!(?:ref|reference|no|invoice|order|file|application|licen[cs]e|permit|visa)[ \t.:#№-]{0,6})(?<![A-Za-z0-9/-])(?:E[A-Z]\d{7}|[AB]\d{8})(?![A-Za-z0-9/-])/gi, () => put('passport'))
      .replace(new RegExp(`((?:\\bnid\\b|national id|birth (?:certificate|registration)|এনআইডি|জাতীয় পরিচয়|জন্ম নিবন্ধন)[^\\n]{0,40}?)(?<!${D})(?:${D}{8,20}|${D}{3,4}(?:[ -]${D}{3,5}){2,4})(?!${D})`, 'giu'), (m, a) => a + put('id'))
      .replace(new RegExp(`((?:date of birth|birth date|\\bd\\.?o\\.?b\\b\\.?|\\bborn\\b(?: on)?|জন্ম ?তারিখ)[^\\n0-9০-৯]{0,16}?)(${D}{1,4}(?:st|nd|rd|th)?[\\/., -]{1,3}(?:${D}{1,2}|[a-z]{3,9}|[\\u0980-\\u09ff]{2,12})[\\/., -]{1,3}${D}{2,4}|[A-Z][a-z]{2,8} ${D}{1,2},? ${D}{4})`, 'giu'), (m, a) => a + put('birth'));
    // Lines with a label.
    const add = v => { const p = person(v); if (p) names.add(p); return p; };
    s = s.replace(LABEL.relative, (m, a, v) => { const w = v.replace(/[,(;].*$/, ''), p = person(w); if (!p) return m; const rest = v.slice(w.length); return a + put('relative') + rest.replace(new RegExp(`\\+?${D}[0-9০-৯ ()-]{6,20}`, 'g'), () => put('phone')); })
      .replace(LABEL.name, (m, a, v) => add(v) ? a + put('name') : m)
      .replace(LABEL.address, (m, a) => a + put('address'));
    for (const t of to) { if (t && t.name && person(t.name)) names.add(person(t.name)); }
    // "Dear Rahim Uddin," and "Mr Rahim Uddin" at the head of an address block.
    for (const m of s.matchAll(new RegExp(`(?:^|\\n)[ \\t]*(?:(?:Dear|DEAR)[ \\t]{1,3}(${TITLE}${NAME})[ \\t]*(?=[,:!\\n]|$)|(?:Hello|HELLO|Hi|Congratulations|CONGRATULATIONS)[ \\t,]{1,3}(${TITLE}${NAME})[ \\t]*(?=[,!]))`, 'gu'))) add(m[1] || m[2]);
    // "Mr Rahim Uddin (Passport No …)", "certify that Rahim Uddin", "offer you, Rahim Uddin,"
    for (const m of s.matchAll(new RegExp(`(${TITLE}${NAME})[ \\t]*[,(]?[ \\t]*(?:(?:s\\/o|d\\/o|w\\/o|S\\/O|D\\/O|W\\/O|son of|daughter of|holder of|holding|bearing|with)[ \\t]*(?:a[ \\t]*)?)?(?:(?:Bangladeshi?[ \\t]*)?passport\\b|(?<=(?:\\/[oO]|of)[ \\t]*))`, 'gu'))) add(m[1]);
    for (const m of s.matchAll(new RegExp(`(?:certify that|offer you,|inform you,|employee:|between [^\\n]{3,80} and)[ \\t]{1,3}(${TITLE}${NAME})`, 'gu'))) add(m[1]);
    for (const m of s.matchAll(new RegExp(`(?:^|\\n)[ \\t]*(?:প্রিয়|জনাবা?|সুধী)[ \\t,]{1,3}(${BN})[ \\t]*(?=[,!\\n]|$)`, 'gu'))) add(m[1]);
    // "Father: Karim Uddin." in the middle of a line, and "your brother Karim"
    s = s.replace(new RegExp(`(?<![\\p{L}])((?:[Ff]ather|[Mm]other|[Hh]usband|[Ww]ife|[Ss]pouse|[Gg]uardian|[Bb]rother|[Ss]ister|[Ss]on|[Dd]aughter)(?:['’]s[ \\t]name)?(?:[ \\t]*[:：][ \\t]*|,?[ \\t]{1,3}))(${TITLE}${NAME})`, 'gu'), (m, a, v) => person(v) ? a + put('relative') : m);
    // "son of Karim Uddin"
    s = s.replace(new RegExp(`((?:^|[^\\p{L}])(?:son|daughter|wife|husband|s\\/o|d\\/o|w\\/o|c\\/o)(?:[ \\t]{1,3}of)?[ \\t]{1,3})(${TITLE}${NAME})`, 'gu'), (m, a, v) => person(v) ? a + put('relative') : m);
    // An address block with no "To:": the greeting names the person, and a short line above it holds that name.
    for (const p of [...names]) {
      const ls = s.split('\n'), low = p.toLowerCase().split(' ').filter(w => w.length > 2), dear = ls.findIndex(l => /^[ \t]*(?:dear|প্রিয়|জনাব)/i.test(l)); let at = -1;
      for (let i = 0; i < Math.min(dear, 40); i++) { const q = person(ls[i]); if (q && low.some(w => q.toLowerCase().split(' ').includes(w))) { at = i; names.add(q); break; } }
      if (at < 0) continue; let e = at + 1; while (e < dear && e - at < 6 && ls[e].trim() && ls[e].length < 90 && !/[:：@]|[.!?][ \t]*$/.test(ls[e]) && !/^[ \t]*(?:re\b|ref|sub|date|from)/i.test(ls[e])) e++;
      if (e > at + 1) { ls.splice(at + 1, e - at - 1, put('address')); s = ls.join('\n'); }
    }
    // "To:" and the lines under it: a name, then where the person lives.
    s = s.replace(new RegExp(`(^|\\n)([ \\t]*(?:To|TO|প্রতি|প্রাপক)[ \\t]*[:,]?[ \\t]*\\n?[ \\t]*)(${TITLE}(?:${NAME}|${BN}))[ \\t]*,?((?:\\n[ \\t]*[^\\n]{2,90}){0,5})`, 'gu'), (m, a, b, who, rest) => {
      const p = person(who); if (!p) return m; names.add(p);
      const lines = rest.split('\n').slice(1), home = []; for (const l of lines) { if (/^[ \t]*(?:dear|re\b|ref|sub|date|from|প্রিয়|বিষয়|তারিখ|জনাব)/i.test(l) || !l.trim() || /[:：]|[@]|[.!?][ \t]*$/.test(l) && !/^[ \t]*(?:house|road|vill|flat|বাসা|গ্রাম|ডাকঘর|থানা|জেলা)/i.test(l) || l.length > 90) break; home.push(l); }
      return a + b + who + (home.length ? '\n' + put('address') : '') + lines.slice(home.length).map(l => '\n' + l).join('');
    });
    // The same names everywhere else, whole first, then the parts that are clearly names.
    // A run of two or more of the person's names in any case, or one of them written as a name (Rahim, RAHIM).
    const words = [...new Set([...names].slice(0, 20).flatMap(p => p.split(' ')).filter(w => !NOT_NAME.has(w.toLowerCase()) && w.length > 1))].sort((x, y) => y.length - x.length);
    // A first name written in front of the person's own surname, as in the subject line or for a relative.
    for (const p of [...names]) { const w = p.split(' '), last = w[w.length - 1]; if (w.length === 1) for (const m of s.matchAll(new RegExp(`(?<![\\p{L}])${esc(p)}[ \\t](\\p{Lu}[\\p{L}'’-]{2,24})(?=[ \\t]*(?:[\\n,.;(]|$))`, 'gu'))) { if (person(m[1]) && !words.includes(m[1])) words.push(m[1]); }
      else if (!bangla(last) && last.length > 3) s = s.replace(new RegExp(`(?<![\\p{L}][ \\t]?)(\\p{Lu}[\\p{L}'’-]{1,24})[ \\t]${esc(last)}(?![\\p{L}])`, 'gu'), (m, f) => words.includes(f) || !person(f) || NOT_NAME.has(f.toLowerCase()) ? m : put('relative')); }
    if (words.length) {
      const any = words.map(esc).join('|'), L = "(?<![\\p{L}\\p{M}\\w@/.+-])", R = "(?![\\p{L}\\p{M}\\w@/-]|\\.\\w)", keep = '(?![ \\t]{1,3}(?:Ltd|Limited|Group|Overseas|Travels|University|College|Company|Trading)\\b)', md = '(?:(?:Md|Mst|Mohammad)\\.?[ \\t]{1,3})?';
      s = s.replace(new RegExp(`${L}${md}(?:${any})(?:[ \\t]{1,3}(?:${any})|[ \\t]*\\n[ \\t]*(?:${any}))+${R}${keep}`, 'giu'), () => put('name'));
      const one = words.filter(w => w.length > 2).flatMap(w => [w, w.toUpperCase(), w[0].toUpperCase() + w.slice(1).toLowerCase()]).map(esc);
      if (one.length) s = s.replace(new RegExp(`${L}${md}(?:${[...new Set(one)].join('|')})${R}${keep}`, 'gu'), () => put('name'));
    }
    for (const t of to) if (t && t.address) s = s.replace(new RegExp(`(?<![\\w.+-])${esc(t.address)}(?![\\w-]|\\.\\w)`, 'gi'), () => put('email'));
    // Address, phone and email lines that sit within a few lines of the person's own details.
    const lines = s.split('\n'), own = i => {
      let a = i, b = i; const stop = l => /^[ \t]*(?:dear|প্রিয়|জনাব|yours|regards|বিনীত|employer|company|agent|agency|sender|নিয়োগকর্তা)/i.test(l); // the block around line i, not past the greeting
      while (a > 0 && i - a < 7 && !stop(lines[a - 1])) a--; while (b < lines.length - 1 && b - i < 3 && !stop(lines[b + 1])) b++;
      return lines.slice(a, i).concat(lines.slice(i + 1, b + 1)).some(l => l.includes(F.passport) || l.includes(F.id) || l.includes(F.birth) || l.includes(F.relative) || new RegExp(`[:：|-][ \\t]*${esc(F.name)}[ \\t]*$`).test(l));
    };
    if (n.name + n.passport + n.id + n.birth + n.relative) for (let i = 0; i < Math.min(lines.length, 2000); i++) for (const k of ['address', 'phone', 'email']) { const m = NEAR[k].exec(lines[i]); if (m && !m[2].startsWith(F[k]) && own(i)) lines[i] = m[1] + put(k); }
    s = lines.join('\n');
    return { text: s, counts: n, total: Object.values(n).reduce((x, y) => x + y, 0) };
  }
  // Replaces what the person typed themselves, in every string of a value. Links and keys are left alone unless they hold it.
  function hide(value, word) {
    const w = String(word || '').trim(); if (w.length < 2) return value; const re = new RegExp(esc(w).replace(/\s+/g, '\\s+'), 'giu');
    const walk = v => typeof v === 'string' ? v.replace(re, '•••') : Array.isArray(v) ? v.map(walk) : v && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v)) ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, k === 'id' ? x : walk(x)])) : v;
    return walk(value);
  }
  const api = { standIn, hide, FAKE, person };
  root.ScamBunkerPii = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
