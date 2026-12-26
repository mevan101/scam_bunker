// Scam Bunker — facts and logic for the "Visa, job abroad or admission?" check (public/visa-check.js, docs/VISA_JOB_ADMISSION.md).
// Every fact and lookup comes from an official page (or, where `news` is set, a named news report) and carries `checked`:
// the date a person last read it there. test/visa-core.test.js fails when a date is older than 12 months.
// Rules change (visa bans, bonds, fees), so amounts and temporary measures are left out on purpose.
// Pure functions only (no DOM, no network); works in the browser, in node tests and in static mode.
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;
  const D = '2026-12-24';
  const KINDS = ['job', 'study', 'visa'];
  // Order is the order of the country list in the check.
  const PLACES = { US: 'United States', GB: 'United Kingdom', CA: 'Canada', AU: 'Australia', EU: 'Italy or elsewhere in Europe', GULF: 'Saudi Arabia, UAE or another Gulf country', MY: 'Malaysia', SEA: 'Cambodia, Myanmar, Laos or Thailand', RU: 'Russia', ANY: 'Another country' };

  // rules: detector ids this fact explains. place: shown for that destination. kinds: only for these (all when absent).
  const FACTS = [
    { id: 'us-dv', place: 'US', rules: ['mig-dv-lottery'], text: 'People born in Bangladesh cannot enter the US DV (green card) lottery. Bangladesh has not been eligible since 2012.', source: 'US Embassy in Bangladesh', url: 'https://bd.usembassy.gov/diversity-visa/', checked: D },
    { id: 'us-fee', place: 'US', rules: ['mig-embassy-wallet'], text: 'The US Embassy never takes visa fees through bKash, Nagad or Rocket, and never calls or emails to ask for a visa payment.', source: 'US Embassy in Bangladesh', url: 'https://bd.usembassy.gov/fraud-prevention-warning/', checked: D },
    { id: 'gb-fee', place: 'GB', rules: ['mig-embassy-wallet'], text: 'The UK never asks you to pay for a visa in cash or by money transfer.', source: 'GOV.UK', url: 'https://www.gov.uk/report-suspicious-emails-websites-phishing/report-visa-and-immigration-scams', checked: D },
    { id: 'gb-reg', place: 'GB', kinds: ['job'], rules: [], text: 'There is no “employee registration fee” for a job in the UK.', source: 'GOV.UK', url: 'https://www.gov.uk/government/news/beware-of-work-visa-scams-targeting-bangladesh-nationals', checked: D },
    { id: 'ca-lmia', place: 'CA', kinds: ['job'], rules: ['mig-lmia-fee'], text: 'The employer in Canada must pay the LMIA fee. They may not charge it to the worker.', source: 'Government of Canada', url: 'https://www.canada.ca/en/employment-social-development/services/foreign-workers/permanent/requirements.html', checked: D },
    { id: 'ca-study', place: 'CA', kinds: ['study'], rules: ['mig-admission-agent-pay'], text: 'The acceptance letter comes straight from the school, and you pay tuition straight to the school.', source: 'Government of Canada', url: 'https://www.canada.ca/en/immigration-refugees-citizenship/services/protect-fraud/study-permit-fraud.html', checked: D },
    { id: 'au-guarantee', place: 'AU', rules: ['bn-visa-guarantee', 'visa-guarantee'], text: 'No one can guarantee an Australian visa, and no extra payment makes it faster. Apply and check only through ImmiAccount.', source: 'Australian High Commission in Bangladesh', url: 'https://bangladesh.embassy.gov.au/daca/scam-safe.html', checked: D },
    { id: 'vfs', place: null, rules: ['mig-vfs-job', 'mig-slot-sale'], text: 'VFS Global does not sell appointments and has no part in jobs or in visa decisions.', source: 'VFS Global', url: 'https://www.vfsglobal.com/en/donotfallforfraud/', checked: D },
    { id: 'my-cost', place: 'MY', kinds: ['job'], rules: [], news: true, text: 'The government has set a fixed cost for going to work in Malaysia and says it will act against agencies that charge more. Ask 16135 for today’s amount.', source: 'The Business Standard, 12 November 2026', url: 'https://www.tbsnews.net/bangladesh/govt-fixes-malaysia-migration-cost-tk154-lakh-1600751', checked: D },
    { id: 'clearance', place: 'SEA', kinds: ['job'], rules: ['mig-compound-job'], news: true, text: 'People have been trapped in scam compounds even though they left with a valid work visa and a BMET clearance card. Those papers do not prove the job is real.', source: 'The Business Standard, 11 July 2026', url: 'https://www.tbsnews.net/bangladesh/migration/scams-smuggling-battlefields-how-flawed-vetting-sent-our-workers-harms-way', checked: D },
    { id: 'russia', place: 'RU', kinds: ['job'], rules: ['mig-russia-job'], news: true, text: 'About 30 Bangladeshis who went for construction jobs were reportedly forced into military service, even with valid work visas.', source: 'The Business Standard, 11 July 2026', url: 'https://www.tbsnews.net/bangladesh/migration/scams-smuggling-battlefields-how-flawed-vetting-sent-our-workers-harms-way', checked: D },
  ];

  // Where to check for yourself. `place: null` = any destination.
  const LOOKUPS = [
    { id: 'oep', kinds: ['job'], place: null, label: 'Is the agency licensed?', how: 'Government list of recruiting agencies. Look for its RL number, “Active” and a date that has not passed.', url: 'https://www.oep.gov.bd/agencies', checked: D },
    { id: 'boesl', kinds: ['job'], place: null, label: 'Government recruiter (BOESL)', how: 'Overseas jobs offered by the state company. All its notices are on its own site.', url: 'http://boesl.gov.bd/', checked: D },
    { id: 'us-pay', kinds: ['visa', 'study', 'job'], place: 'US', label: 'How to pay a US visa fee', how: 'The official payment page. You start from your own profile, not from an agent’s.', url: 'https://www.ustraveldocs.com/bd/en/payment-options', checked: D },
    { id: 'us-school', kinds: ['study'], place: 'US', label: 'Can this US school take foreign students?', how: 'US government school search.', url: 'https://studyinthestates.dhs.gov/school-search', checked: D },
    { id: 'gb-worker', kinds: ['job'], place: 'GB', label: 'Can this UK employer sponsor workers?', how: 'If the company is not on this UK government list, it cannot sponsor a work visa.', url: 'https://www.gov.uk/government/publications/register-of-licensed-sponsors-workers', checked: D },
    { id: 'gb-student', kinds: ['study'], place: 'GB', label: 'Can this UK university sponsor students?', how: 'UK government list of licensed universities and colleges.', url: 'https://www.gov.uk/government/publications/register-of-licensed-sponsors-students', checked: D },
    { id: 'ca-dli', kinds: ['study'], place: 'CA', label: 'Can this Canadian school take foreign students?', how: 'Government list of designated schools.', url: 'https://www.canada.ca/en/immigration-refugees-citizenship/services/study-canada/study-permit/prepare/designated-learning-institutions-list.html', checked: D },
    { id: 'ca-consultant', kinds: ['visa', 'job', 'study'], place: 'CA', label: 'Is this Canada consultant licensed?', how: 'Look for “Active” and “Entitled to Practise: Yes”.', url: 'https://college-ic.ca/protecting-the-public/find-an-immigration-consultant', checked: D },
    { id: 'au-uni', kinds: ['study'], place: 'AU', label: 'Can this Australian university take foreign students?', how: 'Australian government register (CRICOS).', url: 'https://cricos.education.gov.au/', checked: D },
    { id: 'au-agent', kinds: ['visa', 'job', 'study'], place: 'AU', label: 'Is this Australia migration agent registered?', how: 'Australian government register of agents.', url: 'https://portal.mara.gov.au/search-the-register-of-migration-agents/', checked: D },
    { id: 'my-evisa', kinds: ['visa', 'job', 'study'], place: 'MY', label: 'Is this Malaysian eVISA real?', how: 'Enter the passport and sticker number on the Malaysian immigration site.', url: 'https://malaysiavisa.imi.gov.my/evisa/check-evisa', checked: D },
    { id: 'eu-italy', kinds: ['visa', 'job', 'study'], place: 'EU', label: 'Italian Embassy in Dhaka', how: 'Official visa information for Italy. For another country, open its embassy’s own site.', url: 'https://ambdhaka.esteri.it/en/servizi-consolari-e-visti/servizi-per-il-cittadino-straniero/', checked: D },
  ];

  const HOTLINE = { phone: '16135', abroad: '+88 09610 102 030', url: 'https://probashi.gov.bd/', checked: D };

  // What people tick. level: 'stop' = do not pay or hand anything over; 'check' = find out more first.
  const SIGNS = [
    { id: 'wallet', level: 'stop', text: 'They want money in a personal bKash, Nagad or bank account, or in cash without a receipt' },
    { id: 'guarantee', level: 'stop', text: 'They guarantee the visa, job or admission' },
    { id: 'papers', level: 'stop', text: 'They want me to use made-up papers or tell the embassy something untrue' },
    { id: 'visit', level: 'stop', kinds: ['job', 'visa'], text: 'They say I can work on a visit or tourist visa' },
    { id: 'nolicence', level: 'stop', kinds: ['job'], text: 'The agency has no licence number, or it is not on the government list' },
    { id: 'passport', level: 'stop', text: 'They have my passport and will not give it back' },
    { id: 'link', level: 'check', text: 'They sent me a link or a photo to “prove” the visa or permit is real' },
    { id: 'contract', level: 'check', kinds: ['job'], text: 'I have no written contract with the employer’s name and my salary' },
    { id: 'direct', level: 'check', kinds: ['study'], text: 'I have heard only from the agent, never from the university itself' },
    { id: 'hurry', level: 'check', text: 'They say I must pay today or lose my place' },
    { id: 'online', level: 'check', text: 'I have only met them on Facebook, WhatsApp, imo or by phone' },
  ];
  const OUTCOME = {
    stop: { title: 'Stop. Do not pay or hand over your passport', text: 'What you ticked is how visa and job fraud usually looks. It does not prove who is behind it, so check it yourself below before you do anything else.' },
    check: { title: 'Check first, then decide', text: 'What you ticked needs an answer before you pay. Use the official pages below.' },
    none: { title: 'You ticked nothing, but that does not prove it is safe', text: 'Many people who lost money saw no warning sign at first. Do the checks below before you pay.' },
  };
  const TYPE_IT = 'Type the official address yourself. Fraudsters have built copies of government visa-check sites, so never use a link the agent sends.';

  const signsFor = kind => SIGNS.filter(s => !s.kinds || s.kinds.includes(kind));
  function outcome(ticked, kind) {
    const on = signsFor(kind).filter(s => (ticked || []).includes(s.id));
    return on.some(s => s.level === 'stop') ? 'stop' : on.length ? 'check' : 'none';
  }
  const lookupsFor = (kind, place) => LOOKUPS.filter(l => l.kinds.includes(kind) && (l.place === null || l.place === place)).sort((a, b) => (a.place === null) - (b.place === null));
  // Facts a detector fired on come first; then the ones for the chosen country and kind.
  function factsFor(kind, place, ruleIds = []) {
    const hit = f => f.rules.some(r => ruleIds.includes(r)) && (!f.place || !place || place === 'ANY' || f.place === place);
    const fits = f => f.place === place && (!f.kinds || f.kinds.includes(kind));
    return [...FACTS.filter(hit), ...FACTS.filter(f => !hit(f) && fits(f))];
  }

  // ---------- What is this message about? ----------
  // Bengali letters are not \w, so \b is used only around Latin words.
  const N = s => String(s || '').normalize('NFC').slice(0, 20000);
  const re = s => new RegExp(s.normalize('NFC'), 'iu');
  const VISA = re(String.raw`ভিসা|ওয়ার্ক পারমিট|দূতাবাস|এম্বাসি|ইমিগ্রেশন|ডিভি ?লটারি|\b(visas?|work permit|nulla osta|schengen|embassy|high commission|immigration|green ?card|dv[ -]?lottery|diversity visa|lmia|vfs)\b`);
  const CARD = /\bvisa\b[^.!?\n]{0,15}\b(debit|credit|card|gift card|ending|mastercard)\b|\b(debit|credit|mastercard|amex|your)\b[^.!?\n]{0,12}\bvisa\b(?=[^.!?\n]{0,15}\b(card|ending)\b)|\bmastercard\b|ভিসা (কার্ড|ডেবিট|ক্রেডিট)/iu;
  const ABROAD = re(String.raw`বিদেশ|প্রবাস|\b(abroad|overseas|bidesh|bideshe)\b`);
  const JOB = re(String.raw`চাকরি|চাকুরি|বেতন|নিয়োগ|কর্মী|কলিং ভিসা|লোক (লাগবে|নিচ্ছে|নেবে)|\b(jobs?|salary|hiring|recruit\w*|workers?|employer|chakri|beton|lmia|bmet)\b|কাজ`);
  const WORK = re(String.raw`ওয়ার্ক পারমিট|কলিং ভিসা|\b(work (permit|visa)|lmia|bmet|vfs[^.\n]{0,30}hiring)\b`);
  const STUDY = re(String.raw`স্কলারশিপ|বৃত্তি|স্টুডেন্ট|বিশ্ববিদ্যালয়|ভর্তি|অফার লেটার|আইইএলটিএস|\b(study in|scholarships?|student visa|study (abroad|permit|visa)|university|admission|offer letter|ielts|i-?20|tuition|cas letter)\b`);
  const SCHOLAR = re(String.raw`স্কলারশিপ|\bscholarships?\b`);
  const OFFER = re(String.raw`ভর্তি|স্কলারশিপ|\b(study in|scholarship|admission|offer letter)\b`);
  const PLACE = [
    ['US', re(String.raw`আমেরিকা|যুক্তরাষ্ট্র|মার্কিন|ডিভি ?লটারি|\b(usa|u\.s\.|united states|us (embassy|visa|university)|america\w*|dv[ -]?lottery|green ?card)\b`)],
    ['GB', re(String.raw`যুক্তরাজ্য|লন্ডন|ব্রিটেন|ইউকে|\b(uk|united kingdom|england|britain|london|home office)\b`)],
    ['CA', re(String.raw`কানাডা|\b(canad\w+|lmia)\b`)],
    ['AU', re(String.raw`অস্ট্রেলিয়া|\baustralia\w*\b`)],
    ['MY', re(String.raw`মালয়েশিয়া|\bmalaysia\w*\b`)],
    ['SEA', re(String.raw`কম্বোডিয়া|মিয়ানমার|মায়ানমার|লাওস|থাইল্যান্ড|\b(cambodia|myanmar|laos|thailand)\b`)],
    ['RU', re(String.raw`রাশিয়া|\brussia\w*\b`)],
    ['GULF', re(String.raw`সৌদি|দুবাই|কাতার|কুয়েত|ওমান|বাহরাইন|আমিরাত|\b(saudi|dubai|uae|qatar|kuwait|oman|bahrain|abu dhabi)\b`)],
    ['EU', re(String.raw`ইতালি|ইউরোপ|রোমানিয়া|পোল্যান্ড|জার্মানি|পর্তুগাল|গ্রিস|ক্রোয়েশিয়া|সার্বিয়া|\b(italy|europe|romania|poland|germany|portugal|greece|croatia|serbia|schengen|malta|hungary|spain|france|cyprus|bulgaria|albania|lithuania)\b|মাল্টা|হাঙ্গেরি|স্পেন|ফ্রান্স|সাইপ্রাস|বুলগেরিয়া|আলবেনিয়া|লিথুয়ানিয়া`)],
    ['ANY', re(String.raw`জাপান|কোরিয়া|সিঙ্গাপুর|ব্রুনাই|মালদ্বীপ|তুরস্ক|নিউজিল্যান্ড|জর্ডান|লেবানন|ইরাক|লিবিয়া|ব্রাজিল|মরিশাস|ফিজি|চীন|\b(japan|korea|singapore|brunei|maldives|turkey|new zealand|jordan|lebanon|iraq|libya|brazil|mauritius|fiji|china)\b`)],
  ];
  const MIG_RULES = /^(mig-|bn-visa-guarantee$|visa-guarantee$|bn-free-visa$)/;
  // → { kind, place } or null when the message is not about going abroad. ruleIds: ids of the detectors that fired.
  function topic(text, ruleIds = []) {
    const t = N(text), rule = ruleIds.some(id => MIG_RULES.test(id));
    const place = (PLACE.find(([, r]) => r.test(t)) || [null])[0];
    const visa = VISA.test(t) && !CARD.test(t), study = STUDY.test(t), job = JOB.test(t);
    const away = ABROAD.test(t) || !!place;
    if (!rule && !visa && !SCHOLAR.test(t) && !WORK.test(t) && !(place && OFFER.test(t)) && !(job && away)) return null;
    return { kind: WORK.test(t) ? 'job' : study ? 'study' : job ? 'job' : 'visa', place: place || null };
  }

  const api = { KINDS, PLACES, FACTS, LOOKUPS, HOTLINE, SIGNS, OUTCOME, TYPE_IT, signsFor, outcome, lookupsFor, factsFor, topic };
  root.ScamBunkerVisa = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
