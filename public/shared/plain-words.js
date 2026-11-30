// Scam Bunker: plain-language wording for a result (docs/PRODUCT.md, Simple mode). Pure functions, no DOM.
// Shared by the web app (public/simple.js renders it) and the Telegram bot (bots/telegram/), so both say exactly
// the same thing. Loaded after public/scam.js in the browser and in a vm context in Node; UMD-style export.
//
// Every sentence has a key that matches public/locales/<lang>.json (the i18n layer, `ScamBunkerI18n`). When that
// layer is loaded it translates; otherwise dictionaries added with `add(lang, dict)` do (Bangla ships in
// plain-words-bn.js), and the English text written here is the fallback. `withLang(lang, fn)` runs fn in a language.
(function (root) {
  'use strict';

  const dicts = {};
  let cur = 'en';
  const I18N = () => root.ScamBunkerI18n || null;
  const lang = () => (I18N() ? I18N().lang() : cur);
  const has = key => (I18N() ? I18N().has(key) && I18N().lang() !== 'en' : !!dicts[cur] && Object.prototype.hasOwnProperty.call(dicts[cur], key));
  const num = v => (typeof v === 'number' && lang() === 'bn' ? v.toLocaleString('bn-BD', { useGrouping: false }) : v);
  const fill = (s, vars) => (vars ? String(s).replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(num(vars[k])) : m)) : String(s));
  // Translated sentence for `key` in the current language, or the English text given here.
  function tr(key, en, vars) {
    const I = I18N();
    if (I) return I.tx(key, en, vars);
    return fill(has(key) ? dicts[cur][key] : en, vars);
  }
  function add(l, dict) { dicts[l] = Object.assign(dicts[l] || {}, dict || {}); return api; }
  function withLang(l, fn) {
    const I = I18N(), prev = I ? I.lang() : cur;
    if (I) I.use(l); else cur = dicts[l] || l === 'en' ? l : 'en';
    try { return fn(); } finally { if (I) I.use(prev); else cur = prev; }
  }
  const hasLang = l => l === 'en' || !!(I18N() ? I18N().dicts?.[l] && Object.keys(I18N().dicts[l]).length : dicts[l]);
  const slug = s => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

  // Verdict → tone + sentence. Tone always ships with an icon and words, never colour alone.
  const VERDICTS = {
    'Scam': { tone: 'danger', title: 'This is very likely a scam' },
    'Likely scam': { tone: 'danger', title: 'This looks like a scam' },
    'Suspicious': { tone: 'warn', title: 'We found warning signs' },
    'Misleading / manipulated': { tone: 'warn', title: 'This looks like false or misleading information' },
    'Coordinated / inauthentic': { tone: 'warn', title: 'These look like fake, coordinated posts' },
    'AI-generated content': { tone: 'warn', title: 'This image appears to be made with AI' },
    'Edited image': { tone: 'warn', title: 'This photo was edited after it was taken' },
    'Likely legitimate': { tone: 'ok', title: 'No warning signs found, but stay careful' },
    'No strong red flags': { tone: 'ok', title: 'No warning signs found, but stay careful' },
    'Insufficient evidence': { tone: 'info', title: 'We couldn’t tell from this alone' },
  };
  const TONE_WORD = { danger: 'Danger', warn: 'Warning', ok: 'Looks OK', info: 'Not sure' };

  // Rule categories (public/scam.js) → what the scheme is, in plain words.
  const SCHEME = {
    'Phishing': 'a phishing message (an attempt to steal your login, card or codes)',
    'Investment / crypto': 'an investment or crypto scam',
    'Job / recruitment': 'a fake job offer',
    'Advance-fee': 'an advance-fee scam (pay a fee to receive money that never comes)',
    'Romance / pig-butchering': 'a romance or “wrong number” investment scam',
    'Impersonation': 'someone pretending to be a company or authority',
    'Giveaway / prize': 'a fake prize or giveaway',
    'Tech support': 'a fake tech-support scam',
    'Recovery scam': 'a fake “money recovery” service',
    'Mobile-money fraud': 'a mobile-money scam',
    'Family-emergency impersonation': 'someone pretending to be a family member',
    'Marketplace': 'a buying-and-selling scam',
    'Extortion': 'extortion (threats unless you pay)',
    'Payment rails': 'a request for a payment you can’t get back',
  };

  // Why a matched phrase matters, by rule category. Rule hits may carry their own `plain` sentence (preferred).
  const WHY = {
    'Phishing': 'Messages that rush you to log in, verify or confirm details are a common way to steal accounts and card numbers.',
    'Investment / crypto': 'Promises of guaranteed or very high returns are the clearest sign of an investment scam. Real investments always carry risk.',
    'Job / recruitment': 'Real employers don’t charge you to start, and don’t hire through chat apps without an interview.',
    'Advance-fee': 'Being asked to pay first to receive money, a prize or a job is the classic advance-fee scam.',
    'Manipulation / misinformation': 'This is a typical way false stories spread: urgency, secrecy and no source you can check.',
    'Romance / pig-butchering': 'A friendly “wrong number” or a sudden online friendship that turns to money is a known scam script.',
    'Pressure': 'Scammers rush you so you act before you think. Real organisations give you time.',
    'Payment rails': 'It wants a payment that can’t be reversed, such as crypto, gift cards or a wire transfer.',
    'Impersonation': 'It uses a trusted name. Scammers borrow well-known brands and authorities to look real.',
    'Giveaway / prize': 'Prizes you never entered for, especially ones that ask for a fee or your details, are almost always fake.',
    'Tech support': 'Real tech companies don’t contact you about viruses or ask for remote access to your device.',
    'Recovery scam': 'People who promise to get lost money back for a fee are running a second scam on victims.',
    'Mobile-money fraud': 'Mobile-money companies never ask for your PIN or code, or ask you to send back a “mistaken” payment.',
    'Family-emergency impersonation': 'A “family member” with a new number who urgently needs money is a common scam. Call them on the number you already have.',
    'Off-platform move': 'Moving the chat to WhatsApp or Telegram takes you away from the app’s protection and reporting tools.',
    'Marketplace': 'Overpayments, “courier” links and paying outside the marketplace are common buying-and-selling scams.',
    'Extortion': 'Threatening to share private material unless you pay is extortion. Paying rarely makes it stop.',
    'Engagement bait': 'Asking people to like, share or type a word is used to spread posts and build fake audiences.',
  };


  // Per-rule plain sentences (rule ids in public/scam.js). A hit's own `plain` field wins when present.
  const PLAIN = {
    'verify-details': 'It asks you to confirm your account or card details. Banks and shops never ask for these by message.',
    'account-threat': 'It says your account is locked or suspended to scare you into acting fast.',
    'click-link': 'It pushes you to tap a link. That is how fake sign-in pages are delivered.',
    'otp': 'It mentions a one-time code. Never share these codes: they let someone take over your account.',
    'seed-phrase': 'It asks for a wallet recovery phrase. Whoever has it can empty the wallet.',
    'wallet-drainer': 'It asks you to “validate” or “connect” your wallet to claim something. That is how wallets are drained.',
    'toll-smishing': 'Texts about an unpaid toll or fine with a payment link are a common scam.',
    'parcel-lure': 'Texts about a parcel that can’t be delivered unless you pay a small fee are a common scam.',
    'guaranteed-returns': 'It promises guaranteed or very high profits. Real investments always carry risk.',
    'multiplier-returns': 'It promises to multiply your money many times over. Real investments don’t work that way.',
    'crypto-vocab': 'It talks about crypto or trading, the subject of most investment scams.',
    'mentor': 'A stranger offering to be your trading “mentor” is a known investment-scam script.',
    'celebrity-platform': 'Ads where a celebrity “reveals” a trading platform are usually fake, often with doctored video.',
    'affection-money': 'Affection paired with talk of money is how romance scams work.',
    'wrong-number': 'A friendly “sorry, wrong number” message is a common way these scams start a conversation.',
    'romance-backstory': 'Stories like a soldier abroad or an oil-rig worker are common in romance scams.',
    'easy-job': 'High pay for little work, with no experience needed, is a sign of a fake job.',
    'task-jargon': 'Words like “product boosting” or “combination orders” come from task scams, where you pay to unlock earnings.',
    'pay-to-start': 'It asks you to pay before you start work. Real employers never charge you to get a job.',
    'prize': 'It says you have won or been selected, although you never entered anything.',
    'giveaway': 'Giveaways like this are used to collect your details or a “processing fee”.',
    'release-fee': 'It asks you to pay a fee to release money or a package. The money never arrives.',
    'pay-to-withdraw': 'It says you must pay a fee or tax before you can withdraw your own money. That is the end stage of many scams.',
    'inheritance': 'Stories about an unclaimed inheritance or fund are a classic advance-fee scam.',
    'gift-card': 'It asks for payment in gift cards. No real company or authority takes payment that way.',
    'irreversible-rails': 'It asks for a payment that can’t be reversed, such as crypto or a wire transfer.',
    'crypto-kiosk': 'It sends you to a crypto ATM. No real bank or authority asks you to pay that way.',
    'official-support': 'It claims to be official support. Real support teams don’t contact you first through chat apps.',
    'brand': 'It uses the name of a well-known company or authority to look trustworthy.',
    'fake-virus': 'Pop-ups or messages saying your device is infected are fake tech-support scams.',
    'remote-access': 'It asks you to install a remote-access app, which would let them control your device.',
    'recovery-promise': 'People who promise to get lost money back are usually running a second scam on victims.',
    'recovery-firm': '“Fund-recovery” firms that contact victims first are a known follow-up scam.',
    'overpayment': 'Overpaying and asking for the difference back, or a “courier” payment link, is a known marketplace scam.',
    'hi-mum': '“Hi Mum, this is my new number” messages are a common scam. Call your child on the number you already have.',
    'sextortion': 'Claims to have compromising images and demands for crypto are a mass-mailed extortion scam.',
    'off-platform': 'It moves the chat to WhatsApp or Telegram, away from the app’s protection and reporting tools.',
    'urgency': 'It rushes you (“act now”, “only today”) so you don’t stop to check.',
    'secrecy': 'It asks you to keep it secret, so nobody you trust can warn you.',
    'spread-bait': 'Phrases like “share before it’s deleted” are used to make false stories spread.',
    'sensational': 'Sensational wording like this is common in false or misleading posts.',
    'health-miracle': 'Miracle cures are a classic form of health misinformation.',
    'vague-authority': 'It appeals to unnamed “doctors” or “scientists” without a source you can check.',
    'engagement-bait': 'Asking people to like, share or type a word is used to spread posts and build fake audiences.',
    'mfs-pin': 'It asks for a bKash, Nagad or Rocket PIN or code. The real services never ask for these.',
    'wrong-send': '“I sent money to your number by mistake, please send it back” is a known mobile-money scam.',
    'mfs-office': 'Callers claiming to be from the bKash, Nagad or Rocket office are a common scam.',
    'account-block': 'It threatens that your account or SIM will be blocked, to make you panic.',
    'job-fee': 'It asks for a registration or processing fee for a job or visa. Real employers don’t charge this.',
    'easy-income': '“Earn from home every day” offers are a common way fake jobs begin.',
    'free-visa': '“Free visa” overseas-job offers are common in labour-migration fraud.',
  };
  const RISK_WORDS = [[70, 'Very high'], [50, 'High'], [25, 'Medium'], [0, 'Low']];
  const riskWord = n => (RISK_WORDS.find(([t]) => (+n || 0) >= t) || RISK_WORDS[3])[1];
  const WEIGHT_WORD = { proof: 'Proof', strong: 'Strong sign', moderate: 'Warning sign', weak: 'Weak hint', ok: 'Reassuring', info: 'Good to know' };
  const RANK = { proof: 0, strong: 1, moderate: 2, info: 3, weak: 4, ok: 5 };
  const short = (s, n = 70) => { s = String(s || '').replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

  const toneWord = tone => tr(`tone.${tone}`, TONE_WORD[tone] || tone);
  const titleFor = v => (VERDICTS[v] ? tr(`verdict.${slug(v)}`, VERDICTS[v].title) : v || tr('verdict.checked', 'Checked'));
  const schemeFor = cat => (cat && SCHEME[cat] ? tr(`scheme.${slug(cat)}`, SCHEME[cat]) : '');
  const riskLabel = w => tr(`risk.${slug(w)}`, w);
  const weightWord = w => (WEIGHT_WORD[w] ? tr(`weight.${w}`, WEIGHT_WORD[w]) : w);

  let ctxIds = null;
  const contextIds = () => ctxIds || (ctxIds = new Set((root.DeduceHeuristics?.RULES || []).filter(r => r.context).map(r => r.id)));
  const ALIAS = { 'bn-urgency': 'urgency', 'bn-prize': 'prize', 'bn-prize-fee': 'release-fee', 'bn-otp': 'otp' };
  // A hit's own `plain` sentence wins in English; in other languages a translated sentence for the rule, then for
  // its category, wins over the English `plain`.
  function plainFor(x) {
    const id = String(x.id || ''), ids = [id, id.replace(/^(bn|i18n)-/, ''), ALIAS[id]].filter(Boolean);
    const cat = x.category && WHY[x.category] ? x.category : null;
    if (lang() !== 'en') {
      const k = ids.find(k => has(`plain.${k}`));
      if (k) return tr(`plain.${k}`, PLAIN[k]);
      if (cat && has(`why.${slug(cat)}`)) return tr(`why.${slug(cat)}`, WHY[cat]);
    }
    if (x.plain) return x.plain;
    const k = ids.find(k => PLAIN[k]);
    return k ? tr(`plain.${k}`, PLAIN[k]) : cat ? tr(`why.${slug(cat)}`, WHY[cat]) : `${x.label}.`;
  }

  // Link flags (scam.js analyzeUrl) → plain sentences ("link.<name>"). First match wins; order = most telling first.
  const LINK_FLAGS = [
    [/Uses brand name "([^"]+)"/, 'brand', 'It uses the name “{x}”, but it is not {x}’s real website.'],
    [/Look-alike spelling of "([^"]+)"/, 'lookalike', 'The address is spelled to look like “{x}”, but it isn’t.'],
    [/One letter away from "([^"]+)"/, 'typo', 'The address is one letter away from “{x}”, a trick called typosquatting.'],
    [/Punycode/, 'punycode', 'The address uses look-alike letters from other alphabets to imitate a real site.'],
    [/"@" trick/, 'at', 'The link uses an “@” trick to hide the website it really opens.'],
    [/Raw IP address/, 'ip', 'The link points to a bare number (an IP address) instead of a website name.'],
    [/Deep subdomain chain/, 'subdomain', 'A real-looking name sits at the start of the address, but the real website is the part at the end.'],
    [/High-abuse top-level domain \(([^)]+)\)/, 'tld', 'The address ends in {x}, an ending that is cheap and widely used for scam sites.'],
    [/shortener/i, 'shortener', 'The link is shortened, which hides where it really goes.'],
    [/Several hyphens/, 'hyphens', 'The website name has several hyphens, which is common for throwaway scam sites.'],
    [/Credential\/claim keywords/, 'keywords', 'The link contains words like “login” or “verify”, used to make fake sign-in pages look real.'],
    [/Not encrypted/, 'http', 'The link is not secure (it starts with http, not https).'],
  ];
  const plainLinkFlag = flag => { for (const [re, k, en] of LINK_FLAGS) { const m = String(flag || '').match(re); if (m) return tr(`link.${k}`, en, { x: m[1] || '' }); } return flag ? `${flag}.` : ''; };

  function verdictCopy(v, c) {
    const base = VERDICTS[v.verdict] || { tone: 'info' };
    const scheme = schemeFor(v.category) || schemeFor(c?.heuristics?.category);
    const sub = {
      danger: (scheme ? tr('sub.matches', 'It matches {scheme}.', { scheme }) + ' ' : '') + tr('sub.danger', 'Don’t pay, don’t click any links and don’t reply.'),
      warn: v.verdict === 'Suspicious' ? (scheme ? tr('sub.signsOf', 'It has signs of {scheme}.', { scheme }) + ' ' : '') + tr('sub.suspicious', 'Check it through a channel you trust before you do anything.')
        : v.verdict === 'Misleading / manipulated' ? tr('sub.misleading', 'It uses tricks common in false stories and gives no source you can check. Don’t share it yet.')
        : v.verdict === 'Coordinated / inauthentic' ? tr('sub.coordinated', 'The same words are repeated as if by different people. Treat the testimonials as fake.')
        : v.verdict === 'AI-generated content' ? tr('sub.ai', 'Don’t treat it as a photo of a real event or person.')
        : v.verdict === 'Edited image' ? tr('sub.edited', 'It came from a real camera but went through editing software, so it may not show what really happened.')
        : tr('sub.warn', 'Be careful before you act on it.'),
      ok: tr('sub.ok', 'None of the scam or manipulation patterns we know matched. That isn’t a guarantee: if it asks for money or details, check with the sender another way.'),
      info: tr('sub.info', 'There isn’t enough here to judge. Paste more of the message, or add a screenshot.'),
    }[base.tone];
    const rw = riskWord(v.risk);
    return { tone: base.tone, toneWord: toneWord(base.tone), title: titleFor(v.verdict), sub, risk: +v.risk || 0, riskWord: rw, riskLabel: riskLabel(rw) };
  }

  const OFFENDER_TYPE = { wallet: 'wallet', phone: 'phone number', email: 'email address', domain: 'website', image: 'image', handle: 'account' };
  // Plain reasons, strongest first, each quoting the exact words or detail it is about.
  function plainReasons(c) {
    const out = [], h = c.heuristics || { hits: [], links: [], entities: {}, coordination: [] }, f = c.forensics;
    (c.offenders || []).forEach(o => {
      const many = o.cases.length > 1, type = tr(`offender.type.${o.type}`, OFFENDER_TYPE[o.type] || o.type);
      out.push({ weight: 'strong', quote: o.label, text: tr(many ? 'reason.offender.other' : 'reason.offender.one', `This {type} also appeared in {n} earlier message${many ? 's' : ''} checked on this device. Scammers change their stories but rarely their numbers or wallets.`, { type, n: o.cases.length }), source: 'offenders' });
    });
    const seen = new Set(), hits = (h.hits || []).slice().sort((a, b) => b.weight - a.weight);
    hits.forEach(x => {
      const key = x.id || x.label; if (seen.has(key)) return; seen.add(key);
      if ((x.context || contextIds().has(x.id)) && hits.length > 2) return; // broad context signals only matter when little else fired
      const w = x.weight >= 20 ? 'strong' : x.weight >= 14 ? 'moderate' : 'weak';
      out.push({ weight: w, quote: short(x.match, 60), text: plainFor(x), source: 'rules', category: x.category });
    });
    (h.links || []).filter(l => l.risk >= 15 && l.flags?.length).forEach(l => out.push({ weight: l.risk >= 35 ? 'strong' : 'moderate', quote: l.host || l.url, text: plainLinkFlag(l.flags[0]), source: 'links' }));
    (h.entities?.wallets || []).forEach(w => out.push({ weight: 'strong', quote: `${w.addr.slice(0, 10)}…`, text: tr('reason.wallet', 'It asks you to send cryptocurrency to a wallet ({chain}). Crypto payments can’t be reversed or refunded.', { chain: w.chain }), source: 'wallets' }));
    if ((h.coordination || []).length) out.push({ weight: 'moderate', quote: short(h.coordination[0], 60), text: tr('reason.coordination', 'The same words are repeated as if by different people, which points to fake or coordinated accounts.'), source: 'coordination' });
    if (f) {
      if (['confirmed', 'likely'].includes(f.ai?.verdict)) out.push({ weight: f.ai.verdict === 'confirmed' ? 'proof' : 'strong', quote: f.ai.generators?.[0] || '', text: f.ai.verdict === 'confirmed' ? tr('reason.ai.confirmed', 'The file itself declares that it was made with an AI tool.') : tr('reason.ai.likely', 'The file carries the fingerprint of an AI image generator.'), source: 'image' });
      else if (f.ai?.verdict === 'possible') out.push({ weight: 'weak', quote: '', text: tr('reason.ai.possible', 'Some details of the picture are typical of AI images, but that alone proves nothing.'), source: 'image' });
      if (f.editors?.length) out.push({ weight: 'moderate', quote: f.editors[0], text: tr('reason.edited', 'The photo was saved in editing software after it was taken, so it may have been changed.'), source: 'image' });
      if (f.earliest) out.push({ weight: 'info', quote: String(f.earliest.when).replace('T', ' ').slice(0, 16), text: tr('reason.taken', 'The file says it was taken on this date. If a post says it shows something newer, the photo may be old or reused.'), source: 'image' });
      else if (f.exif && !Object.keys(f.exif).length) out.push({ weight: 'info', quote: '', text: tr('reason.stripped', 'The photo’s hidden details (date, camera) were removed, as happens on social media. A reverse image search (below) can show when it first appeared.'), source: 'image' });
    }
    (c.simpleReasons || []).forEach(r => out.push({ weight: r.weight || 'moderate', quote: r.quote || '', text: r.key ? tr(r.key, r.text, r.vars) : r.text, source: r.source || 'module' }));
    if (!out.length) out.push({ weight: 'ok', quote: '', text: tr('reason.none', 'None of the scam, manipulation or AI patterns we know matched.'), source: 'rules' });
    // One reason per distinct finding: the same sentence about the same quote (e.g. a link flag that also fired as a rule) shows once.
    const uniq = [], keys = new Set();
    out.sort((a, b) => (RANK[a.weight] ?? 9) - (RANK[b.weight] ?? 9)).forEach(r => { const k = `${r.text}|${r.quote}`; if (!keys.has(k)) { keys.add(k); uniq.push(r); } });
    return uniq.slice(0, 5);
  }

  // What to do now, tailored to the verdict and scheme. Rule hits may carry an `advice` key (preferred when the map exists).
  function plainActions(c, v) {
    const h = c.heuristics || { hits: [], links: [], entities: {} }, cat = v.category || h.category || '';
    const where = !c.platform ? tr('act.where.app', 'in the app it came from') : /Email|SMS/i.test(c.platform) ? tr('act.where.email', 'as spam or phishing (in your email app, or by forwarding a scam text to your mobile operator)') : tr('act.where.on', 'on {platform}', { platform: c.platform });
    const acts = [], add = (text, href, label) => { if (!acts.some(a => a.text === text || (href && a.href === href))) acts.push({ text, href, label }); }; // one step per destination
    const ADV = root.DeduceHeuristics?.ADVICE;
    if (ADV) (h.hits || []).forEach(x => { const a = x.advice && ADV[x.advice]; if (!a) return; const k = `advice.${x.advice}`; typeof a === 'string' ? add(tr(k, a)) : add(tr(k, a.text), a.href, a.label && tr(`${k}.label`, a.label)); });
    const scammy = ['Scam', 'Likely scam', 'Suspicious'].includes(v.verdict);
    if (scammy) {
      add(tr('act.noMoney', 'Don’t send money, gift cards or crypto, and never share codes, PINs or passwords.'));
      if ((h.links || []).length) add(tr('act.noLink', 'Don’t open the link or download anything it asks you to install.'));
      if (/Phishing|Impersonation/.test(cat)) add(tr('act.phishing', 'Worried about your account? Open the official app, or type the company’s address yourself, or call the number on the back of your card.'));
      if (/Job/.test(cat)) add(tr('act.job', 'Look the job up on the company’s official careers page. Real employers never charge a fee to start.'));
      if (/Investment|Romance/.test(cat)) add(tr('act.investment', 'Don’t invest or move money because someone you only know online suggests it. Check that any firm is registered with your financial regulator.'));
      if (/Mobile-money/.test(cat)) add(tr('act.mfs', 'Never share your PIN or code. If in doubt, call your provider’s helpline from its official app or website.'));
      if (/Family/.test(cat)) add(tr('act.family', 'Call your family member on the number you already have before doing anything.'));
      if (/Recovery/.test(cat)) add(tr('act.recovery', 'Nobody can recover lost money for an upfront fee. Report the loss to your bank and the police instead.'));
      if (/Extortion/.test(cat)) add(tr('act.extortion', 'Don’t pay. Save the messages, stop replying, and report it to the platform and the police.'));
      if (/Tech support/.test(cat)) add(tr('act.tech', 'Don’t give anyone remote access to your device. Close the page and contact the company through its official website.'));
      if (/Giveaway|Advance-fee/.test(cat)) add(tr('act.prize', 'You never have to pay to receive a real prize, refund or payment.'));
      add(tr('act.block', 'Stop replying. Block the sender and report the message {where}.', { where }));
      add(tr('act.paid', 'Already paid or shared details? Contact your bank or payment provider now, change your passwords, and report it.'), 'https://www.econsumer.gov/', tr('act.paid.label', 'Report a scam (econsumer.gov, many countries)'));
      if ((h.links || []).some(l => l.risk >= 25)) add(tr('act.reportSite', 'Report the website so browsers can warn other people.'), 'https://safebrowsing.google.com/safebrowsing/report_phish/', tr('act.reportSite.label', 'Report a phishing site to Google'));
    } else if (v.verdict === 'Misleading / manipulated') {
      add(tr('act.misleading.1', 'Don’t share it yet.')); add(tr('act.misleading.2', 'Look for the same claim on trusted news or fact-check sites (see “Check it yourself”).')); add(tr('act.misleading.3', 'If you already shared it, consider posting a correction.'));
    } else if (v.verdict === 'Coordinated / inauthentic') {
      add(tr('act.coordinated.1', 'Treat the testimonials as fake, and don’t contact the account they promote.')); add(tr('act.coordinated.2', 'Report the accounts as spam {where}.', { where }));
    } else if (['AI-generated content', 'Edited image'].includes(v.verdict)) {
      add(tr('act.image.1', 'Don’t treat the image as proof that something happened.')); add(tr('act.image.2', 'Look for the original with a reverse image search (see “Check it yourself”).')); add(tr('act.image.3', 'Ask the person who shared it where it came from.'));
    } else if (v.verdict === 'Insufficient evidence') {
      add(tr('act.insufficient', 'Paste the whole message, or add a screenshot of it.'));
    } else {
      add(tr('act.ok.1', 'If it asks for money, codes or personal details, check with the person or company through a channel you already trust.'));
      add(tr('act.ok.2', 'Still unsure? Open the full investigation, or ask Claude for a second opinion.'));
    }
    (c.simpleActions || []).forEach(a => add(a.key ? tr(a.key, a.text, a.vars) : a.text, a.href, a.label));
    return acts;
  }

  // One-click ways to check it yourself (they teach the method).
  function selfChecks(c, v) {
    const out = [], h = c.heuristics || { links: [], entities: {} }, f = c.forensics;
    const add = (label, href, how) => { if (/^https?:\/\//i.test(href) && out.length < 8 && !out.some(o => o.href === href)) out.push({ label, href, how }); };
    (f?.reverse || []).slice(0, 3).forEach(r => add(tr('check.image', 'Search for this image on {name}', { name: r.name }), r.url, r.how && tr(`check.how.${slug(r.name)}`, r.how)));
    const BIG = /(^|\.)(facebook|instagram|linkedin|twitter|x|tiktok|youtube|google|whatsapp|telegram|lnkd|bit|t)\.(com|ly|me|in|co)$/i;
    (h.links || []).filter(l => l.host && !BIG.test(l.host)).slice(0, 2).forEach(l => {
      const host = l.host.replace(/^www\./, '');
      add(tr('check.whois', 'See when {host} was registered', { host }), `https://who.is/whois/${encodeURIComponent(host)}`, tr('check.whois.how', 'Scam sites are often only days or weeks old.'));
      add(tr('check.safe', 'Check {host} with Google Safe Browsing', { host }), `https://transparencyreport.google.com/safe-browsing/search?url=${encodeURIComponent(host)}`, tr('check.safe.how', 'Shows whether Google has flagged the site as dangerous.'));
    });
    (h.entities?.phones || []).slice(0, 1).forEach(p => add(tr('check.phone', 'Search the number {phone}', { phone: p }), `https://www.google.com/search?q=${encodeURIComponent(`"${p}" scam`)}`, tr('check.phone.how', 'Other people often report scam numbers online.')));
    (h.entities?.wallets || []).slice(0, 1).forEach(w => add(tr('check.wallet', 'See the wallet’s payments on a block explorer'), w.explorer, tr('check.wallet.how', 'Shows how much money this address has received.')));
    (h.entities?.handles || []).slice(0, 1).forEach(x => add(tr('check.handle', 'Search for {handle}', { handle: x }), `https://www.google.com/search?q=${encodeURIComponent(`"${x}" scam`)}`, tr('check.handle.how', 'See whether others have reported this account.')));
    const claim = String(c.text || '').replace(/https?:\S+/g, '').replace(/[#@]\w+/g, '').replace(/\s+/g, ' ').trim().split(/(?<=[.!?।])\s/).sort((a, b) => b.length - a.length)[0];
    if (claim && (v.verdict === 'Misleading / manipulated' || !['Scam', 'Likely scam'].includes(v.verdict))) add(tr('check.factcheck', 'Look for existing fact-checks of this claim'), `https://toolbox.google.com/factcheck/explorer/search/${encodeURIComponent(short(claim, 90).replace(/…$/, ''))};hl=${lang()}`, tr('check.factcheck.how', 'Google Fact Check Explorer collects work by fact-checkers worldwide.'));
    return out;
  }

  // "Hidden in this file", in plain words.
  function plainHidden(hidden) {
    const map = [
      [/^GPS location: (.+)$/, 'gps', 'This photo still contains the exact place it was taken ({x}). Remove the location before sharing your own photos.'],
      [/^Camera serial number: (.+)$/, 'serial', 'It contains the serial number of the camera that took it ({x}).'],
      [/^Camera owner name: (.+)$/, 'owner', 'It contains the camera owner’s name ({x}).'],
      [/^(?:Artist field|XMP creator|Copyright): (.+)$/, 'name', 'It contains a name: {x}.'],
      [/^Location in XMP: (.+)$/, 'place', 'It names a place: {x}.'],
      [/^Device: (.+)$/, 'device', 'It says which camera or phone took it: {x}.'],
      [/AI prompt/, 'prompt', 'It contains the text prompt that was used to generate it with AI.'],
      [/^Original document ID/, 'docid', 'It contains an ID that links it to the original file it was made from.'],
    ];
    return (hidden || []).map(x => { for (const [re, k, en] of map) { const m = String(x).match(re); if (m) return tr(`hidden.${k}`, en, { x: m[1] || '' }); } return String(x); });
  }

  function summaryText(c, v, url) {
    const vc = verdictCopy(v, c), q = s => tr('summary.quote', '“{quote}”:', { quote: s });
    return [tr('summary.head', 'Scam Bunker check: {title} (scam risk: {risk}).', { title: vc.title, risk: lang() === 'en' ? vc.riskLabel.toLowerCase() : vc.riskLabel }), vc.sub, '', tr('summary.why', 'Why:'), ...plainReasons(c).map(r => `- ${r.quote ? `${q(r.quote)} ` : ''}${r.text}`), '', tr('summary.do', 'What to do:'), ...plainActions(c, v).map(a => `- ${a.text}`), '', url ? tr('summary.footUrl', 'Checked with Scam Bunker, a free and private checker: {url}', { url }) : tr('summary.foot', 'Checked with Scam Bunker, a free and private checker') + '.'].join('\n');
  }

  const api = { VERDICTS, TONE_WORD, SCHEME, WHY, PLAIN, WEIGHT_WORD, slug, tr, add, withLang, hasLang, lang, plainFor, riskWord, riskLabel, weightWord, toneWord, plainLinkFlag, verdictCopy, plainReasons, plainActions, selfChecks, plainHidden, summaryText, short };
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.ScamBunkerPlain = api;
})(typeof window !== 'undefined' ? window : globalThis);
