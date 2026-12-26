// Scam Bunker — where to report, by country, platform and payment rail (docs/COMPETITORS.md section 4, items 3 and 6).
// One source for both modes: Investigator mode (public/corroborate.js, Tools → Corroborate → Where to report) and Simple
// mode (public/report-local.js, "What to do now" and "Already paid or shared a code?") read this file.
// Every route carries `checked`: the date its URL and phone number were last confirmed on the organisation's own site.
// test/report-routes.test.js fails when any date is older than 12 months, so stale routes get re-checked.
// Pure functions only (no DOM); works in the browser, in node tests and in static mode.
(function () {
  'use strict';
  const root = typeof window !== 'undefined' ? window : globalThis;

  const ROUTES = {
    countries: {
      BD: { name: 'Bangladesh', emergency: '999', emergencyChecked: '2026-12-01', routes: [
        { key: 'cid', name: 'CID Cyber Police Centre (Bangladesh Police)', url: 'https://www.cid.gov.bd/public/cpc', phone: '01320010148', email: 'cyber@police.gov.bd', what: 'Online fraud, hacking, impersonation and other cyber crime, nationwide.', checked: '2026-11-26' },
        { key: 'pcsw', name: 'Police Cyber Support for Women (PCSW)', url: 'https://www.police.gov.bd/en/police_cyber_support_for_women', phone: '01320000888', email: 'cybersupport.women@police.gov.bd', what: 'Harassment, sextortion and abuse of women online.', checked: '2026-12-01' },
        { key: 'dmp', name: 'DMP Cyber Crime Investigation (CTTC)', url: 'https://dmp.gov.bd/', email: 'cyberhelp@dmp.gov.bd', what: 'Cyber crime in the Dhaka Metropolitan area.', checked: '2026-12-01' },
        { key: 'btrc', name: 'BTRC Complain Box', url: 'https://crm.btrc.gov.bd/', what: 'Fraud calls/SMS and complaints against mobile operators or ISPs (SIM misuse, unresolved operator complaints).', checked: '2026-12-01' },
        { key: 'bkash', name: 'bKash fraud helpline', url: 'https://www.bkash.com/en/customer-service/avoid-fraud', phone: '16247', what: 'Report a fraudulent bKash transaction or number immediately (24/7). Never share your PIN or OTP.', checked: '2026-12-01' },
        { key: 'cipc', name: 'Bangladesh Bank CIPC', url: 'https://www.bb.org.bd/en/index.php/services/cipc_procedure', phone: '16236', email: 'bb.cipc@bb.org.bd', what: 'Escalate a complaint against a bank or mobile financial service after the provider has not resolved it.', checked: '2026-12-01' },
        { key: 'cirt', name: 'BGD e-GOV CIRT', url: 'https://www.cirt.gov.bd/', what: 'National CERT: phishing sites, malware and security incidents.', checked: '2026-12-01' },
      ] },
      US: { name: 'United States', emergency: '911', emergencyChecked: '2026-12-01', routes: [
        { key: 'ic3', name: 'FBI Internet Crime Complaint Center (IC3)', url: 'https://www.ic3.gov/', what: 'Online fraud and crypto investment scams, especially with losses.', checked: '2026-12-01' },
        { key: 'ftc', name: 'FTC ReportFraud', url: 'https://reportfraud.ftc.gov/', what: 'Scams, impersonation, bad business practices.', checked: '2026-12-01' },
      ] },
      GB: { name: 'United Kingdom', emergency: '999', emergencyChecked: '2026-12-01', routes: [
        { key: 'reportfraud', name: 'Report Fraud (England, Wales, Northern Ireland)', url: 'https://www.reportfraud.police.uk/', phone: '0300 123 2040', what: 'Fraud and cyber crime. Replaced Action Fraud in December 2025. In Scotland call Police Scotland on 101.', checked: '2026-12-01' },
        { key: '7726', name: 'Forward scam texts to 7726', url: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-text-message', phone: '7726', what: 'Forward a scam text free to 7726 so your mobile provider can block the sender.', checked: '2026-12-01' },
        { key: 'ncsc', name: 'NCSC: report a scam email or website', url: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-email', email: 'report@phishing.gov.uk', what: 'Forward phishing email to the Suspicious Email Reporting Service; report scam websites.', checked: '2026-12-01' },
      ] },
      CA: { name: 'Canada', emergency: '911', emergencyChecked: '2026-12-01', routes: [
        { key: 'cafc', name: 'Canadian Anti-Fraud Centre', url: 'https://antifraudcentre-centreantifraude.ca/', what: 'Fraud and scams, including crypto and romance scams.', checked: '2026-12-01' },
      ] },
      AU: { name: 'Australia', emergency: '000', emergencyChecked: '2026-12-01', routes: [
        { key: 'scamwatch', name: 'Scamwatch (ACCC)', url: 'https://www.scamwatch.gov.au/report-a-scam', what: 'Report a scam to help warn others.', checked: '2026-12-01' },
        { key: 'reportcyber', name: 'ReportCyber (ASD)', url: 'https://www.cyber.gov.au/report-and-recover/report', what: 'Cyber crime with losses or identity theft; referred to police.', checked: '2026-12-01' },
      ] },
      IN: { name: 'India', emergency: '112', emergencyChecked: '2026-12-01', routes: [
        { key: 'cybercrime', name: 'National Cyber Crime Reporting Portal', url: 'https://cybercrime.gov.in/', what: 'Financial fraud and other cyber crime.', checked: '2026-12-01' },
      ] },
    },
    // Mobile-money providers: the helpline matters wherever the victim is, so these are picked by the provider named in
    // the message, not by country. A number appears only after it was confirmed on the provider's own site.
    providers: [
      { key: 'bkash', match: /\bb[ie]?kash\b|বিকাশ/i, name: 'bKash', url: 'https://www.bkash.com/en/customer-service/avoid-fraud', phone: '16247', checked: '2026-12-01' },
      { key: 'nagad', match: /\bnagad\b|নগদ/i, name: 'Nagad', url: 'https://www.nagad.com.bd/en/', phone: null, checked: '2026-12-01' },
      { key: 'rocket', match: /\brocket\b(?![ \t-]*(?:token|coin|pool|swap|chain|lab|league))|রকেট/i, name: 'Rocket (Dutch-Bangla Bank)', url: 'https://www.dutchbanglabank.com/rocket/rocket.html', phone: '16216', checked: '2026-12-01' },
    ],
    platforms: [
      { key: 'meta', match: /facebook|instagram|messenger|threads|\bmeta\b/i, name: 'Facebook / Instagram (Meta)', url: 'https://www.meta.com/safety/scam-protection-center/safety-tips/how-to-report-on-meta/', what: 'Use “Report” on the post, profile or message; this page lists every route.', checked: '2026-12-01' },
      { key: 'whatsapp', match: /whatsapp/i, name: 'WhatsApp', url: 'https://faq.whatsapp.com/1142481766359885', what: 'Chat → contact or group info → Report. WhatsApp receives the last five messages.', checked: '2026-12-01' },
      { key: 'telegram', match: /telegram/i, name: 'Telegram', url: 'https://telegram.org/faq_spam', what: 'Report the account or channel in the app; see the Spam FAQ.', checked: '2026-12-01' },
      { key: 'linkedin', match: /linkedin/i, name: 'LinkedIn', url: 'https://www.linkedin.com/help/linkedin/answer/a1338436', what: 'Report fake profiles and fake recruiters from the profile’s “More” menu.', checked: '2026-12-01' },
      { key: 'tiktok', match: /tiktok/i, name: 'TikTok', url: 'https://support.tiktok.com/en/safety-hc/report-a-problem', what: 'Long-press or Share → Report on the video, account or comment.', checked: '2026-12-01' },
      { key: 'youtube', match: /youtube/i, name: 'YouTube', url: 'https://support.google.com/youtube/answer/2802027', what: 'Report the video, channel, comment or ad.', checked: '2026-12-01' },
      { key: 'reddit', match: /reddit/i, name: 'Reddit', url: 'https://support.reddithelp.com/hc/en-us/articles/360058309512', what: 'Report the post, comment or account.', checked: '2026-12-01' },
      { key: 'x', match: /\bx\b|twitter/i, name: 'X / Twitter', url: null, what: 'Use “Report post” or “Report account” from the ⋯ menu in the app (no public form verified).', checked: '2026-12-01' },
    ],
    web: [
      { key: 'google', name: 'Google Safe Browsing: report phishing', url: 'https://safebrowsing.google.com/safebrowsing/report_phish/', what: 'Gets a phishing URL blocked in Chrome, Firefox and Safari.', checked: '2026-12-01' },
      { key: 'microsoft', name: 'Microsoft: report an unsafe site', url: 'https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site', what: 'Blocks the URL in Edge / SmartScreen.', checked: '2026-12-01' },
      { key: 'netcraft', name: 'Netcraft', url: 'https://report.netcraft.com/report', what: 'Phishing and fraud sites; Netcraft notifies hosts and registrars.', checked: '2026-12-01' },
      { key: 'apwg', name: 'APWG', url: 'https://apwg.org/reportphishing/', what: 'Forward phishing emails to the Anti-Phishing Working Group.', checked: '2026-12-01' },
      { key: 'chainabuse', name: 'Chainabuse', url: 'https://www.chainabuse.com/', what: 'Crypto scam addresses and sites (public, multi-chain).', checked: '2026-12-01' },
    ],
    // Only used when the country has no routes of its own.
    fallback: { key: 'econsumer', name: 'econsumer.gov', url: 'https://www.econsumer.gov/', what: 'Report a scam (many countries).', checked: '2026-12-01' },
  };

  // IANA time zone → country with routes. Anything else → null (the person picks, and econsumer.gov is the fallback).
  const TZ_COUNTRY = { 'Asia/Dhaka': 'BD', 'Asia/Dacca': 'BD', 'Europe/London': 'GB', 'Europe/Belfast': 'GB', 'Asia/Kolkata': 'IN', 'Asia/Calcutta': 'IN' };
  const US_TZ = /^(America\/(New_York|Chicago|Denver|Los_Angeles|Phoenix|Anchorage|Juneau|Sitka|Nome|Yakutat|Metlakatla|Adak|Boise|Detroit|Menominee|Indiana\/.+|Kentucky\/.+|North_Dakota\/.+)|Pacific\/Honolulu|US\/.+)$/;
  const CA_TZ = /^(America\/(Toronto|Vancouver|Edmonton|Winnipeg|Halifax|St_Johns|Regina|Moncton|Glace_Bay|Goose_Bay|Whitehorse|Dawson|Dawson_Creek|Fort_Nelson|Creston|Cambridge_Bay|Inuvik|Iqaluit|Rankin_Inlet|Resolute|Swift_Current|Atikokan|Blanc-Sablon|Nipigon|Thunder_Bay|Rainy_River|Yellowknife|Pangnirtung|Montreal)|Canada\/.+)$/;
  function countryFromTimeZone(tz) {
    tz = String(tz || '');
    if (TZ_COUNTRY[tz]) return TZ_COUNTRY[tz];
    if (US_TZ.test(tz)) return 'US';
    if (CA_TZ.test(tz)) return 'CA';
    if (/^Australia\//.test(tz)) return 'AU';
    return null;
  }
  const COUNTRY_KEY = 'scambunker.country';
  const NONE = 'other'; // "My country isn't listed"
  const valid = k => k === NONE || Object.prototype.hasOwnProperty.call(ROUTES.countries, k);
  // Saved choice first, then the device time zone. Storage may be blocked (private mode, file://), hence try/catch.
  function currentCountry(store, tz) {
    try { const s = store && store.getItem(COUNTRY_KEY); if (s && valid(s)) return s; } catch (e) { }
    if (tz === undefined) { try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { tz = ''; } }
    return countryFromTimeZone(tz) || NONE;
  }
  function saveCountry(store, k) { if (!valid(k)) return false; try { store && store.setItem(COUNTRY_KEY, k); return true; } catch (e) { return false; } }
  const countryName = k => (ROUTES.countries[k] ? ROUTES.countries[k].name : 'another country');
  const countryList = () => Object.entries(ROUTES.countries).map(([k, v]) => ({ key: k, name: v.name })).sort((a, b) => a.name.localeCompare(b.name));

  function routesFor(platform, country) {
    return {
      country: ROUTES.countries[country] || null,
      platforms: platform ? ROUTES.platforms.filter(p => p.match.test(platform)) : [],
      web: ROUTES.web,
    };
  }

  // ---------- Reading the case ----------
  // No \b: amounts are often glued to the coin ("50USDT") and "cryptocurrency" must count too. য় may be precomposed
  // (U+09DF) or য + nukta. bKash calls its transaction ID "Trx", so TRX has its own rule below.
  const CRYPTO = /crypto|bitcoin|usdt|tether|ethereum|binance|bybit|okx|trc-?20|erc-?20|bep-?20|seed phrase|wallet address|ক্রিপ্টো|বিটক(?:য়|য়)েন|ইউএসডিটি|(?:^|[^a-z])(?:btc|eth)(?![a-z])|\btron\b/i;
  // TRX right after an amount is the coin, unless a transaction ID follows ("Trx ID: #9AB12CD", "Trx - 9AB12CD", "Trx_9AB12CD")
  // or the amount is in taka ("Tk 500 Trx status"). A bKash ID is an upper-case code with a letter right before a digit,
  // checked case-sensitively, so "100USD", "Ref123456", "no risk" and "#1 offer" are not IDs.
  const TRX = /\d\s*:?\s*trx(?![a-z])/gi;
  const TRX_ID_AFTER = /^[\s:#.\-_*`]*(?:(?:[iI][dD]|[nN][oO])\.?[\s:#.\-_*`]*)?(?=[A-Z0-9]*[A-Z]\d)[A-Z0-9]{6,12}(?![A-Za-z0-9])/;
  // "Tk 500" before the amount, but not the "Tk" that closes an earlier amount ("500 Tk 100 TRX" is a coin amount).
  const TAKA_BEFORE = /(?<!\d[^\S\r\n\v\f\u0085\u2028\u2029]*)(?:\btk|৳|\bbdt|\btaka)\.?[^\S\r\n\v\f\u0085\u2028\u2029]*[\d,.]*$/i;
  function trxCoin(t) {
    for (const m of t.matchAll(TRX)) {
      if (TRX_ID_AFTER.test(t.slice(m.index + m[0].length, m.index + m[0].length + 40))) continue;
      if (!TAKA_BEFORE.test(t.slice(Math.max(0, m.index - 24), m.index + 1))) return true;
    }
    return false;
  }
  const caseText = c => [c && c.text, c && c.url].filter(Boolean).join('\n');
  const hitCats = c => ((c && c.heuristics && c.heuristics.hits) || []).map(x => x.category || '');
  function providersIn(c) { const t = caseText(c); return ROUTES.providers.filter(p => p.match.test(t)); }
  // The payment rail the message is about: what the victim would have used if they paid or shared something.
  function railOf(c) {
    if (!c) return null;
    const t = caseText(c), cats = hitCats(c).concat([(c.heuristics && c.heuristics.category) || '']);
    // Crypto anywhere in the text wins over a wallet name: crypto losses go to the exchange and the police, not bKash/Nagad.
    if (((c.heuristics && c.heuristics.entities && c.heuristics.entities.wallets) || []).length || CRYPTO.test(t) || trxCoin(t)) return 'crypto';
    if (cats.some(x => /Mobile-money/.test(x)) || providersIn(c).length) return 'mobile-money';
    if (/gift ?cards?|steam card|itunes card|google play card/i.test(t)) return 'gift-card';
    if (/\b(card|bank|account number|iban|sort code|wire|transfer|paypal)\b/i.test(t) || cats.some(x => /Phishing/.test(x))) return 'bank';
    return null;
  }
  const isText = c => !c || !c.platform || /SMS|text/i.test(c.platform);

  // ---------- Simple-mode "What to do now" (addActions items; never labelled "Open") ----------
  function phoneOf(r) { return r.phone ? ` (${r.phone})` : ''; }
  function localActions(c, country) {
    const out = [], cats = hitCats(c).join(' '), provs = providersIn(c), rail = railOf(c), cn = ROUTES.countries[country];
    const add = (text, r, label, key, vars, first, labelKey) => out.push({ text, href: r && r.url, label: label || (r && r.name), labelKey, key, vars, local: true, first: !!first, route: r && r.key });
    if (rail === 'mobile-money') {
      const list = provs.length ? provs : ROUTES.providers;
      list.forEach(p => add(p.phone ? `If you sent money or shared your PIN or code, call the ${p.name} helpline on ${p.phone} now, or use the number inside the official ${p.name} app.` : `If you sent money or shared your PIN or code, call ${p.name} now on the helpline number shown inside the official ${p.name} app or website.`, p, `${p.name} official site`, p.phone ? 'routes.provider.call' : 'routes.provider.app', { name: p.name, phone: p.phone || '' }, true, 'routes.provider.label'));
    }
    if (rail === 'crypto') add('If you already sent crypto, report it to the police. If you sent it from an exchange, also contact the exchange now through its official app and ask it to freeze the transfer.', null, null, 'routes.crypto.exchange', undefined, true);
    if (!cn) return out;
    const R = key => cn.routes.find(r => r.key === key);
    if (country === 'BD') {
      const cid = R('cid'); add('Report it to the CID Cyber Police Centre, part of Bangladesh Police.', cid, 'CID Cyber Police Centre', 'routes.bd.cid', undefined, false, 'routes.bd.cid.label');
      if (/Extortion/.test(cats)) { const p = R('pcsw'); add(`Threats to share private photos can also be reported to Police Cyber Support for Women${phoneOf(p)}.`, p, 'Police Cyber Support for Women', 'routes.bd.pcsw', { phone: p.phone }, false, 'routes.bd.pcsw.label'); }
      const b = R('btrc'); add('Report scam calls and text messages to BTRC, the telecoms regulator.', b, 'BTRC complaint form', 'routes.bd.btrc', undefined, false, 'routes.bd.btrc.label');
    } else if (country === 'GB') {
      const rf = R('reportfraud'); add(`Report it to Report Fraud on ${rf.phone}, or online. In Scotland, call Police Scotland on 101 instead.`, rf, 'Report Fraud', 'routes.gb.reportfraud', { phone: rf.phone });
      if (isText(c)) add('If it came as a text message, take a screenshot, then forward it free to 7726. Keep the original for your bank or the police.', R('7726'), 'How 7726 works (NCSC)', 'routes.gb.7726');
      if (/Email/i.test(c && c.platform || '')) add('Forward scam emails to report@phishing.gov.uk.', R('ncsc'), 'Report a scam email (NCSC)', 'routes.gb.email');
    } else {
      cn.routes.slice(0, 2).forEach(r => add(`Report it to ${r.name}.`, r, r.name, 'routes.report', { name: r.name }));
    }
    return out;
  }

  // ---------- "Already paid or shared a code?" (Simple mode panel; plain, shame-free, works offline) ----------
  const RAILS = ['mobile-money', 'bank', 'crypto', 'gift-card', 'code'];
  const defaultRail = (c, country) => railOf(c) || (country === 'BD' ? 'mobile-money' : 'bank');
  function paidSteps(country, rail, c) {
    rail = RAILS.includes(rail) ? rail : defaultRail(c, country);
    const cn = ROUTES.countries[country], provs = providersIn(c), link = r => (r && r.url ? [{ href: r.url, label: r.label || r.name }] : []);
    const steps = [];
    steps.push({ key: 'paid.stop', text: 'Stop sending money and stop replying. Don’t pay any “fee” to unlock, release or return your money.' });
    if (rail === 'mobile-money') {
      const list = country === 'BD' || provs.length ? (provs.length ? provs.concat(ROUTES.providers.filter(p => !provs.includes(p))) : ROUTES.providers) : [];
      if (list.length) steps.push({ key: 'paid.call.mfs', text: 'Call your mobile-money provider now. Ask them to block the payment and secure your account, and change your PIN: ' + list.map(p => p.phone ? `${p.name} ${p.phone}` : `${p.name}: the helpline in the ${p.name} app`).join('; ') + '.', providers: list.map(p => ({ name: p.name, phone: p.phone })), links: list.map(p => ({ href: p.url, label: `${p.name} official site`, labelKey: 'routes.provider.label', vars: { name: p.name } })), phones: list.map(p => p.phone).filter(Boolean) });
      else steps.push({ key: 'paid.call.mfs.any', text: 'Call your mobile-money provider now on the helpline shown in its official app. Ask them to block the payment and secure your account, and change your PIN.' });
    } else if (rail === 'bank') steps.push({ key: 'paid.call.bank', text: 'Call your bank now, using the number in its official app or on its website. Ask it to stop or reverse the payment and block your card.' });
    else if (rail === 'crypto') steps.push({ key: 'paid.call.crypto', text: 'If you sent crypto from an exchange, contact the exchange now through its official app and ask it to freeze the transfer. Crypto is hard to reverse, so act quickly.' });
    else if (rail === 'gift-card') steps.push({ key: 'paid.call.gift', text: 'Contact the company that sold the gift card now, using the number on its official website, and ask it to freeze the card. Keep the card and the receipt.' });
    else steps.push({ key: 'paid.call.code', text: 'Change the password or PIN now in the official app, sign out other devices and turn on two-step verification. A one-time code can’t be changed, so do the same in the app or account it was for; if you are locked out, use its official account-recovery page. If it was for a bank or mobile-money account, call that provider now so they can lock it.' });
    steps.push({ key: rail === 'mobile-money' ? 'paid.evidence.mfs' : 'paid.evidence', text: rail === 'mobile-money' ? 'Save the evidence: screenshots of the messages, the transaction ID (TrxID), the number you sent money to, the date and the amount.' : 'Save the evidence: screenshots of the messages, transaction IDs, the numbers or accounts you paid, the date and the amount.' });
    if (country === 'BD') {
      const cid = cn.routes.find(r => r.key === 'cid');
      steps.push({ key: 'paid.report.bd', vars: { emergency: cn.emergency }, text: 'Report it to the CID Cyber Police Centre (Bangladesh Police). If you are in danger or being threatened, call 999.', links: link({ url: cid.url, label: 'CID Cyber Police Centre' }).map(l => ({ ...l, labelKey: 'routes.bd.cid.label' })), phones: [cn.emergency] });
    } else if (cn) {
      const rs = cn.routes.filter(r => r.key !== '7726' && r.key !== 'ncsc').slice(0, 2);
      const names = rs.map(r => { const n = r.name.replace(/\s*\(.*\)$/, ''); return r.phone ? `${n} (${r.phone})` : n; });
      steps.push({ key: country === 'GB' ? 'paid.report.gb' : 'paid.report', names, vars: { emergency: cn.emergency }, text: `Report it to ${names.join(' or ')}. ${country === 'GB' ? ' In Scotland, call Police Scotland on 101 instead.' : ''} If you are in danger, call ${cn.emergency}.`, links: rs.flatMap(link), phones: [cn.emergency] });
    } else steps.push({ key: 'paid.report.any', text: 'Report it to your local police, and to econsumer.gov, which shares reports with agencies in many countries. If you are in danger, call your emergency number.', links: link(ROUTES.fallback) });
    return { rail, steps, warningKey: 'paid.ui.warning', warning: 'Anyone who offers to get your money back for a fee is running a second scam.' };
  }

  const api = { ROUTES, TZ_COUNTRY, COUNTRY_KEY, NONE, countryFromTimeZone, currentCountry, saveCountry, countryName, countryList, routesFor, providersIn, railOf, localActions, RAILS, defaultRail, paidSteps };
  root.ScamBunkerReportRoutes = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
