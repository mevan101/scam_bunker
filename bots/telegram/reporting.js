// Official reporting routes per country, used only while public/scam.js has no `REPORTING` table of its own.
// Same shape and entries as the table proposed for scam.js in the rules-v3 work, so the bot switches to it unchanged.
// `links` are https only; `phones` are numbers shown as text.
'use strict';

const REPORTING = {
  US: { name: 'United States', links: [{ label: 'FTC: report fraud', url: 'https://reportfraud.ftc.gov/' }, { label: 'FBI IC3: report internet crime', url: 'https://www.ic3.gov/' }] },
  UK: { name: 'United Kingdom', links: [{ label: 'Report Fraud (formerly Action Fraud)', url: 'https://www.reportfraud.police.uk/' }, { label: 'NCSC: report a scam email, text or website', url: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-email' }], phones: [{ label: 'Report Fraud', number: '0300 123 2040' }, { label: 'Forward scam texts to', number: '7726' }] },
  IN: { name: 'India', links: [{ label: 'National Cyber Crime Reporting Portal', url: 'https://cybercrime.gov.in/' }, { label: 'Sanchar Saathi: report fraud calls and SMS', url: 'https://sancharsaathi.gov.in/' }], phones: [{ label: 'Cyber crime helpline', number: '1930' }] },
  BD: { name: 'Bangladesh', links: [{ label: 'Police Cyber Support for Women (Facebook)', url: 'https://www.facebook.com/PCSW.PHQ' }, { label: 'BGD e-GOV CIRT: report a cyber incident', url: 'https://www.cirt.gov.bd/' }], phones: [{ label: 'National emergency service', number: '999' }, { label: 'bKash helpline (bKash fraud)', number: '16247' }] },
  EU: { name: 'European Union', links: [{ label: 'Europol: find your country\'s cybercrime reporting site', url: 'https://www.europol.europa.eu/report-a-crime/report-cybercrime-online' }] },
};

// Telegram gives a language tag such as "bn", "en" or "pt-br". A region in it, then the operator's default,
// then the language, decide the country. Nothing about the user is stored.
const EU = new Set('AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE'.split(' '));
function regionCountry(region) {
  const r = String(region || '').toUpperCase();
  if (r === 'GB') return 'UK';
  if (EU.has(r)) return 'EU';
  return ['US', 'UK', 'IN', 'BD'].includes(r) ? r : null;
}
function countryFor(languageCode, fallback, table = REPORTING) {
  const [lang, region] = String(languageCode || '').toLowerCase().split(/[-_]/);
  const pick = c => (c && table[c] ? c : null);
  return pick(regionCountry(region)) || pick(String(fallback || '').toUpperCase() === 'GB' ? 'UK' : String(fallback || '').toUpperCase())
    || pick(lang === 'bn' ? 'BD' : lang === 'hi' ? 'IN' : null);
}

module.exports = { REPORTING, countryFor };
