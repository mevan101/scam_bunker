// Bot-only copy (the frame around a result), in English and Bangla. The verdict, reasons and actions themselves come
// from the web app's shared wording, public/shared/plain-words.js (translated from public/locales/*.json).
'use strict';

const en = {
  privacy: [
    'Scam Bunker checker',
    '',
    'Forward me a suspicious message, or paste its text or link. I reply with a plain answer, the main reasons and what to do now.',
    '',
    'Privacy: I check your message in memory with Scam Bunker\'s free, open-source rules and then forget it. Nothing is saved and nothing is sent to anyone else. Telegram and the computer running this bot can see what you send, so never send your PIN, OTP, passwords or card numbers.',
    '',
    'A real Scam Bunker checker never asks you for codes, money or personal details. It judges messages and links, not people.',
    '',
    'Screenshots, photos and videos: open the app, which checks them on your phone without uploading them: {url}',
  ].join('\n'),
  help: [
    'How to use me',
    '• Forward a suspicious message here, or paste its text or link.',
    '• In a group: reply to a message with /check, or mention me in a reply.',
    '• /report shows where to report a scam. Add a country code for another country: /report BD (choices: {countries}).',
    '• /privacy shows what happens to your messages.',
    '',
    'For screenshots, photos and videos, use the app: {url}',
  ].join('\n'),
  risk: 'Scam risk: {word}',
  why: 'Why we think so',
  todo: 'What to do now',
  reportIn: 'Report it in {country}',
  reportAny: 'Report it',
  reportPick: 'For another country, send /report with its code: {countries}.',
  reportGeneric: 'Report a scam (econsumer.gov, many countries)',
  call: 'call',
  app: 'For screenshots, photos or a deeper check, open Scam Bunker. It checks them on your phone: {url}',
  footer: 'Checked with Scam Bunker\'s open rules. Nothing was saved.',
  media: 'I can only check text and links here, so I did not open this file. For a screenshot, photo or video, open Scam Bunker. It checks it on your phone and uploads nothing: {url}\n\nIf the file came with a message, forward or paste the text.',
  empty: 'Send me the text or link you want to check, or forward the message.',
  slowDown: 'You have sent a lot of messages in a short time. Please wait a minute, then try again.',
  long: 'That was long, so I checked the first {n} characters.',
  country: { BD: 'Bangladesh', IN: 'India', UK: 'the United Kingdom', US: 'the United States', EU: 'the European Union' },
};

const bn = {
  privacy: [
    'Scam Bunker যাচাইকারী',
    '',
    'সন্দেহজনক কোনো মেসেজ আমাকে ফরোয়ার্ড করুন, অথবা লেখা বা লিংকটা পেস্ট করুন। আমি সহজ ভাষায় উত্তর দেব, মূল কারণগুলো বলব, আর এখন কী করবেন তা জানাব।',
    '',
    'গোপনীয়তা: আপনার মেসেজ Scam Bunker-এর ফ্রি, ওপেন-সোর্স নিয়ম দিয়ে শুধু মেমোরিতে যাচাই হয়, তারপর মুছে যায়। কিছুই সংরক্ষণ করা হয় না, কাউকে পাঠানোও হয় না। তবে আপনি যা পাঠান তা টেলিগ্রাম আর যে কম্পিউটারে এই বট চলছে সেটি দেখতে পারে, তাই কখনো আপনার পিন, ওটিপি, পাসওয়ার্ড বা কার্ড নম্বর পাঠাবেন না।',
    '',
    'আসল Scam Bunker যাচাইকারী কখনো আপনার কাছে কোড, টাকা বা ব্যক্তিগত তথ্য চায় না। এটি মেসেজ আর লিংক যাচাই করে, মানুষকে বিচার করে না।',
    '',
    'স্ক্রিনশট, ছবি আর ভিডিওর জন্য অ্যাপটা খুলুন। সেটা আপলোড না করে আপনার ফোনেই যাচাই করে: {url}',
  ].join('\n'),
  help: [
    'কীভাবে ব্যবহার করবেন',
    '• সন্দেহজনক মেসেজ এখানে ফরোয়ার্ড করুন, অথবা লেখা বা লিংকটা পেস্ট করুন।',
    '• গ্রুপে: কোনো মেসেজের রিপ্লাইয়ে /check লিখুন, অথবা রিপ্লাইয়ে আমাকে মেনশন করুন।',
    '• /report লিখলে প্রতারণা কোথায় জানাবেন তা দেখাবে। অন্য দেশের জন্য দেশের কোড দিন: /report BD (বিকল্প: {countries})।',
    '• /privacy লিখলে দেখাবে আপনার মেসেজের কী হয়।',
    '',
    'স্ক্রিনশট, ছবি আর ভিডিওর জন্য অ্যাপটা ব্যবহার করুন: {url}',
  ].join('\n'),
  risk: 'প্রতারণার ঝুঁকি: {word}',
  why: 'কেন এমন মনে হচ্ছে',
  todo: 'এখন কী করবেন',
  reportIn: '{country}-এ কোথায় জানাবেন',
  reportAny: 'কোথায় জানাবেন',
  reportPick: 'অন্য দেশের জন্য দেশের কোডসহ /report পাঠান: {countries}।',
  reportGeneric: 'প্রতারণার অভিযোগ করুন (econsumer.gov, অনেক দেশের জন্য)',
  call: 'কল করুন',
  app: 'স্ক্রিনশট, ছবি বা আরও বিস্তারিত যাচাইয়ের জন্য Scam Bunker খুলুন। এটি আপনার ফোনেই যাচাই করে: {url}',
  footer: 'Scam Bunker-এর ওপেন নিয়মে যাচাই করা হয়েছে। কিছুই সংরক্ষণ করা হয়নি।',
  media: 'আমি এখানে শুধু লেখা আর লিংক যাচাই করতে পারি, তাই ফাইলটা খুলিনি। স্ক্রিনশট, ছবি বা ভিডিওর জন্য Scam Bunker খুলুন। এটি আপনার ফোনেই যাচাই করে, কিছুই আপলোড করে না: {url}\n\nফাইলের সাথে কোনো মেসেজ থাকলে লেখাটা ফরোয়ার্ড বা পেস্ট করুন।',
  empty: 'যে লেখা বা লিংক যাচাই করতে চান সেটা পাঠান, অথবা মেসেজটা ফরোয়ার্ড করুন।',
  slowDown: 'অল্প সময়ে অনেক মেসেজ পাঠিয়েছেন। এক মিনিট অপেক্ষা করে আবার চেষ্টা করুন।',
  long: 'মেসেজটা লম্বা, তাই প্রথম {n} অক্ষর যাচাই করেছি।',
  country: { BD: 'বাংলাদেশ', IN: 'ভারত', UK: 'যুক্তরাজ্য', US: 'যুক্তরাষ্ট্র', EU: 'ইউরোপীয় ইউনিয়ন' },
  // Reporting-route labels (see reporting.js), by English label.
  route: {
    'Police Cyber Support for Women (Facebook)': 'পুলিশ সাইবার সাপোর্ট ফর উইমেন (ফেসবুক)',
    'BGD e-GOV CIRT: report a cyber incident': 'বিজিডি ই-গভ সার্ট: সাইবার ঘটনা জানান',
    'National emergency service': 'জাতীয় জরুরি সেবা',
    'bKash helpline (bKash fraud)': 'বিকাশ হেল্পলাইন (বিকাশ প্রতারণা)',
    'National Cyber Crime Reporting Portal': 'ন্যাশনাল সাইবার ক্রাইম রিপোর্টিং পোর্টাল',
    'Cyber crime helpline': 'সাইবার ক্রাইম হেল্পলাইন',
  },
};

const fill = (s, vars = {}) => String(s).replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
module.exports = { en, bn, fill };
