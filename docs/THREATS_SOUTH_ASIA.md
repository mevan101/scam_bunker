# Threats in Bangladesh and South Asia, 2025–2026

Prepared 30 November 2026 for Scam Bunker contributors. It lists the scams ordinary people in Bangladesh, India, Pakistan, Sri Lanka and Nepal are meeting now, how each one works, the words scammers use, and whether `public/scam.js` catches it. The appendix proposes 28 tested rule candidates. No code has been changed.

How to read this:
- Every scheme cites a primary source (official advisory, fact-checker investigation or news report) with its date. **[verify]** marks a fact taken from a secondary source or a page without a date; confirm it before you quote it in the product.
- Example wording is quoted from those sources. Phone numbers, account numbers, transaction IDs, victims' names and live scam URLs have been removed. Public figures whose faces were used in deepfakes are not named.
- "Rule today" is the result of running the current engine (`DeduceHeuristics.analyze`) on the invented test phrases in the appendix.

Related: [LANDSCAPE.md](LANDSCAPE.md) (projects, datasets, models), [BACKLOG.md](BACKLOG.md) (rule fixes), [CHANNELS.md](CHANNELS.md) (getting the checker into messaging apps).

---

## Contents

1. [Headline findings](#1-headline-findings)
2. [Bangladesh](#2-bangladesh)
3. [India](#3-india)
4. [Pakistan](#4-pakistan)
5. [Sri Lanka and Nepal](#5-sri-lanka-and-nepal)
6. [Global trends that reach South Asia](#6-global-trends-that-reach-south-asia)
7. [Coverage map: scheme to Scam Bunker rule](#7-coverage-map-scheme-to-scam-bunker-rule)
8. [Non-text signals worth adding](#8-non-text-signals-worth-adding)
9. [Where to report (for the "What to do now" checklist)](#9-where-to-report)
10. [Sources](#10-sources)
- [Appendix: Rule candidates](#appendix-rule-candidates)

---

## 1. Headline findings

1. **The rule engine misses most current South Asian scripts.** Of 84 invented phrases modelled on the 2025–2026 scams below, 81 score "No strong red flags" in today's engine, and only one reaches "Likely scam". The phrases are short single sentences, so real messages will sometimes add more signals, but the gap is real. The biggest misses are loans, government handouts, traffic fines, APK files, "digital arrest", exam-result fraud, betting and the "code sent by mistake" account takeover.
2. **Impersonating trusted institutions is the main pattern.** Scammers borrow the names of BRTA and DMP (traffic fines), the World Bank, IFAD and Bangladesh Bank (loans), the Prime Minister and ministries (Eid gifts), BRAC and banks (jobs), CBI, FIA and police (digital arrest), and BISP (welfare). A rule family that pairs *institution named* + *money or code asked by an unofficial channel* would cover much of it.
3. **The payment rail is mobile money.** bKash, Nagad and Rocket in Bangladesh, UPI in India, JazzCash and Easypaisa in Pakistan, eSewa and Khalti in Nepal. Scams ask for a PIN or OTP, or for a "fee" sent to a personal wallet. Mule and agent SIMs are rented (CID arrests, 2025–2026).
4. **The entry channel is Facebook (pages and paid ads) and SMS. The conversation then moves to WhatsApp, IMO, Messenger or Telegram.** Dismislab found 26 loan-scam pages run from Cambodia buying Meta ads aimed at Bangladeshis (April 2026). Rumor Scanner traced fake BRTA fine texts to Philippine (+63), Moroccan (+212) and UK (+44) numbers (June 2026).
5. **Scam compounds in South-East Asia both target and enslave South Asians.** Bangladeshis are trafficked into Cambodian and Myanmar compounds with fake job offers. The same compounds run the loan ads and task scams that target Bangladesh.
6. **AI is now routine in the lures.** Google Veo-watermarked loan ads (Dismislab, April 2026), deepfake investment videos of well-known Bangladeshi business leaders (Rumor Scanner, April–September 2026), and an AI-generated photo of a former head of government in a loan ad. Detecting AI video is not a reliable verdict signal (PRODUCT.md), but the *text* of these ads is very regular and rules catch it well.

---

## 2. Bangladesh

### 2.1 Fake traffic-fine SMS (BRTA / DMP "AI camera" fines)

- **Source:** Rumor Scanner Investigation Unit, 2 June 2026. DMP public notice of 3 May 2026 and DMP warning of 24 May 2026; BRTA Facebook warning (both quoted there).
- **How it works:**
  1. After DMP began AI-camera traffic enforcement (pilot from 7 May 2026), people received SMS from foreign numbers claiming to be from BRTA. Rumor Scanner found 78 Facebook posts between 7 and 31 May reporting 29 sender numbers (21 Philippine +63, 7 Moroccan +212, 1 UK +44) and 25 payment sites.
  2. The text gives a fake case number, an offence (speeding in a school zone, for example) and a same-day deadline, with a link.
  3. The lookalike site copies BRTA's design, shows a Tk 3,000 fine with "50% off if paid within three days", then asks for card name, number, expiry and CVV.
  4. One victim paid a "Tk 1,500 fine" and Tk 11,000 left his bank account to an unknown bKash wallet.
- **Wording (translated from Bangla):** "You have been detected speeding by the intelligent video surveillance system. Your vehicle was speeding in a school zone." Bangla: «ইন্টেলিজেন্ট ভিডিও নজরদারি ব্যবস্থার মাধ্যমে আপনাকে দ্রুতগতিতে গাড়ি চালানোর জন্য শনাক্ত করা হয়েছে।»
- **Domains:** BRTA's real site is `bsp.brta.gov.bd`. The fakes used `brta` misspellings (brtas, brtai, brtn, brtcar) plus `gov`, `fee`, `pay`, `bd`, `car`, mostly on cheap top-level domains (.sbs, .cfd, .top, .icu, .online, .cc, .vu), registered the month before, with the owner hidden.
- **Official facts for "What to do":** DMP sends camera-case notices by registered post, and fines are settled at DMP. DMP "will never ask for your PIN, password or OTP".
- **Channels:** SMS (international senders), web. **Rails:** card details, then bKash.
- **Rule today:** not caught (0–5). `toll-smishing` is US/EU-worded. **Candidates:** R2 `traffic-fine-sms`, R27 `gov-brand-nongov-link`, R28 `abuse-tld-brand-host`. Also a phone signal: a "government" SMS from a non-Bangladeshi number (section 8).

### 2.2 Fake government handouts ("PM's Eid gift Tk 2,500")

- **Source:** Rumor Scanner, 19 March 2026.
- **How it works:** Facebook pages post a fake "notification" from the Ministry of Disaster Management and Relief, with an invented memo number, fake SMS screenshots and AI-generated video of the Prime Minister. They claim every needy family gets Tk 2,500 for Eid. The comments carry links to "Eid Gift and Allowance Portal 2026" sites (on `.online` and `.xyz` domains) that lead nowhere, and ask people to post their bKash or Nagad number. Some posts link to gambling sites. The ministry website has no such notice.
- **Wording (Bangla, from the fake notice):** «মাননীয় প্রধানমন্ত্রীর পক্ষ থেকে বিশেষ ঈদ উপহার হিসেবে নগদ অর্থ প্রদানের সিদ্ধান্ত গ্রহণ করা হয়েছে… প্রতিটি যোগ্য পরিবারকে… ২৫০০ টাকা উপহার প্রদান করা হবে।» Repeated caption: «ঈদ উপলক্ষে সরকার প্রতি পরিবারকে ২৫০০ টাকা করে দিচ্ছে।»
- **Channels:** Facebook, YouTube, Instagram, Threads, TikTok. **Rails:** harvests MFS numbers (for later vishing), gambling referral.
- **Same pattern elsewhere:** bKash lists "fake calls or messages of donations, allowances, stipends" as a main fraud type ([bKash, undated, read 2026-11-30]).
- **Rule today:** not caught (0). **Candidate:** R1 `bn-gov-handout`.

### 2.3 Fake loan ads in the name of the World Bank, IFAD and Bangladesh Bank

- **Source:** Dismislab, 29 April 2026. World Bank Dhaka statements of 27 January 2025 and 23 February 2026; IFAD Bangladesh notice. Khmer Times on the arrest of six Bangladeshis at a Phnom Penh loan-scam centre (March 2026, cited by Dismislab). Bangladesh Bank FCRPD Circular Letter 14/2026, 29 June 2026 (via the amarcircular.com mirror) [verify on bb.org.bd].
- **How it works:**
  1. Sponsored Facebook, Instagram and Messenger ads, many made with Google Veo (watermark visible), offer loans of Tk 50,000 to 2–3 million at "2.4% interest", for business, farming, migrant workers, women and students. Some use a real 2022 TV news clip re-edited to say "World Bank".
  2. Dismislab found at least 37 ads on 26 pages; 23 pages are run from Cambodia and 3 jointly from Cambodia and Bangladesh. Pages rename themselves often.
  3. Clicking leads to Messenger, then to WhatsApp or IMO. A Bangla-speaking "officer" asks for NID photos, an electricity bill and a nominee's NID.
  4. Then comes a **"savings" deposit of Tk 6,000 (negotiable to Tk 5,000) by bKash** "so the loan is released the same day". Calls and voice notes follow.
- **Wording (translated ad):** "Assalamu alaikum. Welcome to the World Bank. Our bank is offering online loans ranging from BDT 50,000 to 2 million for one to five years, at just 2.4 percent interest. Please text us…"
- **Official facts:** "The World Bank does not provide loans directly to individuals." IFAD "under no circumstances provides loans to individuals". Bangladesh Bank's 2026 circular tells finance companies to warn customers about "collateral-free online loans or investments from unlicensed apps on social media, including those using the names of Bangladesh Bank, the World Bank, the IMF or the Asian Development Bank".
- **Channels:** Meta ads → Messenger → WhatsApp / IMO / calls. **Rails:** bKash "savings", plus identity theft (NID and nominee data).
- **Rule today:** not caught (0–9). **Candidates:** R3 `loan-advance-fee`, R4 `intl-lender-loan`, R25 `instant-loan-nodocs`. Suggest a new scheme category, **Loan scam**.

### 2.4 Fake job offers: "you have been selected" followed by fees

- **Source:** Rumor Scanner, 9 October 2026 (BRAC school). Fake circulars for City Bank (15 July 2026), Sukhi Poribar health centres (17 June 2026) and Bidyanondo's school (6 May 2026), all Rumor Scanner.
- **How it works (BRAC case):** The applicant submits NID, parents' names and certificates on a cloned site (on a `brac…`-like domain and on netlify.app). An English SMS says they were "preliminarily selected based on CGPA" and must pay a Tk 350 registration fee. A caller asks them to save his number. An emailed appointment letter (with a "scan to verify" QR) follows, then police verification (Tk 1,500), a bank account, then a "laptop" with a Tk 7,300 "software fee", and finally the laptop is "stuck at customs". Payments went by Nagad and to a foreign crypto-card number.
- **Official facts:** BRAC: "BRAC never asks for money at any stage of recruitment." Real vacancies are only on careers.brac.net, BRAC's LinkedIn and BDJobs.
- **Wording:** «সিজিপিএর ভিত্তিতে… প্রাথমিকভাবে নির্বাচিত হয়েছেন… ৩৫০ টাকা রেজিস্ট্রেশন ফি দিতে হবে।» Fee names: «রেজিস্ট্রেশন ফি», «পুলিশ ভেরিফিকেশন», «সফটওয়্যার ফি», «চ্যারিটি ফান্ড পেয়েবল».
- **Rule today:** partly (`pay-to-start` 15, `bn-job-fee` when the Bangla words line up). **Candidate:** R5 `selected-then-fee`.

### 2.5 Task scams, "watch ads and earn", and income packages

- **Sources:** BSS, 5 December 2025 (CID Cyber Police Centre arrest); Dismislab, "See ads, get money" (fieldwork 6–18 May 2025); FTC consumer alert on task scams, 14 August 2025.
- **How it works (CID case):** A WhatsApp number posing as an Upwork representative offers part-time work. The victim does small tasks (YouTube subscriptions) and receives small bKash payments. They are added to a Telegram group of fake members who post big earnings. Then come larger "tasks" that need deposits; the victim lost more than Tk 1.1 crore through bKash and banks.
- **Dismislab:** 31 Facebook pages ran ads for 25 "daily income" websites that sell Tk 500 "income packages" for watching ads. The ads open with clips stolen from popular Bangladeshi tech YouTubers. Sites appear and disappear in cycles (only 7 of 25 still live after six weeks).
- **Wording:** "Watch ads, earn daily", «বিজ্ঞাপন দেখে আয়», «৫০০ টাকার প্যাকেজ», "negative balance", "prepaid task", "credit score too low to withdraw" (FTC).
- **Rule today:** partly (`bn-easy-income` 14, `task-jargon` for English "product boosting"). **Candidates:** R9 `ads-for-money`, R10 `income-package-deposit`, R28 `telegram-task-prepaid`.

### 2.6 Online betting and casino apps paid through MFS agents

- **Sources:** The Business Standard, 4 October 2026 (CID); bKash fraud page.
- **How it works:** Social-media ads and referrals push betting apps (Aviator-style crash games, casino slots). Players deposit into MFS numbers held by local agents, who pass money to "super agents" for 0.4–2% commission and then abroad. Agents change numbers often. In 2026 the CID asked BFIU to suspend 734 MFS and 224 bank accounts and asked BTRC to block 763 gambling sites and apps. The Daily Star also reported CID arresting a Khulna agent who rented out an MFS agent SIM [verify date].
- **Why it matters to users:** It is illegal, people lose money to rigged games and vanishing agents, and fake Eid-gift and job posts link to these sites.
- **Rule today:** not caught. **Candidate:** R12 `betting-deposit-bonus`. Suggest a new category, **Gambling / betting**.

### 2.7 Mobile-money vishing: "I'm calling from bKash", wrong-send reversal, PIN and OTP

- **Source:** bKash "রুখবো প্রতারক, রাখবো টাকা নিরাপদ" page [undated; read 2026-11-30]. Helpline 16247.
- **Tactics bKash lists:** a fake call saying your account is blocked; fake donation or allowance messages; "account / information update"; hacked IMO, Messenger and WhatsApp accounts asking for money; false offers; advance payment for online shopping; illegal remittance (hundi); illegal online investment, forex, crypto and gambling.
- **Opening line quoted by bKash:** «বিকাশ থেকে আছি আপনার সাথে, কীভাবে সহযোগিতা করতে পারি?»
- **bKash rules for "What to do":** never tell or type your PIN or verification code while on a call; hang up on anyone who says money was sent to you by mistake or your account was closed after a complaint; verify a familiar person who suddenly asks for money on IMO, Messenger or WhatsApp.
- **Rule today:** good coverage (`bn-mfs-pin`, `bn-otp`, `bn-wrong-send`, `bn-mfs-office`, `bn-account-block`). Remaining gaps: "PIN to receive money" (R22 `pin-to-receive`) and the hacked-friend request (R14 `friend-urgent-mfs`, context weight only).

### 2.8 "Code sent to you by mistake": WhatsApp and IMO account takeover

- **Sources:** NCCIA (Pakistan) advisories page, "WhatsApp takeover: the 'I sent you a code by mistake' trick" [page marked as draft content]; bKash fraud page (hacked IMO/Messenger/WhatsApp).
- **How it works:** The scammer requests a WhatsApp or IMO registration for your number, then (often from a friend's already hijacked account) says a code came to you "by mistake". With the code they take over your account and ask your contacts for money.
- **Wording:** "I sent you a 6-digit code by mistake, please forward it." Banglish: "vai bhul kore apnar number e code gese, code ta bolen".
- **Rule today:** partly (`otp`, `bn-otp` 17). **Candidate:** R8 `otp-sent-by-mistake` (signature). Action to teach: turn on two-step verification.

### 2.9 Gift parcel from an online "friend", held at customs

- **Sources:** Bangla Tribune and Prothom Alo arrest reports; Ittefaq on a charge sheet against 13 people, including two foreign nationals; BBC Bangla on a Facebook-based ring [all **verify dates**; found by search on 2026-11-30, not re-read].
- **How it works:** A Facebook friendship with a "foreigner" (romance or friendship). The friend sends an expensive gift. A "customs" or "airport" caller says it is held and asks for duty, clearance or an anti-money-laundering fee to a bank or MFS account, then more fees.
- **Rule today:** not caught for Bangla and Banglish (`release-fee` is English-only). **Candidate:** R7 `customs-gift-fee`.

### 2.10 Exam fraud: question leaks and "result change"

- **Source:** Rumor Scanner, 11 and 15 August 2026.
- **How it works:** Around SSC and HSC, Facebook groups and Telegram channels (one renamed from "SSC Question Sell" to "Result Changing Management SSC 2026") offer to change results or raise GPA. They show fake screenshots, sometimes faked live in the browser's developer tools, and charge Tk 6,000–36,000, half in advance, then block the student.
- **Rule today:** not caught. **Candidate:** R6 `result-change-leak`.

### 2.11 Deepfake investment ads and fake news sites

- **Source:** Rumor Scanner, 26 April, 4 August, 19 August and 7 September 2026.
- **How it works:** Deepfake videos of well-known Bangladeshi business leaders and economists promote an "investment platform", sometimes on a cloned national newspaper site. The typical claim is "Invest Tk 30,000 and earn Tk 74,000 a day."
- **Rule today:** not caught in Bangla. **Candidate:** R11 `invest-daily-multiplier`. Media tools: provenance and reverse search (existing).

### 2.12 Fake discounts and advance payment on F-commerce

- **Sources:** Rumor Scanner, 7 May 2026 (ads offering 50% off in the name of a state-linked welfare trust's shops); bKash ("advance transaction on online shopping").
- **How it works:** A page uses a trusted brand's name and logo to sell goods at a deep discount, asks for the delivery charge or the full price first by bKash or Nagad, and never ships.
- **Rule today:** not caught. **Candidate:** R13 `advance-delivery-charge`. Also useful: page-age and brand lookalike checks (existing OSINT tools).

### 2.13 Fake medical fundraising with borrowed photos

- **Source:** Rumor Scanner, 20 May and 15 June 2026: an appeal for a "Bangladeshi child" used photos of children from Uzbekistan and India.
- **Fit:** This is an image problem, not a text problem. The existing reverse-image and provenance tools apply. Suggested reason text: "This photo appeared earlier in another country's news."

### 2.14 Trafficking into scam compounds through fake overseas jobs

- **Sources:** The Daily Star, "'Sold, traded, tortured'" (Cambodia's interior ministry: more than 3,300 Bangladeshis deported) [verify date]; Business & Human Rights Resource Centre on the Anirban survivors' network asking for the repatriation of 1,797 Bangladeshis; The Guardian, 20 August 2026; bdnews24 on three survivors from a Myanmar compound; TBS, CID arrest of traffickers (2026).
- **How it works:** Recruiters offer graphic-design, IT or "computer operator" jobs in Thailand, Cambodia or Malaysia with free visa and air tickets. Workers are moved across borders, their passports are taken, and they are forced to run scams, including the loan ads in 2.3.
- **Fit:** This is a "job offer" check. Suggested signals: job abroad + visa or ticket provided + no interview + Telegram/WhatsApp-only recruiter + destination in the compound belt (Myanmar border, Cambodia, Laos). It extends `bn-free-visa`; keep the weight low and give clear advice ("check with BMET / the embassy").

---

## 3. India

### 3.1 "Digital arrest" and authority impersonation

- **Sources:** I4C (Ministry of Home Affairs) advisory of 6 March 2025, which calls digital arrest an organised cyber-enabled economic crime (cited by a law-firm summary) [verify on mha.gov.in]. PIB, 10 December 2024: I4C blocked more than 1,700 Skype IDs and 59,000 WhatsApp accounts used for digital arrest; spoofed international calls showing Indian numbers are being blocked.
- **How it works:** A call or IVR message (courier, TRAI/DoT, customs, CBI, ED, NCB or police) says your Aadhaar, SIM or a parcel is linked to drugs or money laundering. You are moved to a Skype or WhatsApp video call with a fake police-station background and kept "under digital arrest" on camera for hours or days, told to tell no one, and made to transfer savings to a "verification" or "safe" account.
- **Wording:** "CBI se bol rahe hain… aapka naam illegal activities mein aaya hai", "parcel booked in your name contains illegal items", "you are required by CBI to join a video call".
- **Rule today:** not caught. **Candidates:** R15 `authority-threat`, R16 `digital-arrest-term` (signature), R17 `courier-contraband`. Suggest a new category, **Authority impersonation**. The same script now appears in Pakistan (NCCIA warns about fake officers calling on WhatsApp with government logos) and Bangladesh (fake police and "fake currency case" threats in bKash vishing).

### 3.2 Malicious APK files: wedding invitations, RTO challans, PM-Kisan, KYC

- **Sources:** CERT-In CICA-2026-3492, 17 March 2026 ("Sophisticated RTO/eChallan themed Android Malware Campaign"); CERT-In SpyMax campaign using wedding invitations, 25 June 2025 (via the420.in) [verify primary]; Tamil Nadu and Hyderabad cyber-crime police posts on PM-Kisan and challan APKs.
- **How it works (CERT-In):** "Your vehicle challan has been generated, download the receipt from the link below", with an APK ("RTO Challan.apk", "MParivahan.apk"). The dropper installs a hidden second app that asks for SMS, call and background permissions and a VPN, shows fake bank login screens, and forwards OTPs to the attacker.
- **Official facts:** verify challans only on `echallan.parivahan.gov.in`; never install APKs from WhatsApp, SMS or Telegram.
- **Rule today:** not caught. **Candidate:** R18 `apk-install` (signature). Also flag `.apk` attachments in the file intake.

### 3.3 KYC, electricity disconnection, reward points, "PIN to receive"

- **Sources:** CERT-In and bank awareness material [verify specific 2025–2026 advisories]. These are long-running SMS templates.
- **Rule today:** KYC is partly caught in English (`verify-details` and `account-threat` reach "Likely scam"); the rest are not caught. **Candidates:** R19 `kyc-expiry`, R20 `power-cut-tonight`, R21 `reward-points-expiry`, R22 `pin-to-receive`.

### 3.4 Fake stock-market "VIP groups" and IPO allotment

- **Sources:** FBI IC3 industry alert of 3 July 2025 ("Investment clubs accessed on social media and messaging applications"); PIB, 24 March 2026 (ED: proceeds of crime of ₹35,925 crore in cyber cases).
- **How it works:** Ads or "free stock class" posts lead to WhatsApp groups with a "professor" or "mentor", then to a fake trading app showing profits on "IPO allotments", "institutional accounts" or "block trades". Withdrawal needs a "tax" or "unlock fee".
- **Rule today:** partly (`guaranteed-returns`, `mentor`). **Candidate:** R24 `vip-stock-group`.

### 3.5 Scale and the official signals that help users

- PIB, 21 July 2026: from 2021 to 2025 the National Cyber Crime Reporting Portal received more than 6,589,201 financial-fraud complaints, reporting more than ₹55,050 crore; more than ₹11,158 crore was saved in more than 32.80 lakh complaints by 30 June 2026. Helpline **1930**, portal **cybercrime.gov.in**.
- **Bank domains:** RBI required all banks to move to the **`.bank.in`** domain by 31 October 2025 (RBI circular "Migration to '.bank.in' domain"). After that date, an Indian bank link that is not on `.bank.in` deserves a warning. This is a strong, cheap link rule.
- **Bank calls:** TRAI's direction of 19 November 2025 makes RBI-, SEBI- and PFRDA-regulated entities use **1600-series** numbers for service and transactional calls, with phased deadlines (IRDAI entities by 15 February 2026, per PIB, 16 December 2025). A "bank" calling from an ordinary 10-digit mobile number is a warning sign.

---

## 4. Pakistan

- **Agency:** cyber-crime enforcement moved from the FIA Cyber Crime Wing to the **National Cyber Crime Investigation Agency (NCCIA)**, helpline **1799**, `nccia.gov.pk`. Its advisories page lists OTP sharing, the "code by mistake" WhatsApp takeover, deepfake and AI voice-clone scams, and online blackmail. Some cards are marked "pending approval", so cite them carefully.
- **Fake BISP / Ehsaas payments:** BISP states on its own site that **8171 is the only official number, any message from another number is fraud, and there is no survey fee**. Scams say "your Rs 25,000 payment is approved, send a fee to release it", or link to fake "8171 CNIC check" websites. **Candidate:** R23 `bisp-welfare-fee`.
- **Fake officer calls:** NCCIA warns that criminals impersonate its officials on WhatsApp calls that show government logos (Facebook post) [verify date]. Covered by R15.
- **Scale:** media reports of NCCIA data say Rs 8.32 billion was stolen from more than 227,000 people over three years, and only Rs 2.86 billion recovered (SAMAA; Express Tribune, "Online fraud worth Rs3b reported") [verify the primary NCCIA figure].
- **Rails:** JazzCash, Easypaisa, bank transfers. Add these to the payment vocabulary used by the `ask` detector.

---

## 5. Sri Lanka and Nepal

- **Sri Lanka:** Sri Lanka CERT asks people **not** to report social-media or personal financial-scam incidents to its email address; these go to the police, via the CID cyber-crime unit [read 2026-11-30]. Sri Lanka Police have publicised nine common online scams (fake jobs, phishing links, romance, crypto) and warned about fake payment receipts sent over WhatsApp and Messenger to sellers [secondary posts; verify the police notice]. SriLankan Airlines warned about a fake mobile app [verify date].
- **Nepal:** the Nepal Police Cyber Bureau warned on 1 January 2025 about fraudulent online job ads and sponsored links (Kathmandu Post). Nepal Police launched a 24-hour integrated anti-scam centre that aims to act within 60 minutes by tracking transactions and blocking accounts and SIMs [secondary; verify date]. eSewa and the Cyber Bureau run festival-season OTP and MPIN warnings (Dashain). Common lures: bank, eSewa, Khalti, NTC or Ncell staff asking you to read back a code; loan apps; task scams.
- **Fit:** both countries' scams are already covered by the generic and proposed rules once **eSewa, Khalti, NTC and Ncell** join the brand and payment vocabularies. Nepali-language (Devanagari) and Sinhala/Tamil rule packs are a later step. The `i18n` pack already includes some Hindi.

---

## 6. Global trends that reach South Asia

| Trend | Evidence | What it means here |
|---|---|---|
| Losses keep rising, led by investment and crypto fraud | FBI IC3 2025 report (released 9 April 2026): nearly $21 billion in losses; about 453,000 cyber-enabled fraud complaints with $17.7 billion lost; investment fraud about 49% of scam losses; crypto complaints $11 billion; people over 60 lost $7.7 billion (+37%) | Pig-butchering and investment rules stay the highest-value rules |
| Crypto ATMs | IC3 PSA, 15 May 2026: 13,400 kiosk complaints, $388 million (+58%) | Mostly US; keep `crypto-kiosk`, low priority here |
| Scams are common everywhere | GASA and Feedzai, Global State of Scams 2025: 46,000 adults in 42 markets; about 7 in 10 met a scam in 12 months; 23% lost money; shopping scams hit 54% of victims, investment 48% | Shopping and marketplace rules matter as much as investment ones |
| Industrial scam compounds | WhatsApp removed 6.8 million accounts linked to scam centres in H1 2025 (BBC, August 2025); The Guardian, 20 August 2026: compounds emptied in Myanmar have filled again | Expect the same scripts in Bangla, Hindi and Urdu, sent at scale from rotating numbers |
| Scam ads on Meta | Dismislab (April 2026); Consumer Federation of America lawsuit against Meta (22 April 2026, cited by Dismislab) | Facebook ads are an entry point; the "Check it yourself" step should show how to read a page's transparency section (country, creation date, name changes) |
| AI-made lures | Veo-watermarked loan ads; deepfake investment videos | Text rules plus provenance; never call a video "AI" as the main reason |

---

## 7. Coverage map: scheme to Scam Bunker rule

"Today" is the engine's result on the invented phrases in the appendix (three per candidate).

| Scheme | Countries | Existing category | Today | Candidate(s) | New category? |
|---|---|---|---|---|---|
| Fake traffic fine SMS | BD, IN | Phishing (`toll-smishing`, US wording) | missed | R2, R27, R28 | no |
| Government handout / Eid gift | BD, PK | Giveaway / prize | missed | R1, R23 | no |
| Loan with advance fee; international lender impersonation | BD, IN, NP | none | missed | R3, R4, R25 | **Loan scam** |
| Job "selected" + fees | BD, IN | Job / recruitment | weak | R5 | no |
| Task / ads-for-money / income packages | all | Job / recruitment, Investment | weak | R9, R10, R28 | no |
| Online betting via MFS | BD, IN | none | missed | R12 | **Gambling / betting** |
| MFS vishing (PIN, OTP, wrong-send) | BD, NP, PK | Mobile-money fraud | good | R22 | no |
| "Code by mistake" takeover | all | Phishing | weak | R8 | no |
| Customs gift parcel | BD | Advance-fee (English only) | missed | R7 | no |
| Exam result change / question leak | BD | none | missed | R6 | Advance-fee (or **Exam fraud**) |
| Deepfake investment, "invest X earn Y daily" | BD, IN | Investment / crypto | missed in Bangla | R11, R24 | no |
| Advance payment, fake discount shop | BD | Marketplace | missed | R13 | no |
| Hacked friend asks for money | BD | Family-emergency impersonation | weak | R14 | no |
| Digital arrest / fake police / courier contraband | IN, PK, BD | none | missed | R15, R16, R17 | **Authority impersonation** |
| Malicious APK | IN, BD | none | missed | R18 | **Malware / APK** |
| KYC, power cut, reward points | IN | Phishing | partial | R19, R20, R21 | no |
| BISP fee | PK | Impersonation | missed | R23 | no |
| Fake medical fundraising photos | BD | Manipulation / misinformation | n/a (image) | provenance tools | no |
| Trafficking via fake jobs abroad | BD, NP, LK | Job / recruitment | weak | extend `bn-free-visa` | no |

---

## 8. Non-text signals worth adding

1. **Government SMS from a foreign number.** If the text names BRTA, DMP, police, BISP, a ministry or a bank and the pasted sender is not a local number or short code (for example +63, +212, +44 for a Bangladeshi "BRTA" text), add a strong reason. The phone intake already parses country codes.
2. **Official-domain mismatch.** The text names a government service and the link host is not under `gov.bd`, `gov.in`, `gov.pk`, `gov.lk` or `gov.np` (R27). Indian bank names with a link outside `.bank.in` (after 31 October 2025).
3. **Cheap top-level domain plus brand.** `bkash`, `nagad`, `brta`, `bisp`, `challan`, `esewa`, a bank name or `gov` on .sbs, .cfd, .top, .icu, .xyz, .click, .help, .one, .vu or .cc (R28). Combine with the existing RDAP "young domain" check: Rumor Scanner found the BRTA lookalikes were registered the month before.
4. **Indian bank calls not from the 1600 series** (phone intake, India only).
5. **`.apk` attachment** in the file intake: an automatic high-risk reason.
6. **Official short codes and helplines as allow-list hints**, never as proof: BISP 8171; bKash helpline 16247; India 1930; NCCIA 1799; Bangladesh Bank complaints 16236. Scammers spoof these too, so "a real number" must never lower the score below what the content says.

---

## 9. Where to report

For the "What to do now" checklist. Re-check each before shipping.

| Country | Where |
|---|---|
| Bangladesh | Police emergency **999**; CID Cyber Police Centre and Police Cyber Support for Women [verify current contact pages]; Bangladesh Bank complaints hotline **16236**; bKash **16247** (or your provider's helpline) |
| India | **1930** and `cybercrime.gov.in`; report SMS and calls through Sanchar Saathi "Chakshu" [verify] |
| Pakistan | NCCIA helpline **1799** and `nccia.gov.pk`; BISP complaints through 8171 |
| Sri Lanka | Sri Lanka Police / CID cyber-crime unit (not Sri Lanka CERT email, by CERT's own notice) |
| Nepal | Nepal Police Cyber Bureau; eSewa and Khalti support |
| Platforms | Facebook "Report ad / Report page"; WhatsApp "Report"; Telegram `@notoscam` [verify] |

---

## 10. Sources

Read on 2026-11-30 unless marked.

**Bangladesh**
- Rumor Scanner, «বিদেশি নাম্বার, নকল ওয়েবসাইট: ট্রাফিক জরিমানার ফাঁদে যেভাবে ফিশিংয়ের শিকার হচ্ছেন নাগরিকেরা», 2 June 2026. https://rumorscanner.com/rs-investigation-unit/traffic-ai-camera-scam-sms/207855
- Rumor Scanner, «২৫০০ টাকা ঈদ উপহার দাবিতে ভুয়া লিংকের মাধ্যমে প্রতারণা», 19 March 2026. https://rumorscanner.com/fact-file/pm-eid-gift-2025-scam/199750
- Rumor Scanner, «নকল সাইট, ভুয়া নিয়োগপত্র: ব্র্যাক স্কুলে চাকরির নামে প্রতারণার ফাঁদ», 9 October 2026. https://rumorscanner.com/rs-investigation-unit/brac-school-fake-job-scam/218999
- Rumor Scanner, «এসএসসির ফলাফল বদলের ফাঁদে ভুয়া স্ক্রিনশট থেকে এইচটিএমএলের কারসাজি», 15 August 2026. https://rumorscanner.com/rs-investigation-unit/ssc-result-change-scam/214993
- Rumor Scanner, scam category (প্রতারণা) listing: deepfake investment videos (26 April, 4 August, 19 August, 7 September 2026), fake job circulars (6 May, 17 June, 15 July 2026), fake 50% discount (7 May 2026), fake fundraising photos (20 May, 15 June 2026). https://rumorscanner.com/category/fact-check/scam
- Dismislab, "Fake World Bank loan ads lure Bangladeshi users on Meta platforms", 29 April 2026. https://en.dismislab.com/fake-world-bank-loan-ads/
- Dismislab, "'See ads, get money' scam drives traffic to fraudulent websites through Facebook ads", 2025 (fieldwork 6–18 May 2025). https://en.dismislab.com/see-ads-get-money-scam-drives-traffic-to-fraudulent-websites-through-facebook-ads/
- Bangladesh Bank, FCRPD Circular Letter No. 14/2026, 29 June 2026, via https://amarcircular.com/circular/fcrpd/14-2026-awareness-and-complaint-resolution-about-online-financial-fraud [verify on bb.org.bd]
- Dhaka Tribune, "BB warns against 22 unauthorized online payment platforms" [date verify]. https://www.dhakatribune.com/business/420801/bb-warns-against-22-unauthorized-online-payment
- bKash, "রুখবো প্রতারক, রাখবো টাকা নিরাপদ" [undated]. https://www.bkash.com/en/customer-service/avoid-fraud
- BSS, "CID nabs online fraud gang member", 5 December 2025. https://www.bssnews.net/others/339006
- The Business Standard, "Online gambling money laundered abroad in four stages", 4 October 2026. https://www.tbsnews.net/bangladesh/online-gambling-money-laundered-abroad-four-stages-masterminds-remain-large-1561746
- The Daily Star, "'Sold, traded, tortured': The ordeal of Bangladeshis trapped in Southeast Asia's scam networks" [date verify]. https://www.thedailystar.net/news/work-and-migration/news/sold-traded-tortured-the-ordeal-bangladeshis-trapped-southeast-asias-scam-networks-4336966
- Business & Human Rights Resource Centre, on the repatriation of 1,797 Bangladeshis from Cambodian compounds [date verify]. https://www.business-humanrights.org/en/latest-news/bangladesh-rights-group-calls-for-repatriation-of-nearly-1800-bangladeshis-allegedly-trafficked-into-cambodian-scam-compounds/
- Bangla Tribune, «বিদেশি বন্ধুর উপহারের ফাঁদ, কাস্টমসের নামে প্রতারণা» [date verify]; Prothom Alo, «বিদেশ থেকে দামি পার্সেল পাঠানোর কথা বলে অর্থ হাতিয়ে নিতেন তাঁরা» [date verify].

**India**
- PIB (MHA), "National Cyber Crime Data", 21 July 2026. https://www.pib.gov.in/PressReleasePage.aspx?PRID=2287039
- PIB (MHA), "Digital Arrest Scam", 10 December 2024. https://www.pib.gov.in/PressReleasePage.aspx?PRID=2082761
- PIB (MHA), "Cybercrime proceeds linked to money laundering networks", 24 March 2026. https://www.pib.gov.in/PressReleasePage.aspx?PRID=2244499
- CERT-In, CICA-2026-3492, "Sophisticated RTO/eChallan themed Android Malware Campaign", 17 March 2026. https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADV01&CACODE=CICA-2026-3492
- I4C advisory on digital arrest, 6 March 2025, as summarised at https://neetiniyaman.com/digital-arrest-scam-in-india/ [verify primary]
- RBI, "Migration to '.bank.in' domain" (deadline 31 October 2025). https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=12837
- PIB (TRAI), 1600-series for IRDAI entities, 16 December 2025 (BFSI direction of 19 November 2025). https://www.pib.gov.in/PressReleasePage.aspx?PRID=2205350

**Pakistan, Sri Lanka, Nepal**
- NCCIA advisories. https://www.nccia.gov.pk/advisories.html
- BISP news: "8171 is the only official BISP number… no fee for survey" [undated]. https://bisp.gov.pk/NewsDetail/M2MzZDg0ZjctYjBkMS00YzQ1LTkwMjQtMmVhZWFiZDgyZmI0
- Express Tribune, "Online fraud worth Rs3b reported" [date verify]. https://tribune.com.pk/story/2564755/online-fraud-worth-rs3b-reported
- Sri Lanka CERT, Report Incident page. https://cert.gov.lk/report_incident
- Kathmandu Post, "Cyber Bureau warns public against fraudulent online ads", 1 January 2025. https://kathmandupost.com/national/2025/01/01/cyber-bureau-warns-public-against-fraudulent-online-ads-1735746334

**Global**
- FBI IC3, 2025 Internet Crime Report (released 9 April 2026). https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf
- FBI IC3 PSA, "Cryptocurrency Kiosk Complaint Data by State", 15 May 2026. https://www.ic3.gov/PSA/2026/PSA260515-2
- GASA and Feedzai, Global State of Scams 2025. https://gasa.org/knowledge-base/reports/global-state-of-scams-2025
- BBC, "WhatsApp deletes over 6.8m accounts linked to scams, Meta says", August 2025. https://www.bbc.com/news/articles/ce35q2ly1w5o
- FTC, "How to spot and avoid task scams", 14 August 2025. https://consumer.ftc.gov/consumer-alerts/2025/08/how-spot-avoid-task-scams
- The Guardian, "They escaped south-east Asia's scam compounds…", 20 August 2026. https://www.theguardian.com/global-development/2026/aug/20/scam-compounds-trafficked-cambodia-rescued-sleeping-rough-detention

**Research method note.** Searches and page reads used Firecrawl. The Agent Reach GitHub search channel worked (used for messaging-bot repositories in CHANNELS.md). Its YouTube, Reddit and web channels, and GitHub repository reads, were blocked by this sandbox's network proxy, so no video transcripts or Reddit threads were used.

---

## Appendix: Rule candidates

28 candidates. Every regex below was run in Node against its own three should-match and three should-not-match phrases (all pass), and against the 874 strings in `test/fixtures/` (no candidate fires on `benign-corpus.js`; only R8 fires, on two existing scam phrases). All phrases are invented.

How to adopt one (per AGENTS.md and the `scam.js` header):
- Add it to `RULES` with `opts.id`, and copy the phrases into `test/fixtures/rule-cases.js` (at least 2 + 2 are required; 3 + 3 are given here).
- Bangla rules go through `bn()` (NFC) with `lang: 'bn'`. Bengali letters are not `\w`, so `\b` is used only around Latin words, as in the existing pack.
- The `unless` guards follow the existing `opts.unless` convention (sentence scope). They stop warnings, news reports and "never share" notices from firing.
- Weights follow the current scale: a context signal 8–16, a scheme marker 18–26, near-diagnostic 28–32. `signature` should only go on rules whose match is close to proof.
- The two link rules (R27, R28) are better added to `analyzeUrl` than to `RULES`.
- New categories proposed: **Authority impersonation**, **Malware / APK**, **Loan scam**, **Gambling / betting**. If maintainers prefer not to add categories, map them to Impersonation, Phishing, Advance-fee and Investment / crypto respectively.
- Re-measure precision with `test/precision-report.js` and the BD-FakeDetect `Scam` rows and the Bengali SMS smishing set (LANDSCAPE.md section 2) before raising any weight.

### R1. `bn-gov-handout`

- **Category:** Giveaway / prize · **Weight:** 22
- **Notes:** Mapped to: Giveaway / prize (new id; no current rule). Source: Rumor Scanner 2026-03-19 (Eid gift).
- **Plain language (English):** A post says the government or the Prime Minister is giving cash (an Eid gift, allowance or grant) and asks you to apply through a link or leave your bKash or Nagad number. Real government payments are announced on .gov.bd websites and are never collected through Facebook comments.
- **Plain language (Bangla):** সরকার বা প্রধানমন্ত্রীর নামে নগদ উপহার, ভাতা বা অনুদানের কথা বলে লিংকে আবেদন করতে বা কমেন্টে বিকাশ/নগদ নম্বর দিতে বলা হচ্ছে। সরকারি সহায়তার ঘোষণা আসে .gov.bd ওয়েবসাইটে, ফেসবুক কমেন্টে নম্বর নিয়ে নয়।

```js
/(সরকার|প্রধানমন্ত্রী|মন্ত্রণালয়|\bsorkar(i|er)?\b|\bgovernment\b|\bgovt\b|\bprime minister\b|\bpm\b)[^]{0,120}?(উপহার|ভাতা|অনুদান|সহায়তা|প্রণোদনা|\bvata\b|\bvhata\b|\bgift\b|\ballowance\b|\bgrant\b|\bstipend\b)[^]{0,120}?(লিংক|লিঙ্ক|আবেদন করুন|নম্বর দিন|নাম্বার দিন|কমেন্ট|\blink\b|\bapply\b|\bregister\b|\bcomment\b|\bnumber din\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| ঈদ উপলক্ষে সরকার প্রতি পরিবারকে ২৫০০ টাকা উপহার দিচ্ছে, নিচের লিংকে আবেদন করুন | সরকার আগামী মাস থেকে বয়স্ক ভাতা বাড়ানোর ঘোষণা দিয়েছে |
| Prime Minister Eid gift Tk 3000 for every family, apply now at the link below | The government announced a new stipend programme in the budget speech |
| sorkari vata 5000 taka, apnar bkash number din comment e | প্রধানমন্ত্রী ঈদের শুভেচ্ছা জানিয়েছেন |

### R2. `traffic-fine-sms`

- **Category:** Phishing · **Weight:** 22
- **Notes:** Extends toll-smishing to South Asian wording. Source: Rumor Scanner 2026-06-02; CERT-In CICA-2026-3492.
- **Plain language (English):** A text says you were fined for a traffic offence and must pay today through a link, sometimes with a discount for paying fast. In Dhaka, camera-case notices go by registered post and BRTA's site ends in .gov.bd. These texts come from foreign numbers.
- **Plain language (Bangla):** ট্রাফিক আইন ভাঙার জরিমানার কথা বলে আজকের মধ্যেই লিংকে টাকা দিতে বলা হচ্ছে। ডিএমপি ক্যামেরা মামলার নোটিশ রেজিস্ট্রি ডাকে পাঠায়, আর বিআরটিএর ওয়েবসাইট .gov.bd দিয়ে শেষ হয়।

```js
/(ট্রাফিক|বিআরটিএ|জরিমানা|ই-?চালান|\bbrta\b|\btraffic (fine|violation|penalty)\b|\be-?challan\b|\bspeeding\b|\bspeed limit\b)[^]{0,160}?(আজ(কের)?(ই)? মধ্যে|মধ্যরাতের মধ্যে|ছাড়|পরিশোধ করুন|\btoday\b|\bmidnight\b|\bwithin \d+ ?(hours?|days?)\b|\bdiscount\b|\bpay (now|online|here|at)\b|\bclick\b|https?:)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| BRTA: Your vehicle exceeded the speed limit in a school zone. Pay the fine before midnight at https://brta-fee.example | ডিএমপি ট্রাফিক বিভাগ নতুন এআই ক্যামেরা চালু করেছে |
| ট্রাফিক আইন লঙ্ঘনের জন্য আপনার জরিমানা হয়েছে। আজকের মধ্যে পরিশোধ করুন, ৩ দিনে ৫০% ছাড় | I paid my traffic fine at the police station last week |
| E-challan pending for your vehicle. Pay now to avoid court: http://echallan-pay.example | BRTA will hold driving tests on Sunday |

### R3. `loan-advance-fee`

- **Category:** Advance-fee · **Weight:** 26 · **Options:** ask
- **Notes:** Advance-fee (gap: no loan rule exists). Source: Dismislab 2026-04-29; BB FCRPD 14/2026.
- **Plain language (English):** You are promised a loan but must first send a 'savings' deposit, 'file charge', 'processing fee' or 'insurance'. Real lenders take charges out of the loan; they never ask you to send money first by bKash or Nagad.
- **Plain language (Bangla):** ঋণ দেওয়ার আগে 'সঞ্চয়', 'ফাইল চার্জ' বা 'প্রসেসিং ফি' হিসেবে টাকা পাঠাতে বলা হচ্ছে। আসল প্রতিষ্ঠান ঋণ দেওয়ার আগে বিকাশে টাকা চায় না।

```js
/(লোন|ঋণ|\bloan\b|\brin\b)[^]{0,140}?(জামানত|সঞ্চয়|ফাইল চার্জ|প্রসেসিং|ইন্স্যুরেন্স|বীমা|ফি|চার্জ|\bsavings\b|\bsecurity (deposit|money)\b|\bprocessing (fee|charge)\b|\binsurance (fee|charge)\b|\bfile charge\b|\bapproval fee\b|\bjamanot\b)[^]{0,80}?(পাঠান|পাঠাবেন|পাঠিয়ে দিন|জমা দিন|জমা দেন|জমা দিতে হবে|দিতে হবে|পরিশোধ করুন|\bpathan\b|\bjoma (din|den|dite hobe)\b|\bdite hobe\b|\bsend\b|\bpay\b|\bdeposit\b|\btransfer\b)|(লোন|ঋণ|\bloan\b)[^]{0,140}?(পাঠান|পাঠাবেন|পাঠিয়ে দিন|জমা দিন|জমা দেন|জমা দিতে হবে|দিতে হবে|পরিশোধ করুন|\bpathan\b|\bjoma (din|den|dite hobe)\b|\bdite hobe\b|\bsend\b|\bpay\b|\bdeposit\b|\btransfer\b)[^]{0,30}?(সঞ্চয়|জামানত|ফাইল চার্জ|\bprocessing (fee|charge)\b|\bsecurity (deposit|money)\b|\bfile charge\b|\bapproval fee\b|\binsurance (fee|charge)\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| লোন অনুমোদনের জন্য ৬০০০ টাকা সঞ্চয় হিসেবে বিকাশে জমা দিতে হবে | ব্যাংক থেকে লোন নিতে কী কী কাগজ লাগে? |
| Your loan of Tk 2 lakh is approved. Send the processing fee of Tk 1500 to this bKash number | The bank charges a processing fee on home loans, see the schedule of charges |
| loan pas korte file charge 2000 taka nagad e pathan | আমার লোনের কিস্তি পরিশোধ করেছি |

### R4. `intl-lender-loan`

- **Category:** Impersonation · **Weight:** 24 · **Options:** scheme: Advance-fee
- **Notes:** Impersonation, scheme Advance-fee. Source: Dismislab 2026-04-29; World Bank Dhaka statement 2025-01-27; IFAD notice.
- **Plain language (English):** The World Bank, IMF, ADB, IFAD and Bangladesh Bank do not lend money to individuals. An ad or page offering you a personal loan in their name is a scam.
- **Plain language (Bangla):** বিশ্বব্যাংক, আইএমএফ, এডিবি, ইফাদ বা বাংলাদেশ ব্যাংক কোনো ব্যক্তিকে ঋণ দেয় না। তাদের নামে ব্যক্তিগত লোনের বিজ্ঞাপন প্রতারণা।

```js
/(বিশ্বব্যাংক|বিশ্ব ব্যাংক|বাংলাদেশ ব্যাংক|এশিয়ান ডেভেলপমেন্ট ব্যাংক|আইএমএফ|\bworld bank\b|\bbangladesh bank\b|\bimf\b|\badb\b|\basian development bank\b|\bifad\b)[^]{0,100}?(লোন|ঋণ|\bloans?\b)[^]{0,120}?(সহজ শর্তে|জামানত ছাড়া|ঘরে বসে|আবেদন করুন|ইনবক্স|মেসেজ|\beasy terms\b|\bno collateral\b|\bwithout collateral\b|\bapply (now|today|from home)\b|\binbox\b|\bmessage (us|our page)\b|\bwhats ?app\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| বিশ্বব্যাংক দিচ্ছে সহজ শর্তে ৫০ হাজার থেকে ২০ লাখ টাকা পর্যন্ত লোন, আজই আবেদন করুন | World Bank approves a USD 500 million loan to Bangladesh for climate resilience |
| World Bank is offering online loans at 2.4% interest. Message our page to apply now | বাংলাদেশ ব্যাংক নতুন মুদ্রানীতি ঘোষণা করেছে |
| Bangladesh Bank micro loan without collateral, contact on WhatsApp | The IMF loan tranche was released last week |

### R5. `selected-then-fee`

- **Category:** Job / recruitment · **Weight:** 26 · **Options:** ask
- **Notes:** Job / recruitment; complements bn-job-fee and pay-to-start with the 'selected' opener. Source: Rumor Scanner 2026-10-09 (fake BRAC school jobs).
- **Plain language (English):** You are told you have been 'selected' for a job and then asked for a registration, police-verification or training fee. Real employers, including BRAC, never charge money at any stage of hiring.
- **Plain language (Bangla):** চাকরিতে 'নির্বাচিত' হয়েছেন বলে রেজিস্ট্রেশন, পুলিশ ভেরিফিকেশন বা ট্রেনিং ফি চাওয়া হচ্ছে। আসল নিয়োগকর্তা নিয়োগের কোনো ধাপেই টাকা চায় না।

```js
/(প্রাথমিকভাবে নির্বাচিত|নির্বাচিত হয়েছেন|মনোনীত হয়েছেন|\b(preliminarily |provisionally |initially )?(selected|shortlisted)\b)[^]{0,160}?(রেজিস্ট্রেশন ফি|রেজিষ্ট্রেশন ফি|পুলিশ ভেরিফিকেশন|ভেরিফিকেশন ফি|জামানত|ট্রেনিং ফি|\bregistration (fee|charge)\b|\bpolice verification\b|\bverification (fee|charge)\b|\btraining fee\b|\bsecurity (deposit|money)\b|\bmedical (fee|charge)\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Congratulations, based on your CGPA you have been preliminarily selected for the teacher post. Registration fee Tk 350 is required | You have been selected for the interview on Monday at 10am; please bring your certificates |
| আপনি প্রাথমিকভাবে নির্বাচিত হয়েছেন, পুলিশ ভেরিফিকেশনের জন্য ১৫০০ টাকা পাঠান | আপনি নির্বাচিত হয়েছেন, যোগদানের তারিখ পরে জানানো হবে |
| You are shortlisted. Pay the training fee to confirm your joining | Shortlisted candidates will receive the admit card by email |

### R6. `result-change-leak`

- **Category:** Advance-fee · **Weight:** 26
- **Notes:** Advance-fee (gap). Source: Rumor Scanner 2026-08-11 and 2026-08-15.
- **Plain language (English):** Nobody can change a published exam result or sell genuine leaked questions. These offers take an advance, then disappear or send fake screenshots.
- **Plain language (Bangla):** প্রকাশিত ফল কেউ বদলাতে পারে না, ফাঁস প্রশ্ন বিক্রির অফারও ভুয়া। এরা অগ্রিম টাকা নিয়ে উধাও হয় বা ভুয়া স্ক্রিনশট পাঠায়।

```js
/(রেজাল্ট (পরিবর্তন|চেঞ্জ|বাড়ানো)|ফলাফল পরিবর্তন|জিপিএ বাড়ানো|প্রশ্ন ফাঁস|প্রশ্নপত্র ফাঁস|\bresult (change|changing|update)\b|\bgpa (increase|barano|change)\b|\bquestion (leak|out|sell)\b|\bprosno fas\b)[^]{0,120}?(করে দেওয়া হয়|করে দিব|করে দেব|পাবেন|নিশ্চিত|১০০%|যোগাযোগ|ইনবক্স|টেলিগ্রাম|অগ্রিম|\b100%\b|\bguarantee[d]?\b|\bcontact\b|\binbox\b|\btelegram\b|\bwhats ?app\b|\badvance\b|\bmanagement\b)/iu
// unless (sentence guard): /(গুজব|ভুয়া|গ্রেফতার|গ্রেপ্তার|সতর্ক|\bfake\b|\barrest(ed)?\b|\brumou?r\b|\bre-?scrutiny\b|\bofficial\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| SSC result change করে দেওয়া হয়, ১০০% নিশ্চিত, ইনবক্স করুন | প্রশ্ন ফাঁসের গুজব ভুয়া, বলছে শিক্ষা বোর্ড |
| HSC প্রশ্ন ফাঁস পাবেন পরীক্ষার আগের রাতে, টেলিগ্রামে যোগাযোগ করুন | Board says result change requests can be made through the official re-scrutiny process |
| Result Changing Management: GPA increase guaranteed, contact on WhatsApp | Police arrested a gang for question leak ahead of the exam |

### R7. `customs-gift-fee`

- **Category:** Advance-fee · **Weight:** 26 · **Options:** ask
- **Notes:** Advance-fee; overlaps release-fee but catches the Bangla/Banglish 'gift stuck at customs' story. Source: Bangla Tribune and Prothom Alo reports of arrests (see section 2.8).
- **Plain language (English):** A 'gift' or parcel from an online friend is said to be stuck at customs or the airport, and you must pay a fee to release it. Customs does not phone people to collect money into a personal account.
- **Plain language (Bangla):** অনলাইন বন্ধুর পাঠানো উপহার কাস্টমসে আটকে আছে বলে টাকা চাওয়া হচ্ছে। কাস্টমস ব্যক্তিগত অ্যাকাউন্টে টাকা নিতে ফোন করে না।

```js
/(উপহার|গিফট|পার্সেল|প্যাকেজ|\bgift\b|\bparcel\b|\bpackage\b|\bconsignment\b)[^]{0,160}?(কাস্টমস|বিমানবন্দর|এয়ারপোর্ট|\bcustoms\b|\bairport\b|\bdiplomat\b)[^]{0,120}?(ফি|চার্জ|ডিউটি|ট্যাক্স|জরিমানা|\bfee\b|\bcharge\b|\bduty\b|\btax\b|\bclearance\b)/iu
// unless (sentence guard): /(\bguide\b|\bnbr\b|\bcalculate\b|\bdelivered\b|ডেলিভারি হয়েছে)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| আপনার বিদেশি বন্ধুর পাঠানো গিফট পার্সেল কাস্টমসে আটকে আছে, ছাড়াতে ৩৫,০০০ টাকা ফি দিন | How to calculate customs duty on a parcel from abroad (NBR guide) |
| Your gift package from London is held at Dhaka airport customs. Pay the clearance fee today | ঢাকা কাস্টমস হাউসে নতুন অনলাইন সেবা চালু |
| parcel ta customs e ache, duty 25000 taka bkash koren | My parcel cleared customs and was delivered yesterday |

### R8. `otp-sent-by-mistake`

- **Category:** Phishing · **Weight:** 30 · **Options:** signature, ask
- **Notes:** Phishing (account takeover), signature. Source: NCCIA advisory page; bKash 'avoid fraud' page.
- **Plain language (English):** Someone, often a friend's hacked account, says a code reached your phone by mistake and asks you to send it. That code is the key to your WhatsApp, IMO or bKash account. Never share it.
- **Plain language (Bangla):** কেউ (প্রায়ই হ্যাক হওয়া বন্ধুর অ্যাকাউন্ট) বলছে ভুল করে আপনার নম্বরে কোড গেছে, সেটা পাঠাতে। এই কোড দিয়েই আপনার হোয়াটসঅ্যাপ, ইমো বা বিকাশ দখল করা হয়। কখনো দেবেন না।

```js
/(ভুল করে|ভুলে|ভুলবশত|\bby mistake\b|\baccidentally\b|\bvul kore\b|\bbhul kore\b|\bwrongly\b)[^]{0,60}?(কোড|ওটিপি|\bcode\b|\botp\b|\bpin\b)[^]{0,80}?(পাঠিয়ে দিন|পাঠান|বলুন|বলেন|দিন|ফরোয়ার্ড|\bsend\b|\bforward\b|\btell\b|\bshare\b|\bpathan\b|\bbolen\b|\bdin\b)|(কোড|ওটিপি|\bcode\b|\botp\b)[^]{0,60}?(ভুল করে|ভুলে|\bby mistake\b|\baccidentally\b)[^]{0,60}?(আপনার নম্বরে|আপনার নাম্বারে|\bto your (number|phone)\b|পাঠিয়ে দিন|\bforward\b|\bsend (it )?(back|to me)\b|\btell me\b)/iu
// unless (sentence guard): /(\bnever\b|\bdon'?t\b|\bdo not\b|কখনো|দেবেন না|দিবেন না|শেয়ার করবেন না)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Hi, I sent a 6-digit code to your number by mistake, please forward it to me | If someone says they sent a code to your number by mistake, never share it |
| ভাই, ভুল করে আপনার নম্বরে একটা কোড চলে গেছে, একটু পাঠিয়ে দিন | I entered the wrong OTP by mistake and got locked out for 10 minutes |
| vul kore code ta apnar number e geche, ektu bolen | ভুল করে অন্য নম্বরে টাকা পাঠালে হেল্পলাইনে কল করুন |

### R9. `ads-for-money`

- **Category:** Job / recruitment · **Weight:** 18
- **Notes:** Job / recruitment (task scam). Source: Dismislab 2025 ('See ads, get money').
- **Plain language (English):** 'Watch ads and earn' sites ask you to buy a package first, pay out small amounts at the start, then block withdrawals.
- **Plain language (Bangla):** 'বিজ্ঞাপন দেখে আয়' সাইটগুলো আগে প্যাকেজ কিনতে বলে, শুরুতে অল্প টাকা দেয়, পরে টাকা তুলতে দেয় না।

```js
/(বিজ্ঞাপন|অ্যাড|এড|ভিডিও|\bads?\b|\bvideos?\b)\s*(দেখে|দেখুন আর|দেখলেই|দেখে দেখে|\bdekhe\b|\bdekhlei\b)[^]{0,40}?(আয়|ইনকাম|টাকা|\bincome\b|\binkam\b|\btaka\b|\bearn\b|\bmoney\b)|\bwatch(ing)? (ads|adverts|videos)\b[^]{0,30}?\b(earn|income|money|taka|tk)\b/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| বিজ্ঞাপন দেখে প্রতিদিন ৮০০ টাকা আয় করুন | বিজ্ঞাপন দেখে মনে হলো পণ্যটি ভালো |
| ad dekhe income korun ghore boshe | YouTube creators earn money from ads shown on their videos |
| Watch ads and earn Tk 500 daily, just buy a package | I saw the ad on TV yesterday |

### R10. `income-package-deposit`

- **Category:** Investment / crypto · **Weight:** 22
- **Notes:** Investment / crypto (Ponzi). Source: Dismislab 2025; bKash 'avoid fraud' page.
- **Plain language (English):** You pay for a 'package' that supposedly pays you every day. Income that depends on your own deposit is a Ponzi-style scheme.
- **Plain language (Bangla):** টাকা দিয়ে 'প্যাকেজ' কিনলে প্রতিদিন আয় হবে বলা হচ্ছে। নিজের জমা দেওয়া টাকার ওপর নির্ভর করা আয় পঞ্জি স্কিমের লক্ষণ।

```js
/([০-৯\d,]{3,}\s*(টাকার|\btakar\b|\btk\b|৳)\s*(প্যাকেজ|প্ল্যান|\bpackage\b|\bplan\b)|(প্যাকেজ|\bpackage\b|\bplan\b)\s*(কিনে|কিনলে|কিনুন|\bkine\b|\bkinle\b)|\b(buy|purchase)\b[^]{0,20}?\b(package|plan)\b)[^]{0,80}?(প্রতিদিন|দৈনিক|\bdaily\b|\bper day\b|\bprotidin\b|\bdoinik\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| ৫০০ টাকার প্যাকেজ কিনে প্রতিদিন ৫০ টাকা আয় | ১০০০ টাকার ইন্টারনেট প্যাকেজ কিনেছি, ৩০ দিন মেয়াদ |
| Buy the VIP package and get Tk 300 daily commission | Buy the family plan to share data with 4 people |
| 1000 tk package e protidin 120 taka income | The daily package costs Tk 20 for 1 GB |

### R11. `invest-daily-multiplier`

- **Category:** Investment / crypto · **Weight:** 26
- **Notes:** Investment / crypto; complements guaranteed-returns for Bangla. Source: Rumor Scanner 2026-09-07 (deepfake investment video).
- **Plain language (English):** Promises such as 'invest 30,000, earn 74,000 a day' are impossible. They often come with deepfake videos of well-known people.
- **Plain language (Bangla):** '৩০ হাজার বিনিয়োগে প্রতিদিন ৭৪ হাজার আয়' ধরনের প্রতিশ্রুতি অসম্ভব; প্রায়ই পরিচিত মানুষের ডিপফেক ভিডিও দিয়ে প্রচার হয়।

```js
/(বিনিয়োগ|ইনভেস্ট|\binvest(ment|ing)?\b|\binvest kore\b)[^]{0,60}?(প্রতিদিন|দৈনিক|প্রতি সপ্তাহে|মাসে|\bdaily\b|\bper day\b|\bevery day\b|\bweekly\b|\bprotidin\b)[^]{0,40}?[০-৯\d,.]{2,}\s*(হাজার|লাখ|টাকা|\bk\b|\btaka\b|\btk\b|৳|\$|\busd\b|%)|(বিনিয়োগ|ইনভেস্ট|\binvest(ment|ing)?\b)[^]{0,60}?[০-৯\d,.]{2,}\s*(হাজার|লাখ|টাকা|\btaka\b|\btk\b|৳|\$|\busd\b|%)\s*(\w+\s*)?(প্রতিদিন|দৈনিক|\bdaily\b|\bper day\b|\bevery day\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| ৩০ হাজার টাকা বিনিয়োগে প্রতিদিন ৭৪ হাজার টাকা আয় | বিনিয়োগের আগে কোম্পানির আর্থিক প্রতিবেদন দেখুন |
| Invest Tk 20,000 and earn 5,000 taka every day on our platform | Long-term investors should not check prices daily |
| invest kore protidin 2000 taka profit | The fund invested 10 million in local startups |

### R12. `betting-deposit-bonus`

- **Category:** Gambling / betting (new) · **Weight:** 18
- **Notes:** NEW category 'Gambling / betting'. Source: TBS 2026-10-04 (CID); bKash 'avoid fraud' page.
- **Plain language (English):** Online betting and casino apps are illegal in Bangladesh, and the agents who take deposits by bKash or Nagad can disappear with your money. The bonus is bait.
- **Plain language (Bangla):** বাংলাদেশে অনলাইন জুয়া ও ক্যাসিনো অবৈধ; বিকাশ বা নগদে ডিপোজিট নেওয়া এজেন্টরা টাকা নিয়ে উধাও হতে পারে। বোনাস হলো টোপ।

```js
/(বেটিং|ক্যাসিনো|জুয়া|\bbet(ting)?\b|\bcasino\b|\baviator\b|\bcrazy time\b|\bslots?\b|\bjili\b)[^]{0,100}?(ডিপোজিট|বোনাস|\bdeposit\b|\bbonus\b|\bfree spins?\b)[^]{0,100}?(বিকাশ|নগদ|রকেট|\bb-?kash\b|\bnagad\b|\brocket\b|\bupay\b)/iu
// unless (sentence guard): /(অবৈধ|গ্রেফতার|গ্রেপ্তার|সিআইডি|\billegal\b|\barrest(ed)?\b|\bcid\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Aviator খেলুন, প্রথম ডিপোজিটে ২০০% বোনাস, বিকাশ ও নগদে ডিপোজিট | Online betting is illegal in Bangladesh, CID says |
| Best casino BD: deposit 500 get 500 bonus, bKash Nagad Rocket accepted | বিকাশ দিয়ে বিদ্যুৎ বিল পরিশোধে ক্যাশব্যাক বোনাস |
| betting site e deposit bonus 100%, nagad e deposit korun | He placed a bet with his friend on the cricket match |

### R13. `advance-delivery-charge`

- **Category:** Marketplace · **Weight:** 18 · **Options:** ask
- **Notes:** Marketplace. Source: bKash 'avoid fraud' page ('advance transaction on online shopping'); Rumor Scanner 2026-05-07 (fake 50% discount ads).
- **Plain language (English):** A seller wants the delivery charge or an advance by bKash or Nagad before sending a heavily discounted product. Prefer cash on delivery from pages you can verify.
- **Plain language (Bangla):** বড় ছাড়ের পণ্য পাঠানোর আগে ডেলিভারি চার্জ বা অগ্রিম বিকাশে চাওয়া হচ্ছে। যাচাই করা পেজ থেকে ক্যাশ অন ডেলিভারিতে কিনুন।

```js
/(ডেলিভারি চার্জ|অগ্রিম|এডভান্স|অ্যাডভান্স|\bdelivery charge\b|\badvance( payment)?\b)[^]{0,60}?(আগে|অগ্রিম|প্রথমে|\bfirst\b|\bbefore\b|\bage\b)[^]{0,60}?(বিকাশ|নগদ|রকেট|\bb-?kash\b|\bnagad\b|\brocket\b|\bupay\b)|(বিকাশ|নগদ|রকেট|\bb-?kash\b|\bnagad\b|\brocket\b|\bupay\b)[^]{0,40}?(ডেলিভারি চার্জ|অগ্রিম|\bdelivery charge\b|\badvance\b)[^]{0,40}?(আগে|প্রথমে|\bfirst\b|\bbefore\b|\bage\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| ৫০% ছাড়ে অর্ডার করুন, ডেলিভারি চার্জ আগে বিকাশে পাঠান | ক্যাশ অন ডেলিভারি, পণ্য হাতে পেয়ে টাকা দিন |
| Pay the advance first via Nagad, then we will ship the phone | Delivery charge is Tk 60 inside Dhaka, paid on delivery |
| bkash e delivery charge age pathan, tarpor product pathabo | I paid the advance for the hall booking by bank transfer |

### R14. `friend-urgent-mfs`

- **Category:** Family-emergency impersonation · **Weight:** 16 · **Options:** context
- **Notes:** Family-emergency impersonation (context, low weight). Source: bKash 'avoid fraud' page (IMO/Messenger/WhatsApp).
- **Plain language (English):** A friend or relative suddenly needs money urgently, sent to a mobile-money number, and promises to repay. Their account may be hacked: call them on their usual number first.
- **Plain language (Bangla):** বন্ধু বা আত্মীয় হঠাৎ জরুরি টাকা চাইছে মোবাইল ব্যাংকিং নম্বরে, ফেরত দেবে বলছে। অ্যাকাউন্টটি হ্যাক হতে পারে; আগে তার পরিচিত নম্বরে ফোন করুন।

```js
/(বিপদে আছি|বিপদে পড়েছি|খুব জরুরি|জরুরি দরকার|\bbipode\b|\burgent(ly)?\b)[^]{0,80}?(টাকা|\btaka\b|\btk\b|৳|\bmoney\b)[^]{0,80}?(বিকাশ|নগদ|রকেট|\bb-?kash\b|\bnagad\b|\brocket\b|\bupay\b)[^]{0,80}?(ফেরত দিব|ফেরত দেব|দিয়ে দিব|দিয়ে দেব|\bferot dibo\b|\bdiye dibo\b|\breturn (it )?(tomorrow|today|tonight)\b|\bpay you back\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| দোস্ত খুব বিপদে আছি, ৫০০০ টাকা এই বিকাশ নম্বরে পাঠা, কাল ফেরত দিব | আমার বিপদে বন্ধুরা পাশে ছিল, ধন্যবাদ |
| Urgently need Tk 3000, send to this Nagad number, will pay you back tonight | Urgent: the bKash app will be under maintenance tonight |
| bipode achi 2000 taka bkash kor, kal ferot dibo | If a friend asks for money on IMO, call them first |

### R15. `authority-threat`

- **Category:** Authority impersonation (new) · **Weight:** 28
- **Notes:** NEW category 'Authority impersonation'. Source: I4C advisory 2025-03-06; PIB 2024-12-10; NCCIA.
- **Plain language (English):** A caller claiming to be police, CBI, FIA, CID or customs says there is a case or warrant against you and keeps you on a video call. Real police do not investigate over WhatsApp video or ask you to move money to a 'safe account'.
- **Plain language (Bangla):** পুলিশ, সিআইডি বা অন্য সংস্থার নামে মামলা বা গ্রেফতারের ভয় দেখিয়ে ভিডিও কলে আটকে রাখা হচ্ছে। আসল পুলিশ হোয়াটসঅ্যাপ ভিডিও কলে তদন্ত করে না, টাকা সরাতেও বলে না।

```js
/(\bcbi\b|\bed\b|\bncb\b|\btrai\b|\bdot\b|\bcustoms\b|\bnarcotics\b|\bcyber (crime|cell|police)\b|\bfia\b|\bnccia\b|\bcid\b|\bpolice\b|\brab\b|\bdb\b|সিআইডি|পুলিশ|র‍্যাব|ডিবি|সাইবার ক্রাইম)[^]{0,140}?(\barrest( warrant)?\b|\bwarrant\b|\bfir\b|\bmoney laundering\b|\bcase (is )?(registered|filed)\b|গ্রেফতারি পরোয়ানা|গ্রেফতার|মামলা)[^]{0,140}?(\bvideo call\b|\bskype\b|\bwhats ?app\b|\bstay on (the )?(call|camera)\b|\bdon'?t (tell|inform) anyone\b|\bverification (amount|account)\b|\bsafe account\b|\bsecure account\b|ভিডিও কল|কাউকে বলবেন না|\bsettle\b|\btransfer\b)/iu
// unless (sentence guard): /(\bnever\b|\breport\b|\bscam\b|\bsaid\b|\bstatement\b|কখনো|প্রতারণা|প্রতারক)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| This is CBI. A money laundering case is registered against your Aadhaar. Stay on the video call and do not tell anyone | The CBI arrested a man for money laundering, the agency said in a statement |
| FIA cyber crime: an FIR has been filed against you. Join the WhatsApp video call for verification | পুলিশ মামলার তদন্ত শেষে অভিযোগপত্র দিয়েছে |
| পুলিশ থেকে বলছি, আপনার নামে মামলা হয়েছে, ভিডিও কলে থাকুন, কাউকে বলবেন না | Police will never ask you to stay on a video call; report digital arrest calls to 1930 |

### R16. `digital-arrest-term`

- **Category:** Authority impersonation (new) · **Weight:** 30 · **Options:** signature
- **Notes:** NEW category 'Authority impersonation', signature. Source: I4C advisory 2025-03-06.
- **Plain language (English):** There is no such thing as a 'digital arrest'. Anyone who uses these words to you is a scammer. Hang up; in India call 1930.
- **Plain language (Bangla):** 'ডিজিটাল অ্যারেস্ট' বলে কিছু নেই। কেউ এই কথা বললে সে প্রতারক। ফোন কেটে দিন।

```js
/(\bdigital(ly)? arrest(ed)?\b|डिजिटल अरेस्ट|ডিজিটাল অ্যারেস্ট|ডিজিটাল গ্রেফতার|\bunder (online|virtual) (arrest|custody)\b)/iu
// unless (sentence guard): /(\bno such\b|\bscams?\b|\bwarn(s|ing)?\b|\bfake\b|\bnot (a )?real\b|প্রতারণা|কোনো আইন নেই|ভুয়া)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| You are under digital arrest until the investigation is complete | There is no such thing as digital arrest in Indian law |
| आप डिजिटल अरेस्ट में हैं, कैमरा बंद न करें | ডিজিটাল অ্যারেস্ট নামে কোনো আইন নেই, এটা প্রতারণা |
| আপনাকে ডিজিটাল অ্যারেস্ট করা হয়েছে, কল কাটবেন না | Police warn about digital arrest scams targeting retirees |

### R17. `courier-contraband`

- **Category:** Authority impersonation (new) · **Weight:** 24
- **Notes:** NEW category 'Authority impersonation'. Source: PIB 2024-12-10 ('FedEx scams'); I4C.
- **Plain language (English):** A 'courier' or 'customs' caller says a parcel in your name contains drugs or fake passports, then passes you to fake police. This is how a digital-arrest scam starts.
- **Plain language (Bangla):** আপনার নামের পার্সেলে মাদক বা জাল পাসপোর্ট পাওয়া গেছে বলে ভয় দেখানো হচ্ছে, পরে ভুয়া পুলিশের কাছে কল দেওয়া হয়। এটি ডিজিটাল অ্যারেস্ট প্রতারণার শুরু।

```js
/(\bparcel\b|\bpackage\b|\bcourier\b|\bfedex\b|\bdhl\b|পার্সেল|কুরিয়ার)[^]{0,120}?(\bdrugs\b|\bmdma\b|\bnarcotics\b|\bfake passports?\b|\bseized\b|\bconfiscated\b|\billegal items\b|মাদক|জাল পাসপোর্ট|জব্দ)[^]{0,120}?(\bin your name\b|\byour (aadhaar|cnic|nid|id)\b|আপনার নামে|আপনার এনআইডি)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| A FedEx parcel containing MDMA and fake passports was seized, booked in your name | Customs seized a parcel of drugs at the airport, officials said |
| Your courier package with illegal items was confiscated by customs, linked to your Aadhaar | আমার পার্সেলটি আজ কুরিয়ারে পৌঁছেছে |
| কুরিয়ারে মাদক পাওয়া গেছে, পার্সেলটি আপনার নামে বুক করা | DHL says your package is out for delivery |

### R18. `apk-install`

- **Category:** Phishing (malware) · **Weight:** 28 · **Options:** signature
- **Notes:** NEW category 'Malware / APK' (or Phishing), signature. Source: CERT-In CICA-2026-3492 (2026-03-17); CERT-In SpyMax wedding-invite campaign (2025-06-25).
- **Plain language (English):** Invitations, traffic challans, bank notices and subsidy forms never arrive as .apk files. An APK sent in a chat can read your SMS codes and empty your account.
- **Plain language (Bangla):** দাওয়াত, ট্রাফিক চালান, ব্যাংকের নোটিশ বা ভাতার ফর্ম কখনো .apk ফাইলে আসে না। চ্যাটে পাঠানো APK আপনার এসএমএস কোড পড়ে টাকা তুলে নিতে পারে।

```js
/\b[\w.-]{2,40}\.apk\b|(\b(download|install|open|ডাউনলোড|ইনস্টল)\b[^]{0,40}?\b(apk|app file)\b)|(\bapk\b[^]{0,40}?(\binstall\b|\bdownload\b|ডাউনলোড|ইনস্টল|খুলুন))/iu
// unless (sentence guard): /(\bnever\b|\bdon'?t\b|\bdo not\b|কখনো|করবেন না|\balpine\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Wedding invitation: open Invitation_Card.apk to see the venue | Never install APK files that arrive on WhatsApp |
| Your vehicle challan has been generated, download RTO_Challan.apk for the receipt | Download the official app from the Play Store |
| নিচের APK ফাইল ডাউনলোড করে ইনস্টল করুন, তাহলে ভাতা পাবেন | The apk command in Alpine Linux installs packages |

### R19. `kyc-expiry`

- **Category:** Phishing · **Weight:** 22
- **Notes:** Phishing. Source: CERT-In advisories; RBI customer awareness.
- **Plain language (English):** A message says your KYC has expired and your account will be blocked unless you update through a link or a call. Banks and wallets ask you to update inside their own app or at a branch.
- **Plain language (Bangla):** কেওয়াইসি মেয়াদোত্তীর্ণ বলে লিংকে বা ফোনে আপডেট করতে বলা হচ্ছে, না হলে অ্যাকাউন্ট বন্ধ হবে। ব্যাংক ও ওয়ালেট নিজেদের অ্যাপে বা শাখায় আপডেট করতে বলে।

```js
/(\b(e-?)?kyc\b|কেওয়াইসি|ই-কেওয়াইসি)[^]{0,80}?(\bexpired?\b|\bpending\b|\bnot updated\b|\bincomplete\b|\bupdate (now|today|immediately)\b|\bwill be (blocked|suspended|closed|deactivated)\b|বন্ধ হয়ে যাবে|আপডেট করুন)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Dear customer, your KYC has expired. Update now or your account will be blocked: http://kyc-upd.example | KYC documents needed to open a savings account: NID and photo |
| আপনার ই-কেওয়াইসি আপডেট করুন, না হলে অ্যাকাউন্ট বন্ধ হয়ে যাবে | Complete your eKYC in the official app when you register |
| Your e-KYC is pending, update today by calling our officer | The bank finished my KYC check in one day |

### R20. `power-cut-tonight`

- **Category:** Phishing · **Weight:** 24
- **Notes:** Phishing (leads to remote-access). India. [verify: no 2025-26 primary advisory fetched in this survey]
- **Plain language (English):** 'Your power will be cut tonight, call this officer' is a common SMS scam in India that ends with a remote-access app. Electricity companies announce cuts officially and do not use personal mobile numbers.
- **Plain language (Bangla):** 'আজ রাতে বিদ্যুৎ কেটে দেওয়া হবে, এই নম্বরে কল করুন' একটি পরিচিত প্রতারণা; কল করলে রিমোট অ্যাক্সেস অ্যাপ বসাতে বলা হয়।

```js
/(\belectricity\b|\bpower\b|\bbijli\b|বিদ্যুৎ|\bmeter\b|মিটার)[^]{0,80}?((\bdisconnect(ed|ion)?\b|\bcut\b|\bwill be (stopped|disconnected)\b|বিচ্ছিন্ন|কেটে দেওয়া হবে|বন্ধ করে দেওয়া হবে)[^]{0,80}?(\btonight\b|\btoday\b|\b\d{1,2}[:.]\d{2}\b|\b\d{1,2} ?(pm|am)\b|আজ রাত|আজ রাতে)|(\btonight\b|আজ রাতে?)[^]{0,40}?(\bdisconnect(ed)?\b|বিচ্ছিন্ন|কেটে দেওয়া হবে))[^]{0,120}?(\bcall\b|\bcontact\b|\bofficer\b|\bbill (not|was not) (updated|paid)\b|কল করুন|যোগাযোগ)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Dear consumer, your electricity will be disconnected tonight at 9.30 pm because your previous bill was not updated. Call our officer | Scheduled maintenance: power will be cut today from 10 am to 2 pm in Mirpur |
| Your power connection will be cut today at 10 pm. Contact the electricity officer immediately | বিদ্যুৎ বিল জমা দেওয়ার শেষ তারিখ ২০ তারিখ |
| আপনার বিদ্যুৎ সংযোগ আজ রাতে বিচ্ছিন্ন করা হবে, এখনই এই নম্বরে কল করুন | Load-shedding tonight caused the power cut in our area |

### R21. `pin-to-receive`

- **Category:** Mobile-money fraud · **Weight:** 30 · **Options:** signature, ask
- **Notes:** Mobile-money fraud, signature. Source: NPCI/RBI public guidance (UPI) [verify exact page]; bKash rules.
- **Plain language (English):** You never need a PIN or OTP to receive money. A screen or a person asking for your PIN 'to receive' is taking money out.
- **Plain language (Bangla):** টাকা গ্রহণ করতে কখনো পিন বা ওটিপি লাগে না। 'টাকা পেতে পিন দিন' মানে আসলে আপনার টাকা তুলে নেওয়া।

```js
/(\b(enter|type|share)\b[^]{0,25}\b(upi |mpin|pin)\b[^]{0,40}\b(to|for) (receive|get|claim|accept)\b|(টাকা|রিফান্ড|ক্যাশব্যাক)\s*(পেতে|গ্রহণ করতে|নিতে)[^]{0,30}(পিন|ওটিপি|কোড)\s*(দিন|দেন|লিখুন|চাপুন)|\b(receive|get|claim) (the )?(money|payment|refund|cashback)\b[^]{0,30}\b(enter|type)\b[^]{0,20}\b(upi )?pin\b)/iu
// unless (sentence guard): /(\bnever\b|\bdon'?t\b|কখনো|কাউকে)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Enter your UPI PIN to receive Rs 5000 cashback | You never need to enter your UPI PIN to receive money |
| টাকা পেতে আপনার পিন দিন | Enter your PIN to send money to a merchant |
| To claim the refund, enter your PIN on the next screen | আপনার পিন কাউকে দিবেন না |

### R22. `reward-points-expiry`

- **Category:** Phishing · **Weight:** 20
- **Notes:** Phishing. India. [verify: no primary advisory fetched]
- **Plain language (English):** 'Your reward points expire today, redeem now' with a link or an app file is a lure to steal card details.
- **Plain language (Bangla):** 'রিওয়ার্ড পয়েন্টের মেয়াদ আজ শেষ' বলে লিংক বা অ্যাপ দিলে তা কার্ডের তথ্য চুরির ফাঁদ।

```js
/(\breward points?\b|\bloyalty points?\b|রিওয়ার্ড পয়েন্ট)[^]{0,60}?(\bexpir(e|es|ing|y)\b|\bredeem (now|today|before)\b|মেয়াদ শেষ)[^]{0,80}?(https?:|\bclick\b|\blink\b|\.apk\b|লিংক)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Your credit card reward points worth Rs 7,850 expire today. Redeem now: http://rwd-pts.example | Reward points expire after 3 years, see the terms on the bank website |
| Reward points expiring tonight, click the link to convert to cash | I redeemed my loyalty points for a flight |
| আপনার রিওয়ার্ড পয়েন্টের মেয়াদ শেষ হচ্ছে, লিংকে ক্লিক করে টাকা নিন | রিওয়ার্ড পয়েন্ট দিয়ে বিল পরিশোধ করা যায় |

### R23. `bisp-welfare-fee`

- **Category:** Impersonation · **Weight:** 24 · **Options:** scheme: Advance-fee
- **Notes:** Impersonation, scheme Advance-fee. Pakistan. Source: BISP official news page (8171 only, no fee).
- **Plain language (English):** BISP messages come only from 8171 and the programme charges no fee. A message about BISP or Ehsaas money that asks for a fee, a link or a call is fraud.
- **Plain language (Bangla):** বিআইএসপি শুধু ৮১৭১ নম্বর থেকে বার্তা পাঠায় এবং কোনো ফি নেয় না। বিআইএসপি বা এহসাসের টাকার কথা বলে ফি, লিংক বা কল করতে বলা বার্তা প্রতারণা।

```js
/(\bbisp\b|\bbenazir\b|\behsaas\b|\b8171\b|بینظیر|احساس)[^]{0,120}?(\bfee\b|\bcharges?\b|\bsend\b|\bbhej(ein|o|en)\b|\bjazzcash\b|\beasypaisa\b|\blink\b|\bcall\b|فیس|بھیجیں)/iu
// unless (sentence guard): /(\bno fee\b|\bonly official\b|\bbudget\b|\bto 8171\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| BISP 8171: your payment of Rs 25,000 is approved. Send Rs 1,500 fee via JazzCash to release it | BISP says it charges no fee and 8171 is its only official number |
| Benazir program ki raqam aa gayi hai, survey fee bhejein is number par | The Benazir Income Support Programme budget was raised this year |
| Ehsaas new registration open, click the link and enter your CNIC | I checked my BISP eligibility by sending my CNIC to 8171 |

### R24. `vip-stock-group`

- **Category:** Investment / crypto · **Weight:** 22
- **Notes:** Investment / crypto. Source: FBI IC3 industry alert 2025-07-03 (investment clubs on messaging apps); I4C.
- **Plain language (English):** 'VIP' stock or IPO groups promising allotments or 'institutional accounts' with guaranteed profit lead to fake trading apps that never let you withdraw.
- **Plain language (Bangla):** গ্যারান্টিযুক্ত লাভসহ 'ভিআইপি' শেয়ার বা আইপিও গ্রুপ আপনাকে ভুয়া ট্রেডিং অ্যাপে নিয়ে যায়, যেখান থেকে টাকা তোলা যায় না।

```js
/(\bvip (group|club)\b|\binstitutional (account|trading)\b|\botc (account|trading)\b|\bipo allot(ment|ted)\b|\bblock trades?\b|\bstock (mentor|teacher)\b|\bfree (stock|trading) (class|course)\b)[^]{0,140}?(\bguaranteed\b|\bprofits?\b|\breturns?\b|\b\d{2,4}% ?\b|\bwhats ?app\b|\btelegram\b|\bjoin\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Join our VIP group for IPO allotment with guaranteed 300% profit | IPO allotment status can be checked on the registrar website |
| Exclusive institutional account access: 20% daily returns, join on WhatsApp | Block trades are large negotiated transactions reported by exchanges |
| Free stock class by our stock mentor, join the WhatsApp group now | Our book club VIP group meets on Fridays |

### R25. `instant-loan-nodocs`

- **Category:** Loan scam (new) · **Weight:** 16 · **Options:** context
- **Notes:** NEW category 'Loan scam' (context). Source: BB FCRPD 14/2026 (unlicensed loan apps).
- **Plain language (English):** 'Instant loan, no documents' apps can copy your contacts and photos and use them to harass you later. Borrow only from licensed banks and microfinance institutions.
- **Plain language (Bangla):** 'কাগজপত্র ছাড়া মিনিটে লোন' অ্যাপ আপনার কন্টাক্ট ও ছবি নিয়ে পরে হয়রানি করতে পারে। শুধু লাইসেন্সধারী ব্যাংক ও ক্ষুদ্রঋণ প্রতিষ্ঠান থেকে ঋণ নিন।

```js
/(\binstant (personal )?loan\b|\bloan in (5|10|15) ?min(utes)?\b|তাৎক্ষণিক লোন|সাথে সাথে লোন|মিনিটে লোন)[^]{0,80}?(\bno (documents?|paperwork|cibil|credit check)\b|\bwithout (documents?|cibil|collateral)\b|কাগজপত্র ছাড়া|জামানত ছাড়া|\bapk\b|\bdownload\b)/iu
// unless (sentence guard): /(\billegal\b|\bunregistered\b|\bnot registered\b|\bwarn)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Instant loan in 10 minutes, no documents, no CIBIL. Download our app | Instant loan apps not registered with RBI are illegal |
| মিনিটে লোন, কাগজপত্র ছাড়া, অ্যাপ ডাউনলোড করুন | The bank offers an instant loan to salary account holders after a credit check |
| Instant personal loan without collateral, install the APK | আমি গত মাসে ব্যাংক থেকে লোন নিয়েছি |

### R26. `gov-brand-nongov-link`

- **Category:** Phishing · **Weight:** 24
- **Notes:** Phishing; better implemented in analyzeUrl than as a text rule. Source: Rumor Scanner 2026-06-02; CERT-In CICA-2026-3492.
- **Plain language (English):** The message names a government service but the link does not end in the official government domain (.gov.bd, .gov.in, .gov.pk). Lookalike addresses are how these sites steal card details.
- **Plain language (Bangla):** বার্তায় সরকারি সেবার নাম আছে, কিন্তু লিংকটি .gov.bd দিয়ে শেষ হয়নি। দেখতে একই রকম ঠিকানা দিয়েই কার্ডের তথ্য চুরি করা হয়।

```js
/(\bbrta\b|\be-?challan\b|\bparivahan\b|\bbisp\b|\bnbr\b|\bpassport\b|\bincome tax\b|\bpm[- ]?kisan\b|বিআরটিএ|পাসপোর্ট)[^]{0,200}?https?:\/\/(?![^\s\/]*\.gov\.(bd|in|pk|lk|np)(?:[\/\s]|$))[^\s\/]*(gov|brta|challan|parivahan|bisp|tax|passport|kisan)[^\s\/]*\.(?!gov\.)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| BRTA fine notice: pay at https://bspbrta-govfee.example.sbs/bd | BRTA services are at https://bsp.brta.gov.bd/ |
| E-challan unpaid, see https://echallan-parivahan.example.top/pay | Check your challan only on https://echallan.parivahan.gov.in |
| Passport renewal fee due: https://epassport-gov.example.xyz | Apply for a passport at https://www.epassport.gov.bd |

### R27. `abuse-tld-brand-host`

- **Category:** Phishing · **Weight:** 20
- **Notes:** Phishing; link engine. Source: Rumor Scanner 2026-06-02 (.sbs, .cfd, .top, .icu, .online, .cc, .vu).
- **Plain language (English):** The link puts a bank, wallet or government name on a cheap throwaway domain ending (.sbs, .top, .cfd and similar). Real services use their own domains.
- **Plain language (Bangla):** লিংকে ব্যাংক, ওয়ালেট বা সরকারের নাম আছে, কিন্তু ঠিকানা শেষ হয়েছে সস্তা ডোমেইনে (.sbs, .top, .cfd ইত্যাদি)। আসল প্রতিষ্ঠান নিজেদের ডোমেইন ব্যবহার করে।

```js
/https?:\/\/[^\s\/]*(bkash|nagad|rocket|brta|bisp|challan|sbi|hdfc|icici|jazzcash|easypaisa|esewa|khalti|gov)[^\s\/]*\.(sbs|cfd|top|icu|xyz|click|help|one|vu|cc|online|live|shop|buzz|rest|lol)(?=[\/\s:]|$)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| Claim your reward: https://bkash-bonus.example.sbs/claim | https://www.bkash.com/en/customer-service/avoid-fraud |
| Pay now: http://nagad-refund.top | Visit https://nagad.com.bd for offers |
| Fine: https://brtacar-govfee.cfd/bd | The shop at https://teashop.top sells green tea |

### R28. `telegram-task-prepaid`

- **Category:** Job / recruitment · **Weight:** 22
- **Notes:** Job / recruitment; extends task-jargon. Source: BSS 2025-12-05 (CID task-scam arrest); FTC 2025-08-14.
- **Plain language (English):** Task apps invent a 'negative balance', 'prepaid task' or 'low credit score' so you deposit more before you can withdraw. You will not get the money back.
- **Plain language (Bangla):** টাস্ক অ্যাপ 'নেগেটিভ ব্যালান্স', 'প্রিপেইড টাস্ক' বা 'ক্রেডিট স্কোর কম' বলে আরও টাকা জমা দিতে বলে। জমা দিলেও টাকা ফেরত পাবেন না।

```js
/(\bprepaid task\b|\bmerchant task\b|\bwelfare task\b|\bvip task\b|\bnegative balance\b[^]{0,60}?\b(recharge|deposit|top ?up|clear)\b|\bcredit score\b[^]{0,30}\b(withdraw|low)\b|\bclear (the )?(negative|balance)\b|\breset (the )?account\b[^]{0,40}\b(fee|deposit)\b)/iu
```

| Should match (invented) | Should not match (invented) |
|---|---|
| To withdraw you must complete the prepaid task by depositing 5,000 taka | My prepaid mobile balance is low |
| Your account shows a negative balance; recharge to clear it before withdrawal | The bank reported a negative balance after the fee |
| Your credit score is too low to withdraw, pay 2000 to restore it | Credit score affects your loan interest rate |
