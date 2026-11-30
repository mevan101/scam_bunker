# Competitor teardown: consumer scam and misinformation checkers

Prepared 30 November 2026 for Scam Bunker contributors. It looks at the tools an ordinary person might use instead of Scam Bunker, what makes the best of them trusted and easy, and where Scam Bunker is weaker today. It complements [LANDSCAPE.md](LANDSCAPE.md), which covers open-source projects, datasets, models and accuracy methods (Cofacts and CheckMate appear there as projects; here they appear only for their user experience). No code has been changed.

How the facts were checked:
- **[tested]** means checked live in this session: the live Scam Bunker site was driven in a real browser, and its rule engine and Simple-mode copy were run directly with `node` on invented messages.
- **[docs]** means read this session on the vendor's or agency's own page.
- **[review]** means read this session in an independent or third-party review. Two AV-Comparatives reviews were **commissioned by the vendor**, which is noted where they are cited.
- **[verify]** means from a secondary source or memory; confirm before relying on it.
- Vendors change products often. Every fact here is as of 30 November 2026.

Research tools: Firecrawl search and scrape, TinyFish fetch and browser automation. Agent Reach was tried as asked: its GitHub search worked (used for section 1.3); its Reddit, YouTube and generic web channels were blocked by this sandbox's network proxy, so Reddit threads were read through TinyFish instead and no YouTube transcripts were used.

---

## Contents

1. [Comparison matrix](#1-comparison-matrix)
2. [Ten patterns that make the best tools trusted and easy](#2-ten-patterns-that-make-the-best-tools-trusted-and-easy)
3. [Where Scam Bunker is weaker or confusing today](#3-where-scam-bunker-is-weaker-or-confusing-today)
4. [Ten improvements, in priority order](#4-ten-improvements-in-priority-order)
5. [Source index](#source-index)

---

## 1. Comparison matrix

### 1.1 Access, inputs, languages and speed

| Tool | How you reach it | Inputs | Languages (Bangla?) | Speed | Price and sign-in |
|---|---|---|---|---|---|
| **Scam Bunker** | Website (static, works on any phone), local app | Text, link, photo or screenshot (image forensics only, no text read from it), video. QR codes are promised on the home page but not decoded **[tested]** | Interface English only (`<html lang="en">`, no language switch). Rules read English, Bangla script and Banglish **[tested]** | About 3 seconds, on device **[tested]** | Free, no account, no install |
| **Norton Genie** | iOS and Android app; `genie.norton.com` now redirects to the paid Norton 360 "AI-powered Scam Protection" page **[tested]** | Pasted text or a screenshot of a text, email, post or website **[docs]** | App only in the US, UK, Ireland, Australia and New Zealand **[review: ZDNet]** | "In seconds" **[docs]** | Free per the FAQ; the web entry point now leads to paid plans from $23.99 first year **[tested]** |
| **Bitdefender Scamio** | Web chat, WhatsApp, Messenger, Discord **[docs]** | Text, links, QR codes, pictures and screenshots; or a description of what happened **[docs]** | "Can comprehend input in any language, yet it responds exclusively in English" **[docs]** | Most replies "within seconds" (AV-Comparatives, commissioned) **[review]** | Free, but needs a Bitdefender account: "To unlock real-time analysis and handy tips, create a free Bitdefender account" **[tested]** |
| **Trend Micro ScamCheck** (Scam Check feature) | Android and iOS app; share sheet from other apps **[review: AV-Comparatives, commissioned]** | Text (350-character limit, longer text is truncated), screenshots and PDFs, phone numbers, URLs, video links on Facebook, TikTok and X (not YouTube) | English, Chinese, French, German, Japanese; follows the phone's language | Shows "This could take a few minutes. Feel free to leave this screen and I'll notify you" | Account and 30-day trial required; Scam Check stays free after the trial |
| **F-Secure Text Message Checker / Link Checker** | Web page, no account **[docs]** | Sender (256 characters) and message (2,048 characters); separate link and shop checkers | Non-English messages are machine-translated (AWS Translate); "working hard to support more languages" **[docs]** | Not stated | Free; must tick "I have read and accept the privacy policy" before checking |
| **Malwarebytes Scam Link Check / Scam Guard / ChatGPT app** | Web link checker; Scam Guard chat in the apps; "@Malwarebytes" inside ChatGPT **[docs]** | Links (web); text, emails, phone numbers, screenshots (Scam Guard and ChatGPT app) | English **[verify]** | "Instant" **[docs]** | Link Check free; Scam Guard bundled with Premium from $29.99/year and usable with the free apps **[review: PCMag]**; ChatGPT app needs a ChatGPT sign-in |
| **Google: Messages Scam Detection, Chrome Enhanced Protection** | Built into Google Messages and Chrome; nothing to visit **[docs]** | Incoming SMS, MMS and RCS from non-contacts; web pages (tech-support scams) | Messages: "English first in the U.S., U.K. and Canada" (March 2025 launch) **[docs]** | Real time, on device | Free; on by default in Messages for non-contacts |
| **Microsoft Edge Scareware blocker** | Built into Edge, a toggle in Settings **[docs]** | Full-screen pages, compared visually to known scam pages | Language-independent (computer vision on the page) **[docs]** | Real time | Free; some users could not find the toggle after the update ("Maybe it's a regional thing") **[review: Reddit r/MicrosoftEdge]** |
| **Truecaller** | Android and iOS app; web "Scam Checker" search **[docs]** | Phone numbers, URLs; incoming calls and SMS | Many app languages; widely used in South Asia **[verify Bangla UI]** | Real time | Free with ads; Premium removes ads and adds "Max Protection" |
| **ScamAdviser** | Website, app, browser extension **[docs]** | Website, phone, crypto wallet, IBAN **[tested]** | 15 interface languages, no Bangla **[tested: language menu]** | Seconds | Free; affiliate links on article pages |
| **Get Safe Online "Check a website" and "Ask Silver"** (UK) | Website; Ask Silver also on WhatsApp **[docs]** | Website addresses only ("cannot check shortened links... e-mail addresses"); Ask Silver takes screenshots | English | "Within seconds" | Free, "No sign up required" |
| **Scamwatch** (Australia, ACCC) | Website and report form **[docs]** | Reports, not checks | English **[verify translated pages]** | n/a | Free |
| **Report Fraud** (England, Wales, Northern Ireland; replaced Action Fraud in December 2025) and **7726** | Website, phone; forward a scam text to 7726 **[docs]** | Reports of suspicious messages, and crime reports | "Other languages" page **[docs]** | n/a | Free; a crime report gets a reference number |
| **ScamShield** (Singapore) | App, 1799 helpline (24/7), WhatsApp alert channel **[docs]** | Numbers, messages (including screenshots from SMS, WhatsApp, Telegram), links; calls | English **[verify other national languages]** | Not stated | Free, government |
| **CheckMate** (Singapore, volunteers) | WhatsApp number **[docs]** | Text, links, screenshots, images | English **[verify]** | "Takes 1-2 minutes" **[docs]** | Free: 5 checks a month, 20 after referring three people **[docs]** |
| **Cofacts** (Taiwan) | LINE bot and website **[docs]** | Forwarded text; images and video not supported for reporting (per its own tutorial) | Traditional Chinese | Instant when an earlier reply exists; otherwise waits for volunteers | Free, open source |
| **Sanchar Saathi / Chakshu** (India, DoT) | Website and app **[docs]** | Reports of suspected fraud calls, SMS and WhatsApp messages, with an optional screenshot | AI assistant answers in 22 Indian languages; its live counter showed 62 of 83,472 questions answered in Bengali **[docs]** | n/a | Free; OTP verification of your own number and your name are required to report |
| **Bangladesh** | No national "check it" tool found. Rumor Scanner takes fact-check requests on WhatsApp **[docs]**; bKash fraud helpline 16247, 999, CID Cyber Police Centre, PCSW, BTRC complaint box for reporting (as listed in our own `public/guide.html`) | Fact-check requests; reports | Bangla | Hours to days (human fact-checkers) **[verify]** | Free |

### 1.2 Explanation, advice, reporting, privacy and accuracy

| Tool | Result wording and explanation | Uncertainty shown how | Advice | Reporting hand-off | Privacy | Accuracy claims and evidence |
|---|---|---|---|---|---|---|
| **Scam Bunker** | Large plain verdict ("This is very likely a scam"), a one-line scheme ("It matches a phishing message (an attempt to steal your login, card or codes)"), 3 to 5 reasons, each with a strength word and the quoted words **[tested]** | "We couldn't tell from this alone" exists but is used only when the input is empty; one word such as "hello" gets "No warning signs found, but stay careful" **[tested]** | Tailored checklist by scheme | Simple mode links only econsumer.gov and Google Safe Browsing. Country routes (Bangladesh, UK, US, Australia, India and others) exist but only in Investigator mode (Corroborate, Where to report) and in the Guide | On device; nothing uploaded. The "Ask Claude about this" button sends the full message text to claude.ai with no warning at the button | None published. A benchmark is planned (LANDSCAPE.md section 4) |
| **Norton Genie** | Labels legitimate, malicious or suspicious and names the scam type; "More details" summarises how the scam works **[review: ZDNet]** | FAQ: "Genie will not always be able to determine if a message is a scam. In such cases, it will provide advice on the next steps" **[docs]** | Next steps; follow-up chat | Feedback board only | Cloud | "Trained on millions of scam messages"; Safe SMS "up to 10x better scam detection" from internal testing **[docs]**. PCMag: an obvious scam email got "Good news! No red flags on this one." and two phishing links got no firm answer; ZDNet: a sextortion email passed because its Bitcoin link "was seen as legitimate" **[review]** |
| **Bitdefender Scamio** | "Likely a scam", with red flags listed **[review: PCMag]** | Conversational | Safety tips; "Explain Scamio like I'm 5" positioning **[docs]** | Rate the experience; feedback email | Cloud, account required | PCMag found it caught scam emails and a phishing link, but asked why, it said only "The link is associated with known malicious activity" and pointed to three general articles **[review]**. AV-Comparatives (commissioned) states detection and false-positive rates were "outside its scope" **[review]** |
| **Trend Micro ScamCheck** | One label (Safe, No scam intent, Caution, Scam, Unknown, No information found, Beware of charges, Suspected crank call) plus a short paragraph. Example: "Scam. This is a typical 'Hi Mum' impersonation scam attempt." **[review]** | "Caution" for low-confidence results. AV-Comparatives found "Unknown" shown next to "No security risks detected", which "may give the user a false sense of security" | Specific: "Do not click the link, do not message the number... Block the sender immediately" | "Share" and "Report"; phone results offer Call, Message, Block, Report. After a report, only "Thanks for your feedback", with no word on what happens next | Cloud; reviewers advise reading the privacy policy first | Commissioned review: "reliable detection" in most scenarios, no rates published; spelling errors and inconsistent labels found and fixed before publication |
| **F-Secure** | Safe or harmful scam text, by AI **[docs]**; PCMag saw "a scam may be afoot" with advice to take care if replying **[review]** | Beta label; "Rate the result" step is part of the three-step flow | FAQ on spotting smishing | FAQ explains Android "Report spam", iPhone "Report Junk", and 7726 in the UK and US | States what it collects (content, sender, region, language), anonymises within a month, keeps only the verdict and justification for training **[docs]** | "Superb efficiency" **[docs]**. A paid F-Secure suite scored 88% in an AV-Comparatives phishing test with zero false positives, per a secondary source **[verify]** |
| **Malwarebytes** | "Get the result, along with guided next steps" **[docs]** | Not documented | Long, specific FAQ ("Is HTTPS enough to know a website is safe? No.") | Submit to Malwarebytes from ChatGPT; links to FTC and OLAF | Scam Guard removes personal information before analysis and deletes chats after two hours **[docs]** | Volume figures ("5B+ links scanned every day"), not accuracy. Paid Premium: 87% with one false positive in an AV-Comparatives test, per a secondary source **[verify]** |
| **Google Messages Scam Detection** | Warning of a "likely scam" inside the conversation **[docs]** | Warning, not a verdict; can be dismissed | Implicit | One tap: "dismiss or report and block the sender"; a report shares "only sender details and recent messages with that sender" with Google and carriers **[docs]** | On device | Google-funded third-party comparison of phones (Leviathan) **[docs]**; no detection rates |
| **Edge Scareware blocker** | Exits full screen, mutes audio, shows a warning with a thumbnail of the page **[docs]** | User chooses "close the page or continue" | Tells users they can always press and hold Esc | Feedback form opens pre-filled with context and a screenshot; users can also report false alarms **[docs]** | Local model; "does not capture or send screenshots unless you choose to include one" **[docs]** | "Edge blocked five times more scams on average than it blocked just three years earlier" (volume) **[docs]** |
| **Truecaller** | Red screen "spam or fraud", green "Verified Caller ID", purple "priority" **[docs]** | Colour plus words | "Do not answer" | Community spam reports; "Not Spam" corrections | Cloud, crowdsourced | Explains false-positive handling: labels need reports "from a wide, diverse community", owners can request review **[docs]** |
| **ScamAdviser** | Trust Score 1 to 100 in five bands, each with "What it means" and "What you should do" **[docs]** | "It is not a verdict — it is a risk indicator"; a full "Honest Limitations" table (brand-new scam sites, long cons, score changes, country-specific legitimacy) **[docs]** | Per band, e.g. 41-60 "Caution Recommended... Verify the physical address... search '[brand] reviews'" | Report a scam; site owners can claim and dispute | Not relevant to the user's own data | "We acknowledge that false positives exist"; no rates published **[docs]** |
| **Get Safe Online** | Trust score (ScamAdviser engine) **[docs]** | Says what it cannot check | Report link | Page still says "report it to Action Fraud... www.actionfraud.org.uk", although Report Fraud replaced Action Fraud **[docs]**. A reminder that report routes go stale | "No information that can identify you personally is transferred, collected or stored" **[docs]** | None |
| **Scamwatch** | n/a | n/a | "Let's make one thing clear: there's no shame in getting scammed." Five numbered steps, including "stop sending money", IDCARE, follow-up scams ("1 in 3 victims of a scam have been scammed more than once"), and emotional support lines **[docs]** | The report form is the product | n/a | n/a |
| **Report Fraud** | n/a | n/a | Triage first: "If... you have not lost money or responded, you should choose this report"; otherwise a crime report **[docs]** | Crime reference number and email updates | n/a | n/a |
| **ScamShield** | Says whether it is from "a verified source like registered businesses and the government", "similar to known scam messages", or "reported" by "other scam-spotters in the community" **[docs]** | Three kinds of evidence named separately | "Check before you act"; a separate "I've been scammed" path with four steps **[docs]** | "If it looks like a scam, ScamShield will also automatically report the relevant information to authorities" **[docs]** | Government; reports go to authorities | "Can accurately verify" **[docs]**; no rates |
| **CheckMate** | Example: "This is a scam. The message pretends to be from XYZ Bank... the link provided is not a legitimate bank domain... Do not click the link and delete the message immediately." **[docs]** | Volunteers review every AI reply; "In the rare cases (currently <2%) where the majority deem the response unacceptable, CheckMate sends out a correction" **[docs]** | In the reply | None found | OpenAI models with web search, screenshot and link-scan tools **[docs]** | The <2% correction rate is the only published quality figure in this survey that comes from human review of real replies |
| **Cofacts** | Volunteer replies, each tagged "contains false information", "contains true information", "contains personal opinion" or "not in scope", with sources **[docs]** | Several replies can disagree and all are shown; readers vote replies up or down with a reason | In the reply | n/a | Messages are public in the database | No claim; community voting |
| **Sanchar Saathi / Chakshu** | n/a (reporting) | n/a | Category list of common frauds (impersonation of DoT/TRAI, police, KYC, fake customer care, job/loan/lottery offers, sextortion) helps people recognise what they got **[docs]** | The report itself; "61.79 lakh" actions taken **[docs]** | The chatbot warns: "Do not share OTP, Aadhaar, passwords or bank details" **[docs]** | Counts of actions, not accuracy |

### 1.3 What the matrix says

- **Nobody publishes accuracy with false-alarm rates.** Vendors quote volumes ("5B+ links"), internal comparisons ("up to 10x better") or commissioned reviews that explicitly leave detection and false-positive rates out. The independent spot checks that do exist (PCMag, ZDNet) found misses on obvious scams. CheckMate's "<2% corrected after volunteer review" is the only quality figure grounded in reviewing real answers. A small, honest, published benchmark (LANDSCAPE.md section 4) would be a real differentiator, not a nice-to-have.
- **Privacy is Scam Bunker's clearest lead.** Only Google Messages, Edge and Scam Bunker analyse on the device. Scamio and Trend require an account; F-Secure, Malwarebytes and CheckMate send content to a server.
- **Screenshots are the main input everywhere else.** Genie, Scamio, Trend, ScamShield, CheckMate and Ask Silver all read the text in a screenshot. Scam Bunker accepts a screenshot but only runs image forensics on it.
- **Reaching people where the message arrived** (WhatsApp, LINE, the share sheet, the messaging app itself) is how the most-used tools grow. Scam Bunker is a web page only.
- **No tool serves Bangla well.** Scamio understands any language but answers in English; Trend supports five languages, none South Asian; Sanchar Saathi offers Bengali but received 62 Bengali questions out of 83,472. A GitHub search through Agent Reach for "bangla scam detection", "bkash fraud", "bangla phishing sms" and "bengali smishing" returned only student and research projects with 0 or 1 stars and no public checker. Bangladesh has reporting channels but no consumer checker. This is the gap Scam Bunker was built for, and it is still open.

---

## 2. Ten patterns that make the best tools trusted and easy

Each pattern has an example from a competitor, the source, and a note on whether Scam Bunker already does it.

**1. Name the scam in one sentence, then say what to do in the next.**
Trend Micro: "Scam. This is a typical 'Hi Mum' impersonation scam attempt." followed by "Do not click the link, do not message the number, and do not send any money or personal information. Block the sender immediately." (AV-Comparatives, commissioned, 2026). CheckMate follows the same shape.
Scam Bunker: already does this well ("This is very likely a scam. It matches a phishing message... Don't pay, don't click any links and don't reply.").

**2. Keep "we don't know" separate from "safe".**
AV-Comparatives criticised Trend Micro for showing "Unknown" next to "No security risks detected" because it "may give the user a false sense of security". ScamAdviser's middle band is "Caution Recommended: Mixed signals. The site is neither clearly safe nor clearly dangerous." Norton's FAQ: "Genie will not always be able to determine if a message is a scam." CheckMate's category list includes "unsure" (LANDSCAPE.md 1.1).
Scam Bunker: has the state ("We couldn't tell from this alone") but almost never uses it (section 3, items 1 and 2).

**3. Pair every level with an action.**
ScamAdviser's score table has three columns: score, "What It Means", "What You Should Do", for example 21-40 "Likely Unsafe... Avoid transactions. Search for independent reviews... Check the business on Companies House or equivalent." Truecaller's red screen says "Do not answer."
Scam Bunker: the risk word ("Scam risk: Very high") is not tied to an action; the actions are tied to the verdict, which works, but the "Low" level has no clear action beyond "stay careful".

**4. Say plainly what the tool cannot do.**
ScamAdviser publishes an "Honest Limitations" table: brand-new scam sites, long cons, score changes, "a business may be fully legitimate in its home jurisdiction but not registered or recognised in yours". Get Safe Online lists what it cannot check ("Shortened links... E-mail addresses").
Scam Bunker: the README has a Limitations section, but the Simple-mode result does not tell the user what was not checked (for example, that the text in a screenshot was not read).

**5. Meet people inside the app where the message arrived.**
Scamio and CheckMate live on WhatsApp; Cofacts on LINE; Ask Silver and Rumor Scanner take WhatsApp messages; Trend accepts content from the phone's share sheet ("transferring images directly to Scam Check... without requiring manual copying"); Google and Edge need no visit at all.
Scam Bunker: web only. The PWA manifest has no `share_target`, so it cannot appear in the Android share sheet.

**6. Make the screenshot the default input.**
Genie: "copy and paste or upload a screenshot". ScamShield: "For message checks, you can upload message screenshots from SMS, WhatsApp, and Telegram." Trend and CheckMate likewise.
Scam Bunker: "Add a screenshot or photo" is offered, but no text is extracted (section 3, item 3).

**7. One tap from verdict to report, with the right destination.**
Google Messages: "dismiss or report and block the sender". Trend phone results: "Call / Message / Block / Report". Edge opens a feedback form "pre-filled with relevant context". ScamShield goes furthest: a likely scam is reported to the authorities automatically. Report Fraud triages first: "If... you have not lost money or responded, you should choose this report."
Scam Bunker: a generic "report the message in the app it came from" plus econsumer.gov; the country-specific routes it already has are hidden in Investigator mode (section 3, item 5).

**8. A separate, shame-free path for people who already paid.**
Scamwatch opens: "Let's make one thing clear: there's no shame in getting scammed. It can happen to any of us." Then: "If you're not sure if you're being scammed, stop sending money", a free recovery service (IDCARE), a warning that "1 in 3 victims of a scam have been scammed more than once", and support lines. ScamShield's home page has a card "Get help – I've been scammed". The Bangladesh guidance we found starts with the clock: call the MFS helpline at once and save transaction IDs (secondary source, CrimesBD).
Scam Bunker: one bullet, "Already paid or shared details? Contact your bank or payment provider now, change your passwords, and report it." with a link to econsumer.gov.

**9. Ask "was this right?" and close the loop.**
F-Secure makes "Rate the result" step 3 of its flow; Genie and Trend ask "Was this helpful?"; Edge lets users report false alarms "to reduce false positives"; Truecaller lets people tap "Not Spam". The failure mode is Trend's, where a report returns only "Thanks for your feedback" with no word on what happens. CheckMate shows the good version: volunteers review answers and send corrections.
Scam Bunker: no feedback on a result.

**10. State privacy at the moment of input, specifically.**
F-Secure lists what it collects, that personal data "is anonymized within a month", and that only "the verdict... and the justification" are kept for training. Malwarebytes: chats are "automatically deleted" after "up to two hours". Get Safe Online: "No information that can identify you personally is transferred". Sanchar Saathi warns before you type: "Do not share OTP, Aadhaar, passwords or bank details."
Scam Bunker: the strongest promise of any tool ("Everything is checked on your device; nothing is uploaded"), but the "Ask Claude about this" button breaks it silently (section 3, item 6).

---

## 3. Where Scam Bunker is weaker or confusing today

All items below were seen on the live site (https://mevan101.github.io/scam_bunker/) or by running `public/scam.js` and `public/simple.js` with `node` on invented messages, on 30 November 2026.

**1. The headline contradicts the reasons.** An invented parcel text ("Your parcel is on hold. Scan the QR code to pay the 1.99 redelivery fee.") scores 15 and gets the title **"No warning signs found, but stay careful"** and the sub-line **"None of the scam or manipulation patterns we know matched."** Directly under it, "Why we think so" lists a reason labelled **"Warning sign"**: "Texts about a parcel that can't be delivered unless you pay a small fee are a common scam." The same happens with an invented Bangla "free visa" job offer. The verdict copy for `No strong red flags` (`public/simple.js`, `VERDICTS` and `verdictCopy`) does not look at the reasons it sits above.

**2. Too little input still gets a reassuring answer.** Typing **"hello"** returns "No warning signs found, but stay careful", "Scam risk: Low", and a "Check it yourself" button **"Look for existing fact-checks of this claim"** for the word "hello". The honest state, "We couldn't tell from this alone", is only reached when the box is empty (`public/scam.js` line 397).

**3. Screenshots and QR codes are promised but not read.** The home page says: "Paste a message, link, phone number or email, or add a **screenshot**, photo, video or **QR code**." No OCR or QR intake adapter is registered (`grep` finds only the comment "Others (OCR, QR, email headers, phone) register through ScamBunker.registerIntake"). A screenshot of a scam SMS goes to image forensics, so the user gets reasons about photo metadata, not about the message. Most competitors treat the screenshot as their main input.

**4. A common Bangla scam phrasing is missed.** An invented job-and-visa message asking the reader to pay a "medical and processing fee" with "বিকাশ করুন" ("send by bKash") scored 12, "Scam risk: Low". The fee rule needs a "send" verb from `BN_SEND` (`পাঠান`, `জমা দিন`, `send koren`...), and "বিকাশ করুন", "নগদ করুন" and similar verb-from-brand forms are not in it. The exact Bangla bKash PIN/OTP message we tried was caught correctly ("This is very likely a scam", "Very high"), and a genuine-looking OTP notice was correctly left alone, so the Bangla rules are good where they apply. This is one invented example, not a measured rate; it is a lead for the benchmark.

**5. Reporting advice in Simple mode is generic and not local.** For the bKash PIN scam the "What to do now" list says **"Worried about your account? Open the official app, or type the company's address yourself, or call the number on the back of your card."** (a card, for a mobile-money wallet) and **"Report a scam (econsumer.gov, many countries)"**. The Guide promises more: "The *What to do now* list links to the right places for the kind of message you checked", and lists bKash 16247, CID Cyber Police Centre, PCSW, BTRC and Bangladesh Bank. Those routes, and routes for the UK, US, Canada, Australia and India, already exist in `public/corroborate.js` but appear only in Investigator mode under Tools, Corroborate, Where to report.

**6. "Ask Claude about this" sends the message without saying so.** The footer reads "Checked in your browser. **Nothing was uploaded.** For a second opinion, ask Claude." The button beside it puts the full case (message text, links, phone numbers, page text) into a `claude.ai/new?q=` URL and opens it (`handoff()` in `public/app.js`). Nothing at the button says the text will leave the device, go to a third party, and sit in the browser history inside the URL. Every competitor that sends data says so first (F-Secure even requires a checkbox).

**7. Duplicate report items, one with a meaningless label.** The "Bank text message" example shows both **"Report the website so browsers can warn other people. Report a phishing site to Google"** and **"If the link looks fake, report it to Google so browsers warn other people. Open"**. Both go to the same Google page; the second link is labelled only "Open" (added by `public/corroborate.js` through `addActions`, which `plainActions` de-duplicates by text, not by link).

**8. No path for someone who has already lost money.** The person most in need, who already paid or shared a code, gets one bullet at the end of a list written for someone deciding whether to reply. There is no "I already paid" entry on the home page or the result, no "stop sending money", no warning about recovery scams in Simple mode except when the message itself is a recovery scam.

**9. English-only interface for a Bangla-first mission.** MISSION.md names Bangladesh and Bangla first, and the rules read Bangla, but every word of the interface, verdicts and advice is English (`<html lang="en">`, no language switch). A Bangla speaker who pastes a Bangla scam gets an English answer, which is exactly the Scamio limitation ("responds exclusively in English").

**10. No way to say "this is wrong".** There is no feedback on a result, so false alarms on genuine bank and bKash notices (the biggest risk, LANDSCAPE.md 4.1) cannot be reported by the people who see them.

Smaller points:
- "For a second opinion, ask Claude." uses a brand name with no explanation of what Claude is or what it costs. A first-time visitor cannot tell it is an outside service.
- The risk word and the verdict can disagree in tone: "Scam risk: Low" sits beside reasons tagged "Warning sign" (item 1).
- The tour opens automatically on the first visit and covers the bottom-right corner of the page; it is skippable and keyboard accessible, which is good, but on a 390px phone it competes with the input for attention [not measured on a phone in this session].
- "Check it yourself" is empty for mobile-money scams. For bKash, Nagad and Rocket the useful self-check is "call the official helpline from the number in the app", which is not offered.

Where Scam Bunker is already ahead: on-device privacy, no account, about 3 seconds to an answer, reasons that quote the exact words with a strength label, Bangla and Banglish rules, and an Investigator mode that no consumer competitor has. None of the competitors shows its reasons as precisely.

---

## 4. Ten improvements, in priority order

Ordered by harm avoided for an ordinary person, then by effort. Each is sized for one engineer in a few days or less, in its own branch, and follows AGENTS.md (zero dependencies, Simple and static modes, WCAG 2.2 AA, tests in `test/`, invented examples only).

### 1. Make the headline agree with the reasons

Change the Simple-mode copy so that `No strong red flags` with at least one reason of weight `moderate` or higher no longer says "No warning signs found".
- New title: "We found a warning sign, but not enough to call it a scam" (tone `warn`, word "Warning"); sub-line: "Check it through a channel you trust before you pay, click or reply."
- Keep "No warning signs found, but stay careful" only when every reason is `ok` or `info`.

Acceptance criteria:
- The invented parcel-QR message above renders the new title, and the "Scam risk" word is at least "Medium".
- A unit test in `test/` runs `verdictCopy` and `plainReasons` together and fails if any result shows "No warning signs found" alongside a reason weighted `moderate`, `strong` or `proof`.
- The five sample chips still give the same verdicts as before.

### 2. An honest "too little to judge" result

When the input is text only, has fewer than about six words, and contains no link, phone number, email, wallet or handle, show `Insufficient evidence` ("We couldn't tell from this alone") instead of `No strong red flags`. Do not offer "Look for existing fact-checks of this claim" when the claim is shorter than six words.

Acceptance criteria:
- "hello", "ok" and "call me" return "We couldn't tell from this alone" with the action "Paste the whole message, or add a screenshot of it."
- "Hi Mum, this is my new number" still returns "This looks like a scam" (short but rule-matched).
- No fact-check button appears for inputs under six words.
- The threshold is a named constant with a test.

### 3. Local "Where to report" in Simple mode, Bangladesh first

Reuse the route list in `public/corroborate.js` (move the data into `public/shared/` if needed so both modes read it). Pick the country from `Intl.DateTimeFormat().resolvedOptions().timeZone` (for example `Asia/Dhaka` means Bangladesh), show it as "Reporting in: Bangladesh (change)", and remember the choice (localStorage in try/catch). For mobile-money categories, put the provider helpline first (bKash 16247; add Nagad and Rocket numbers only after confirming them on the providers' own sites). De-duplicate actions by link, and never label a link "Open".

Acceptance criteria:
- With the time zone set to `Asia/Dhaka`, the bKash PIN example shows bKash 16247, CID Cyber Police Centre and BTRC in "What to do now", and does not mention "the number on the back of your card".
- With `Europe/London`, it shows Report Fraud and 7726; econsumer.gov appears only when the country has no routes.
- The bank-SMS example shows one Google report item, with a descriptive link label.
- Each route carries a "last checked" date in the data file, and a test fails if any date is older than 12 months (Get Safe Online still points to Action Fraud a year after it was replaced).
- Works in static mode with no `/api`.

### 4. Catch "send by bKash" phrasing in the Bangla rules

Add verb-from-brand forms to `BN_SEND` in `public/scam.js` (for example "বিকাশ করুন", "বিকাশ করে দিন", "নগদ করুন", "রকেট করুন", "bkash koren", "bikash koren"), with `unless` guards for genuine provider warnings.

Acceptance criteria:
- An invented job-and-visa message asking for a processing fee "বিকাশ করুন" returns "Likely scam" or "Scam".
- An invented genuine notice ("আপনি ৫০০ টাকা বিকাশ করেছেন... কখনো পিন শেয়ার করবেন না") stays below "Suspicious".
- New cases are added to `test/run.js`; `npm test` passes. All fixtures are invented and contain no real phone numbers.

### 5. Say what leaves the device before "Ask Claude"

Before the handoff opens claude.ai, show a small dialog: "This sends the message text, links and any numbers in it to claude.ai, a service run by Anthropic. It will be in your Claude history and in this browser's history. Your Claude plan applies." Offer "Remove phone numbers, emails and names first" (on by default) and "Send" or "Cancel". Rename the button "Get an AI second opinion (opens claude.ai)".

Acceptance criteria:
- No network navigation happens until the user presses "Send".
- With the removal option on, phone numbers and email addresses in the invented sample are replaced by placeholders in the prompt.
- The footer line no longer says "Nothing was uploaded" after a handoff in the same session; it says "You sent this case to claude.ai."
- The dialog is keyboard accessible, traps focus, and passes axe in both themes.

### 6. "I already paid or shared a code" path

Add a button on the home page and on every result: "Already paid or shared a code?". It opens a short, shame-free panel modelled on Scamwatch and ScamShield: "It can happen to anyone." Then numbered steps: stop sending money; call your bank or mobile-money provider now (country route from item 3); save screenshots, transaction IDs and numbers; report (country route); "Anyone who offers to get your money back for a fee is running a second scam."

Acceptance criteria:
- Reachable in one tap from the home page without checking anything first.
- Steps use the country from item 3; Bangladesh shows the bKash 16247 and 999 routes.
- No blame words ("you should have", "careless") in the copy; reviewed against `docs/DESIGN.md` tone.
- Works offline and in static mode.

### 7. Decode QR codes, or stop promising them

Register an intake adapter (`public/qr.js`, via `ScamBunker.registerIntake`) that uses `BarcodeDetector` where the browser has it, and sends the decoded link through the normal link checks, with the note "We read this link from the QR code: ...". Where `BarcodeDetector` is missing, say so ("This browser can't read QR codes yet. Type or paste the link under the code.") rather than running image forensics silently. If the adapter cannot ship soon, remove "or QR code" from the home-page sentence until it does.

Acceptance criteria:
- A generated test image of a QR code pointing to an invented look-alike domain returns a link-based verdict in Chromium.
- In a browser without `BarcodeDetector`, the result says the code could not be read; no spinner is left running.
- E2E test added in `test/e2e/` for both modes.

### 8. Read the text in screenshots

Register an OCR intake adapter (`public/ocr.js`) using tesseract.js loaded from a CDN only when an image is dropped (as LANDSCAPE.md item 4 proposes), English first. Show the extracted text in an editable box ("We read this text from your screenshot. Fix anything we got wrong, then check again."), then run the rules on it, while keeping image forensics. Add Bangla (`ben`) only after measuring it on the benchmark.

Acceptance criteria:
- An invented phishing-SMS screenshot generated at test time returns text-based reasons quoting the message.
- The download size is stated before the first OCR run ("This downloads about N MB once").
- If OCR fails, the result says "We couldn't read the text in this picture. Paste the text instead." and no spinner is left running.
- Nothing is uploaded; verified by blocking all network requests except the CDN script in the E2E test.

### 9. Bangla interface for Simple mode

Move all Simple-mode strings (verdict titles and sub-lines, section headings, action texts, buttons, the home page sentence, privacy line, errors) into a strings table with English and Bangla, and add an "English | বাংলা" switch in the top bar. Default to Bangla when `navigator.language` starts with `bn`. Set `<html lang>` to match. Use plain, everyday Bangla reviewed by a native speaker; keep brand names (bKash, Nagad) in their usual script.

Acceptance criteria:
- Switching language changes every visible Simple-mode string, including a result already on screen, without re-running the check.
- `lang="bn"` is set when Bangla is on; axe passes in both themes; text fits at 390px.
- A test fails if any key in the English table is missing from the Bangla table.
- Investigator mode may stay English for now and says so in one line.

### 10. "Was this right?" on every result

Add "Was this right? Yes / No, it's a false alarm / No, it missed a scam" under the verdict. Store the answer locally with the verdict and rule IDs (not the message text). For "No", offer "Tell the Scam Bunker team" which opens a pre-filled GitHub issue containing only the verdict, rule IDs and app version, with a reminder: "Do not paste real names, numbers or messages. Describe it in your own words or use made-up details."

Acceptance criteria:
- Answering takes one tap and does not leave the page.
- The pre-filled issue contains no message text, phone numbers, URLs or file names by default; a test checks the generated issue body against the invented samples.
- Investigator mode shows a local count of "marked wrong" per rule ID, so maintainers testing on their own machine can spot noisy rules.
- Works in static mode.

### Also worth doing, smaller

- Add a `share_target` to `public/manifest.webmanifest` so the installed app appears in the Android share sheet for text and links (pattern 5). Accept images only after item 8 lands.
- Add a short "What this check can't see" line under each result (pattern 4), for example "We don't check whether a website is new or reported by others in the web version" or "We didn't read the text in your photo".
- Add an "How accurate is this?" link that states the current position honestly ("Not yet measured. Here is how we plan to measure it.") and later shows the benchmark from LANDSCAPE.md section 4, including the false-alarm rate on genuine notices. No competitor publishes this.
- For mobile-money scams, add a self-check: "Call the helpline from the number inside the official app, not the number in the message."

---

## Source index

All accessed 30 November 2026.

Scam Bunker
- Live site: https://mevan101.github.io/scam_bunker/ (browser run of the "Bank text message" example and typed inputs; screenshot of the home page) [tested]
- Rule engine and Simple-mode copy run with `node` on invented messages: `public/scam.js`, `public/simple.js` [tested]
- `public/index.html`, `public/app.js` (`handoff()`), `public/corroborate.js` (report routes), `public/guide.html` section 9, `public/manifest.webmanifest`

Competitors
- Norton Genie FAQ: https://support.norton.com/sp/en/us/home/current/solutions/v20230717145233467 [docs]; `genie.norton.com` redirect to https://us.norton.com/feature/ai-scam-protection [tested]
- ZDNet, "How to use Norton's free AI-powered scam detector": https://www.zdnet.com/article/how-to-use-nortons-free-ai-powered-scam-detector/ [review]
- PCMag, "I Tested the Top Scam Protection Tools": https://www.pcmag.com/picks/the-best-scam-protection-tools [review]
- Bitdefender Scamio support article: https://www.bitdefender.com/consumer/support/answer/97320/ [docs]; web chat landing page: https://scamio.bitdefender.com/chat [tested]; product page: https://www.bitdefender.com/en-us/consumer/scamio [docs]
- Bitdefender on the AV-Comparatives review (commissioned): https://www.bitdefender.com/en-us/blog/hotforsecurity/av-comparatives-bitdefender-scam-protection-pro-review [review]
- AV-Comparatives, Single Product Review: Trend Micro ScamCheck (commissioned by Trend Micro, test period June 2026, revised 3 September 2026): https://av-comparatives.org/wp-content/uploads/2026/09/avc_tm_scamcheck_review_2026.pdf [review]
- Trend Micro ScamCheck product page: https://www.trendmicro.com/en_ca/forHome/products/trend-micro-scam-check.html [docs]
- F-Secure Text Message Checker: https://www.f-secure.com/us-en/text-message-checker [docs]
- Malwarebytes Scam Link Check: https://www.malwarebytes.com/scam-check/link [docs]; Scam Guard privacy: https://help.malwarebytes.com/hc/en-us/articles/43899417293083-How-Scam-Guard-uses-your-chat-information [docs]; ChatGPT app: https://www.malwarebytes.com/blog/product/2026/02/scam-checking-just-got-easier-malwarebytes-is-now-in-chatgpt [docs]; Reddit announcement thread: https://www.reddit.com/r/Malwarebytes/comments/1qtwogp/ [review]
- Side-Line comparison (secondary source for AV-Comparatives phishing percentages): https://www.side-line.com/leading-scam-checker-vs-automatic-protection/ [verify]
- Google, "New AI-Powered Scam Detection Features" (March 2025): https://blog.google/security/new-ai-powered-scam-detection-features/ [docs]; "How we're using AI to combat the latest scams" (May 2025): https://blog.google/innovation-and-ai/technology/safety-security/how-were-using-ai-to-combat-the-latest-scams/ [docs]
- Microsoft Edge Scareware blocker: https://explore.microsoft.com/en-us/edge/features/scareware-blocker [docs]; https://blogs.windows.com/msedgedev/2025/01/27/stand-up-to-scareware-with-scareware-blocker/ [docs]; Reddit r/MicrosoftEdge "Issues with Scareware Blocker": https://www.reddit.com/r/MicrosoftEdge/comments/1ilg9mf/ [review]
- Truecaller: https://www.truecaller.com/ and https://www.truecaller.com/scam-protection/how-truecaller-fights-scams-and-frauds [docs]
- ScamAdviser algorithm explainer: https://www.scamadviser.com/articles/scamadviser-algorithm-explainer [docs]; check page and language menu: https://www.scamadviser.com/check-website [tested]
- Get Safe Online, Check a website: https://www.getsafeonline.org/checkawebsite/ [docs]
- Scamwatch, What to do if you've been scammed: https://www.scamwatch.gov.au/stop-check-protect/what-to-do-if-youve-been-scammed [docs]; Report a scam: https://www.scamwatch.gov.au/report-a-scam [docs]
- Report Fraud: https://www.reportfraud.police.uk/reporting-a-fraud/ [docs]; City of London Police, "Report Fraud service goes live": https://www.cityoflondon.police.uk/news/city-of-london/news/2025/december/report-fraud-service-goes-live-with-full-public-launch-in-january-2026/ [docs]
- ScamShield: https://www.scamshield.gov.sg/check-for-scams/how-to-check-for-scams-on-scamshield-app/ and https://www.scamshield.gov.sg/i-have-been-scammed/ [docs]; GovTech overview: https://www.tech.gov.sg/products-and-services/for-citizens/scam-prevention/scamshield/ [docs]
- CheckMate: https://checkmate.sg/ [docs]
- Cofacts: https://cofacts.tw/ and https://cofacts.tw/tutorial [docs]
- Sanchar Saathi / Chakshu: https://sancharsaathi.gov.in/ and https://sancharsaathi.gov.in/sfc [docs]
- Rumor Scanner: https://rumorscanner.com/ [docs]
- CrimesBD, MFS and OTP fraud steps (secondary): https://crimesbd.com/en/blog/mfs-otp-scam-recovery-guide [verify]
- GitHub repository search through Agent Reach for Bangla scam-detection projects (queries listed in section 1.3) [tested]
