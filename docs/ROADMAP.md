# Roadmap

What we build next, in what order, and how we know it worked. [MISSION.md](MISSION.md) says why, [PRODUCT.md](PRODUCT.md) says how it should feel. Last updated 22 December 2026.

## The goal

**Someone in Bangladesh gets a suspicious message, pastes it in, and within a minute knows whether to worry and what to do, in their own language.**

When two pieces of work compete, the one that helps that person more goes first.

## Where we stand

Measured on messages the rules were never tuned on (the TEST halves in `test/bench/`), 22 December 2026, `main` at dec220d, before #65 and #66 were merged.

| Measure | Today | Target | Why it matters |
|---|---|---|---|
| Bangla / Banglish scams that get a warning | 68.4% | 85% | Our main audience |
| English SMS spam that gets a warning | 58.1% | 70% | The most common format |
| Phishing links that get a warning (address signs plus the largest public list) | 38.8% (33.2% from the address alone) | see iteration 5 | A link is often all people have |
| **Scams worded in a way the rules have never seen** (`npm run bench:blind`) | **6 of 20** | 14 of 20 | The most honest number here, and the worst |
| Real sites wrongly called suspicious, out of 127 real pages | 0 (10 before this fix, one of them a Bangladeshi bank) | 0 | A false accusation against a real bank |
| Harmless Bangla messages wrongly flagged | 1 in 427 | at most 3 in 427 | False alarms make people stop trusting it |
| Invented genuine bank and code notices wrongly flagged | 0 of 28 | 0 | The worst mistake to make |
| Rules with their own reason in Bangla | 68 of 176 shown | all | A vague reason does not convince anyone |
| People outside the project who have tried it | not known | 10 | We are guessing until we watch someone use it |

## Iterations

Each one ships on its own, with before and after numbers. An iteration is done when its finish line is met, not when the code is written.

### 0. Visa, job-abroad and admission scams (December 2026)

A guided check, official sources in the result, and new detectors. Research, sources and honest scores: [VISA_JOB_ADMISSION.md](VISA_JOB_ADMISSION.md).

- On messages the rules had never seen, warnings went from 0 of 20 to 7 of 20, with 1 of 20 genuine messages wrongly flagged.
- **Still open:** a Bangla speaker should read the wording; five people who are planning to go abroad should try the check; Saudi and UAE official lookups.

**Finish line:** 14 of 20 on a fresh blind set, and five people who can say what to do next after using the check.

### 0b. Offer letters and emails (December 2026)

Reads PDF, Word and saved emails on the device, checks the email's signature, and lists what does not match. What it does and honest scores: [OFFER_LETTERS.md](OFFER_LETTERS.md).

- **Next:** test on real letters (details covered, kept out of the repository), then look organisations up in official registers. Payments come after that, and only if the results are worth paying for.

- **Done:** who really sent an email, PDF digital signatures and watermarks.
- **Done:** the reader's own details are replaced with made-up ones before a letter is shown or saved, with a box to remove anything missed.

**Finish line:** 30 real letters checked, no genuine one told to stop, and 7 of 10 fakes given a clear warning.

### 0c. Agencies (December 2026)

- **Done:** look up a recruiting agency in a dated copy of the government list, and compare the licence number in a message with the name it belongs to.
- **Done:** an awareness page for people going abroad (`going-abroad.html`).
- **Next:** ratings from verified customers. Design, law and open decisions: [AGENCIES.md](AGENCIES.md). It needs a server, a moderator and a lawyer's review before anyone can post.

### 1. Catch more Bangla scams

- Tiny on-device wording model that backs up the rules. Merged in [#65](https://github.com/mevan101/scam_bunker/pull/65): Bangla 78.7%, English SMS 61.7%.
- "Tell me your PIN" counts as a likely scam in Bangla, as it does in English. Also in #65.
- Run the Colab notebook once and compare the bigger model with today's engine.

**Finish line:** 85% on Bangla with at most 3 false alarms in 427, or a written reason why the bigger model is not worth its download.

**What the December 2026 audit found.** Writing more rules does not fix this. We invented 50 scams, 27 of which were caught. After writing 14 rules for the other 23, 49 of the 50 were. Then we wrote 20 more scams the rules had not seen: 6 caught before the new rules, 6 after. A rule knows its own wording and little else. So the next gain has to come from a model that understands meaning, which is what the Colab run is for. `test/bench/corpus/blind.js` is the test it has to beat, and nobody may tune on it. Twenty messages is a small sample, so read it as "about a third", not as 30.0%.

### 2. Everything in Bangla

- "Already paid" panel, specific reasons for every rule, feedback row, sender warnings. Merged in [#66](https://github.com/mevan101/scam_bunker/pull/66).
- Still to do: raw email header warnings, the feedback export window, AI progress and error messages.
- A native speaker reads every Bangla sentence once.

**Finish line:** no English left in Simple mode, checked by a test and by a person.

### 3. Watch real people use it

- Five people who have never seen it, on their own phones, with three tasks: check a message, check a screenshot, find out what to do after paying. Say nothing and take notes.
- At least two of them older than 50, and at least two using Bangla.
- Fix the three biggest problems before adding any feature.

**Finish line:** four of five finish all three tasks without help. This can start at any time and needs no code.

### 4. A shorter result page

Measured on a 390 by 844 phone with an invented parcel scam and an invented PIN scam in Bangla. Before: about 3,900 pixels each, 4.6 screens. Now: about 2,460 and 2,830, or 2.9 and 3.4 screens.

- Done: the marked message and its reasons are one section, and marked quotes are not printed twice.
- Done: "Already paid or shared a code?" appears once.
- Done: "Check it yourself", "More options" and the on-device AI offer fold to one line each on a phone.
- Still to do: decide from iteration 3 what else can go. The rest is the answer, steps, reasons and the message box, so do not cut it on a guess.

**Finish line:** two and a half screens or fewer, with the usability tasks from iteration 3 still passing.

### 5. Links

- Done: real organisations are no longer called fake. `test/links.test.js` checks 127 genuine pages.
- Done: a clean link says "We can't tell from the address alone" with risk "Not known". It used to say "Low".
- Done: new signs for hacked-site folders, bank words on free hosting, named short links, and email addresses inside links.
- Phishing links caught went from 32.6% to 33.2% on unseen addresses, so this barely moved. About one in five has nothing wrong in the address itself, and the public set's genuine half is only bare home pages, so it cannot show false alarms on real login pages.

- Done: the largest public phishing list works again. Its file had moved, so the download failed and nobody noticed. The website now publishes its own copy twice a day, and that job fails if any list stops downloading.
- With that list, 301 of 775 unseen phishing addresses get a warning instead of 257, and still 1 of 751 genuine home pages. Phishing addresses in the test set may be on the list for the same reason they are in the set, so real use may be lower. Of 300 links reported to OpenPhish on 22 December 2026, only 12 were on it: lists are slow to learn about new sites.
- Done: a clean link says how many lists it was compared with, in English and Bangla.

**Finish line (changed):** the old target of 50% from the address alone would push us into guessing. New target: 0 genuine pages flagged in `test/fixtures/genuine-links.js`, and the website's age one tap away on every link result. To catch more, look at evidence beyond the address: its age and public phishing lists.

### 6. Screenshots

Most scams arrive as screenshots, and in an earlier check about 1 in 6 real Bangla photo cards gave fewer than five readable words.

- Build an invented screenshot set (chat, SMS, Facebook post, photo card) and measure text reading on it.
- Improve contrast, scaling and cropping before reading. Consider a better Bangla reader only if that is not enough.

**Finish line:** a published reading score, and 90% of invented screenshots reaching the same verdict as their typed text.

### 7. Get it to people

- A one-page Bangla explainer and a short demo video.
- Offer it to a few university clubs and fact-checking groups, and ask for scams they see locally.
- Run the Telegram bot for a small group first.

**Finish line:** 10 regular users outside the project and 20 locally reported scam patterns.

### 8. Safe and fast on a cheap phone

From the December 2026 audit. Load times are for an emulated mid-range phone on a slow connection.

- Done: a pasted run of digits can no longer freeze the page or the Telegram bot. 5,000 digits took 14 seconds, and 20,000 did not finish. `test/freeze.test.js` guards it.
- Done: pressing "Check it" before the page has finished loading keeps the message. It used to reload the page and lose it.
- Done: no match shows risk "Not known", not "Low", because of the blind score above.
- Done: a content policy blocks injected scripts, the local app refuses to be framed, and a photo's location goes to a map service only when someone follows the link.
- Done: the first paint went from about 2.9 to 1.1 seconds, and the first answer from about 340 to 190 ms on a laptop.
- Still to do: the page downloads about 540 KB of compressed scripts, most of them for Investigator mode, so it takes 4 to 5 seconds until it can answer on that phone. Load Investigator code only when someone opens it.

**Finish line:** an answer within 3 seconds of opening the page on that phone.

## Not now

- **Detecting AI-made images as a verdict.** Public benchmarks show these detectors fail on real posts.
- **Accounts, or a server that stores messages.** Privacy is a reason to choose us.
- **More investigator tools.** That side is already deep. Simple mode is what needs work.
- **Speech-to-text for scam calls.** Useful, but after screenshots.

## Rules for GPU work

- Google Colab only, with compute units already included in the plan. Never buy units, turn on pay-as-you-go or use a paid Google Cloud machine for this project.
- T4 only, 45 minutes at most per run. The notebook enforces both.
- Beat the current engine on unseen messages before shipping, and say so if it does not.
- One planned run per question. Try it on a small model without a GPU first.

## How we work

1. **Pick** the top unfinished item above.
2. **Measure** it before changing anything.
3. **Build** the smallest version that moves the number, in one pull request.
4. **Check** unseen messages, false alarms, a phone screen, both languages.
5. **Update** the table here with the new number, even when it did not improve.
