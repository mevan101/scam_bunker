# Visa, job-abroad and admission scams in Bangladesh

What people fall for, what the official sources say, and what Scam Bunker does about it. Researched and read on 24 December 2026.

## How the money is lost

| Scheme | What it looks like | Source |
|---|---|---|
| US "DV lottery" for Bangladeshis | Form-filling fees, "you have won" messages | Bangladesh has not been eligible since 2012: [US Embassy](https://bd.usembassy.gov/diversity-visa/) |
| "Embassy" asking for a fee by mobile money | bKash, Nagad or Rocket to a personal number | The embassy never does this: [US Embassy](https://bd.usembassy.gov/fraud-prevention-warning/) |
| UK job with an "employee registration fee" | Cash or money transfer | No such fee exists: [GOV.UK](https://www.gov.uk/government/news/beware-of-work-visa-scams-targeting-bangladesh-nationals), [how to report](https://www.gov.uk/report-suspicious-emails-websites-phishing/report-visa-and-immigration-scams) |
| Canada job where the worker buys the LMIA | "LMIA cost 8 lakh" | The employer must pay: [Canada](https://www.canada.ca/en/employment-social-development/services/foreign-workers/permanent/requirements.html) |
| Guaranteed visa, faster visa, appointment for sale | "১০০% গ্যারান্টি", "ডেট লাগলে ইনবক্স" | [Australian High Commission](https://bangladesh.embassy.gov.au/daca/scam-safe.html), [VFS Global](https://www.vfsglobal.com/en/donotfallforfraud/) |
| Fake permits "proved" on a copied government website | The agent sends the link to check | Prothom Alo, 31 July 2026 (72 or more victims) |
| Computer job in Cambodia that is a scam compound | Free ticket, high salary, typing work | [The Business Standard, 11 July 2026](https://www.tbsnews.net/bangladesh/migration/scams-smuggling-battlefields-how-flawed-vetting-sent-our-workers-harms-way): people had valid work visas and BMET clearance |
| Construction job in Russia that ends in the army | Fast flight, high pay | Same report: about 30 workers, four dead |
| Student visa through an agent's own account | Offer letter in days, made-up bank papers | [Canada](https://www.canada.ca/en/immigration-refugees-citizenship/services/protect-fraud/study-permit-fraud.html) |

Two lessons shaped the product. **A real visa or clearance card does not prove a job is real**, so we never say so. **A link the agent sends proves nothing**, so we tell people to type the official address themselves.

## What we built

1. **A guided check** on the home page (`public/visa-check.js`): what is offered, which country, and what is true about the offer. It answers "stop", "check first" or "you ticked nothing, but that does not prove it is safe". It never says safe.
2. **A card in the result** when a message is about going abroad: what the official source says, where to look the agency, employer, school or consultant up, and the free government helpline 16135. It is shown on genuine messages too, because it is help, not a warning.
3. **Detectors** in `public/scam.js` (ids starting `mig-`, and `bn-visa-guarantee`).

Facts and links live in `public/shared/visa-core.js`, each with its source and the date it was read. `test/visa-core.test.js` fails when a date is more than 12 months old.

## What we leave out on purpose

- **Fees in taka or dollars, visa bans and bonds.** They change often. We link to the page that has today's answer.
- **A verdict on an agency.** We do not hold a list of bad agencies. We send people to the [government licence list](https://www.oep.gov.bd/agencies).
- **Saudi and UAE visa lookups.** We did not find an official page we could confirm. Suggestions with a source are welcome.
- **The older "only at an EBL branch" rule for US visa fees.** The embassy's warning page still says it, but the [current payment page](https://www.ustraveldocs.com/bd/en/payment-options) lists more ways to pay.

## How well the detectors work

Honestly: only partly. Every set is 20 invented scams and 20 invented genuine messages, written after the rules were frozen.

| Blind set | Rules at that time | Scams that got a warning | Genuine messages wrongly flagged |
|---|---|---|---|
| First | One rule per known phrase | 1 of 20 | 1 of 20 |
| Second | Plus a rule for "price with a pay word" | 1 of 20 | 0 of 20 |
| Third (`test/bench/corpus/blind-visa.js`) | Any sum in an offer to go abroad counts as a price | **7 of 20** (0 of 20 before this work) | 1 of 20 |

The first two sets then became practice material in `test/fixtures/visa-job-admission.js`. The card with official sources appears on 12 of the 20 scams in the third set. Twenty messages is a small sample, and the same author wrote the rules and the messages, so real results may be worse.

That is why the guided check matters more than the detectors: it works whatever the wording. The next gain has to come from a model that understands meaning, not from more rules.
