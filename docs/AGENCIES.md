# Checking agencies, and a plan for ratings

People in Bangladesh go abroad through agencies. Some take the money and disappear. This page covers what Scam Bunker checks today and how people could rate agencies later without putting anyone at risk.

## What works now

"Check an agency" on the home page:

| Kind | How it is checked |
|---|---|
| Recruiting agency (jobs abroad) | Looked up on the device in a dated copy of the [government list](https://www.oep.gov.bd/agencies): 2,868 licences on 25 December 2026. 2,213 were active. |
| Travel agency | Link to the [ministry's register](https://www.regtravelagency.gov.bd/): 6,785 active, 3,249 expired and 1,565 cancelled on 25 December 2026 |
| Education agent | We found no government licence for them. Link to the [association's member check](https://www.facdcab.org/verify), and advice to ask the university |
| Immigration adviser | Links to the UK, Canadian and Australian registers |

A licence number in a pasted message or letter is compared with the name it belongs to. This matters because in November 2026 the government [sealed an office](https://www.newagebd.net/post/law-order/324817/recruiting-agency-sealed-over-alleged-migration-fraud) where, the ministry said, two agencies were using one licence.

**Rules we keep**

- We copy only the licence number, name and status. No phone numbers, addresses or people.
- A status is always shown with its date, and hidden when the copy is over 60 days old. Refresh it with `node scripts/fetch-agencies.js`. The script has been tested on a saved copy of the list, and not yet against the live site from a normal computer.
- A match is never shown as proof. Anyone can copy a licence number.

## Why ratings are worth building

A [study of 85 failed migration cases](https://www.newagebd.net/post/country/324148/62pc-of-workers-denied-promised-jobs-study-finds) (OKUP, November 2026) found that 62% did not get the promised job, all paid more than the government rate, and people got back only 12 to 15% through arbitration. About 86% had gone to Saudi Arabia through official channels. So a licence does not tell people enough. What earlier customers say would.

## What could go wrong

| Risk | What we do about it |
|---|---|
| **We hold passports or national IDs and they leak** | Do not collect them. See below. |
| **A review is untrue and harms an honest business** | Verified customers only, facts not insults, right of reply, removal while a dispute is checked |
| **Defamation.** It is a crime under sections 499 and 500 of the Penal Code (up to two years in prison), with defences for truth in the public good and good faith | A Bangladeshi lawyer reviews the rules before launch |
| **An agency threatens a reviewer** | Reviews show no name, no exact date and no exact amount. The agency is never told who wrote one |
| **Agencies buy good reviews, or attack rivals** | Proof of dealing for every review, limits per person, and checks for bursts |
| **Our own words accuse someone** | We never write "scam" or "fraud" about a named agency. We show counts, dates and official status |

## Checking that a reviewer is real

The first idea was to check an ID and delete it straight away. That is much better than keeping it, but it has a gap: an ID proves who someone is, and not that they were ever a customer. So:

1. **Proof of dealing.** The person shows a receipt, contract or bank slip from the agency. Personal details are covered on their own device before it is sent (the tool in `public/shared/pii.js` covers text; covering parts of a picture still has to be built).
2. **A moderator looks, then the file is deleted**, at most 7 days after upload. We keep only: verified yes or no, the kind of paper, and the month.
3. **A phone code** limits each person to one review per agency.
4. **ID checks only through a government partner** that answers yes or no, so that we never see or hold the ID.

Two honest limits:

- Once a file is deleted we cannot show it if the agency sues. The reviewer is asked to keep the original.
- A scrambled ID number is still personal data, because the possible numbers can be guessed. We do not keep one.

**The law.** The [Personal Data Protection Act 2026](http://bdlaws.minlaw.gov.bd/act-details-1692.html) asks for clear consent for sensitive data such as a national ID or passport, puts the burden of proof on whoever holds the data, bans keeping it longer than needed, and gives people the right to see and erase it. Holding less is the easiest way to comply. This is our reading, not legal advice.

## What a rating would look like

- Five yes or no questions, not only stars: Did you get what was promised? Did you pay more than agreed? Did you get a receipt? Did you get a written contract? Did they return your passport or money when asked?
- A score appears only after **five verified reviews**. Before that the page says "not enough reviews yet".
- The official status is shown beside it and kept separate from the reviews.
- The agency can reply to every review.
- No person is ever named, including owners and staff. Names in a review are removed.

## Steps

| Step | What | Needs |
|---|---|---|
| 1. Official check | Done | Nothing |
| 2. Rules and law | Review rules, privacy notice, dispute process | A lawyer in Bangladesh |
| 3. Pilot | 20 agencies, about 100 reviews collected with a migrants' organisation, not public | A partner, a moderator, a small server |
| 4. Public beta | Recruiting agencies first, because they have an official list to match against | A second moderator, a security review |
| 5. More kinds | Travel, education, immigration | The same process for each |

**Who to ask first:** OKUP and RMMRU, who already help cheated migrants, then BMET, which runs the official list and opened [online complaints](https://www.linkedin.com/posts/helvetasbangladesh_accesstojustice-digitaltransformation-activity-7489926742346964993-Q0yF) in 2026. A working pilot makes the conversation with the government easier.

**Stop if** the pilot cannot verify at least 7 of 10 reviewers without holding their papers, or if the lawyer says the risk to reviewers cannot be managed.

## Decisions for the project owner

1. Who is legally responsible for the site: a person, or a registered organisation?
2. Who moderates? It takes at least two people, so that no one checks their own dispute.
3. Which partner to approach first.
