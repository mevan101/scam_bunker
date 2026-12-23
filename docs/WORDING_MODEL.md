# The wording model

A small second reader that ships with the rules. It looks at how a message is written and answers one question: is this very close to scam messages we have studied?

- **Files:** `public/shared/wording-model.js` (scoring), `public/shared/wording-model.data.js` (weights, about 64 KB compressed), `test/bench/train-wording-model.js` (training).
- **What it is:** logistic regression over hashed words, word pairs and 2-5 character patterns. Character patterns cope with Banglish spelling, which has no standard form.
- **Private and offline:** it runs on the device in under a millisecond. Nothing is downloaded separately and nothing is uploaded.

## What it may do

It never decides alone. It is asked only when the rules found a sign but not enough to warn, and it can lift the result to **Suspicious**, never to "Likely scam" or "Scam". It is shown as a weak sign that quotes the words it reacted to, and it is skipped for messages that warn about scams.

A broad context word (a brand name, "urgent", a crypto term) does not count as a sign.

Why so strict: used alone it catches over 90% of Bangla scams on messages like its training data, but it also flagged 6 of 28 invented genuine bank and one-time-code notices. The rule keeps that at 0 of 28.

## Results on messages it never saw

Share of scams that get at least a "Suspicious" warning, and false alarms on harmless messages.

| Test set | Rules only | Rules + wording model |
|---|---|---|
| Bangla / Banglish / mixed SMS (272 scams, 427 harmless) | 68.4%, 1 false alarm | **78.7%**, 2 false alarms |
| English SMS spam, UCI (358 spam, 2,412 harmless) | 58.1%, 0 | **61.7%**, 0 |
| Turkish inbox, bulwark (39 scams, 121 harmless) | 10.3%, 0 | 10.3%, 0 |
| Invented set in this repo (241 scams, 247 harmless) | 75.5%, 1 | **77.6%**, 1 |
| Invented genuine notices (28) | 0 | 0 |

Limits, stated plainly:

- The Bangla test messages come from the same dataset as the training messages, so real-world gains are probably smaller. The invented set is the more independent check.
- The way the model is combined with the rules was chosen after comparing a few options on these same test sets, so the numbers are slightly optimistic.
- The DEV halves of UCI and bulwark are training data here. Quote only the TEST halves for this model.
- UCI labels are "spam", which includes adverts that are not scams.

## Data

Downloaded at training time, checked against SHA-256 fingerprints, never committed.

| Data | Used for | Licence |
|---|---|---|
| [Bengali SMS Smishing Dataset](https://huggingface.co/datasets/shariul-islam/bengali-sms-smishing-dataset), train split | training | MIT |
| Same, validation split | choosing the threshold | MIT |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection), DEV half | training | CC BY 4.0 |
| [bulwark-bench-tr](https://huggingface.co/datasets/SavienWalker/bulwark-bench-tr), DEV half | training | CC BY 4.0 |

Links become one token and every digit becomes 0 before training, so phone numbers and addresses are not learned.

## Retrain

```bash
node test/bench/train-wording-model.js
```

Takes a few seconds on a laptop, with no GPU. `--check` retrains and fails if the committed weights differ.

## Trying a bigger model on Google Colab

[`notebooks/train-scam-model.ipynb`](../notebooks/train-scam-model.ipynb) fine-tunes a multilingual transformer on the same training messages and compares it with today's engine on the same test messages. It prints **Worth shipping: YES** only if it catches at least 3 points more scams with no extra false alarm on any set.

[Open it in Colab](https://colab.research.google.com/github/mevan101/scam_bunker/blob/main/notebooks/train-scam-model.ipynb), then Runtime > Run all. It stops at the first step that fails and downloads a log. The results include the blind set (`npm run bench:blind`), which the model never trains on.

Cost limits: it refuses any GPU except a T4, stops training after 25 minutes, and switches the machine off within 45 minutes. It uses only compute units already in the account. It never buys any, and Google's [Colab FAQ](https://research.google.com/colaboratory/faq.html) says an account with no units left goes back to the free tier.
