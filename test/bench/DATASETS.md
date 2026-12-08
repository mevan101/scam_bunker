# Benchmark datasets

`node test/bench/run.js` scores a detector on the corpora below. **Public datasets are downloaded at run time into `test/bench/.cache/` (git-ignored), checked against a pinned SHA-256, and never committed**: several contain real people's phone numbers, names and political content, and the repo rule is "no real people's personal data". Their text is also kept out of `report.md` / `report.json`; redacted excerpts for local triage go to `test/bench/.cache/worst-excerpts.md`. Every request goes through `guardedRequest` (`server/net-guard.js`: address checked at connect time, size cap, timeout) one hop at a time, and every hop, redirects included, must be `https` on an allowlisted dataset host (`ALLOWED_HOSTS` in `datasets.js`: UCI, Hugging Face and its `*.hf.co` file CDNs, Mendeley and its two S3 buckets). Downloaded bytes are only parsed as data (zip, CSV, XLSX, JSON) and never executed. If a download fails or a hash changes, that corpus is skipped with a warning and the run continues (`--offline` skips them all).

Licences were checked on each primary page on 2026-11-30. Positive = label 1 (scam / spam / smishing / phishing / manipulation); negative = label 0 (benign).

| Corpus id | Dataset | Primary page | Licence | Items used | Label mapping | CI |
|---|---|---|---|---|---|---|
| `invented` | Invented corpora in `test/bench/corpus/` + `test/fixtures/` (written for this repo) | this repo | repo licence | every row (fixtures duplicating a corpus text are dropped) | per row | **gate** |
| `uci-sms` | UCI SMS Spam Collection (Almeida & Gómez Hidalgo, 2011) | https://archive.ics.uci.edu/dataset/228/sms+spam+collection | CC BY 4.0 | all 5,574 | spam → 1, ham → 0 | report |
| `mishra-soni` | SMS Phishing Dataset for Machine Learning and Pattern Recognition (Mishra & Soni, 2022), DOI 10.17632/f45bkkt8pr.1 | https://data.mendeley.com/datasets/f45bkkt8pr/1 | CC BY 4.0 | rows whose normalised text is **not** in UCI SMS | smishing, spam → 1; ham → 0 | report |
| `bn-smishing` | Bengali SMS Smishing Dataset (SmishDetect-LLM), test split | https://huggingface.co/datasets/shariul-islam/bengali-sms-smishing-dataset | MIT | test split, 1,401 | smish → 1; promo, normal → 0; `source` → lang (bn / en / banglish / codemix) | report |
| `bd-fakedetect-scam` | BD-FakeDetect v2 (ULAB), DOI 10.17632/mc9n3gpw38.2 | https://data.mendeley.com/datasets/mc9n3gpw38/2 | CC BY 4.0 | rows labelled `Scam` (title + content) | all → 1 (recall only) | report |
| `bulwark-tr` | bulwark-bench-tr (`real_sms`, `real_email`, `hard_synthetic_v1`, `hard_synthetic_v2`) | https://huggingface.co/datasets/SavienWalker/bulwark-bench-tr | CC BY 4.0 | rows not `ambiguous` and not `spam` | fraud → 1; legitimate → 0 | report |
| `phiusiil-urls` | PhiUSIIL Phishing URL Dataset (Prasad & Chandra, 2024) | https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset | CC BY 4.0 | deterministic sample (FNV-1a hash order) of 1,500 per class; URL only | label 0 (phishing) → 1; label 1 (legitimate) → 0 | report |

Attribution (CC BY 4.0 / MIT): the datasets above are © their authors, used unmodified apart from the filtering and label mapping described here.

## Download sources and SHA-256 pins

| Corpus | File fetched | SHA-256 |
|---|---|---|
| uci-sms | https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip | `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3` |
| mishra-soni | https://data.mendeley.com/public-api/zip/f45bkkt8pr/download/1 (inner `Dataset_5971.zip` → `Dataset_5971.csv`) | `c2b5a89dd682ce4cd83d11c5f193d9f5f9d59a467f6e63d860fd38848396fb75` |
| bn-smishing | https://datasets-server.huggingface.co/rows?dataset=shariul-islam/bengali-sms-smishing-dataset&config=default&split=test (JSON pages of 100). The pin is over `JSON.stringify(rows.map(r => [label, text, source]))` because the API returns pages, not a file | `18a4cc185c6d3b31ad762212ed53f53f45535756cec96b3c18ddea9ea4492490` |
| bd-fakedetect-scam | `BD-FakeDetect/Dataset.xlsx` inside the 988 MB `BD-FakeDetect.zip` (Mendeley file 1c9fa8cd-…). Only the spreadsheet is fetched, with HTTP Range requests (~9 MB, no images). Mendeley's redirect endpoint is intermittently down, so the S3 object it redirects to is a pinned fallback | `2309652bb695d7ca828dca9e4ed8f3f9c95f6df7594a84aa8c04e66094e4e529` (the xlsx) |
| bulwark-tr | https://huggingface.co/datasets/SavienWalker/bulwark-bench-tr/resolve/main/data/real_sms.jsonl | `dbe4882e1f592f0139accdaddec9ce6732da83022b1eb196993ad5982c27425d` |
| | …/real_email.jsonl | `c47e60dc1b9248a12f98bbd220ce83a0e48bf9501652576c3c1069a1fe34b82b` |
| | …/hard_synthetic_v1.jsonl | `cccba55d95835d0607fddaa81bc30d83a1282744426bd22c012633dbf8e0c1cc` |
| | …/hard_synthetic_v2.jsonl | `8f7a9ad8ecefb129cc04e9118d853211be6a52a7f067acc5e7c4bcc74aac392d` |
| phiusiil-urls | https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip | `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a` |

When an upstream file legitimately changes, re-check its licence, update the pin in `datasets.js` and this table in the same PR.

## Caveats (read before quoting a number)

- **Overlap.** About 4,753 Mishra–Soni rows duplicate UCI SMS ([arXiv 2604.11429](https://arxiv.org/html/2604.11429v1)); exact matching after normalising case, punctuation and whitespace removes 5,088 (the larger count includes rows duplicated within Mishra–Soni). The report's overlap audit lists remaining duplicates inside and between corpora and any duplicates with conflicting labels.
- **UCI SMS** is from 2011 (UK / Singapore) and its "spam" is mostly premium-rate prize spam, not modern smishing.
- **bn-smishing** `promo` includes political messages; it is treated as benign (not a scam). Rows may contain real-looking phone numbers.
- **BD-FakeDetect** `Scam` rows are fact-checkers' write-ups that quote or describe a scam, not the raw message. They measure whether the detector recognises Bangla scam language at all; there are no negatives.
- **bulwark-tr** is one person's Turkish inbox plus hand-/LLM-written contrast pairs. `ambiguous` rows (mostly illegal-betting ads) are excluded as the card asks; `spam` (ads from real businesses) is excluded because it is neither a scam nor ordinary mail for our purposes. Its legitimate bank / OTP / parcel / government / bill rows form the **genuine notifications** slice together with our invented ones. Turkish is outside our target languages: the rule engine is not expected to catch Turkish scams, but it must not raise false alarms on genuine notifications.
- **PhiUSIIL** gives a URL only; the rule engine sees it as `analyze({ url })`.

## DEV / TEST split (external corpora)

Every external corpus is split 50/50 by `splitOf` in `datasets.js`: `fmix32(fnv1a32('split|' + norm(text) + '|' + url)) & 1` → `test` when 1, `dev` when 0 (`norm` is the same NFKC / lower-case / whitespace normaliser used for de-duplication, `fmix32` is the MurmurHash3 finaliser). The split depends only on the row content, so it is stable across runs, machines and dataset re-orderings, and identical texts always land in the same half.

- **DEV** rows may be read, grepped and clustered while writing rules (`fit-ensemble.js` also trains only on DEV). Local triage excerpts (`.cache/worst-excerpts.md`) list DEV rows only.
- **TEST** rows are never printed or inspected; they are only counted. **TEST is the headline number** in the console output and in `report.md` (`TEST / DEV per language`); DEV is shown next to it so over-fitting is visible as a DEV ≫ TEST gap.
- The invented corpora are not split: they are the CI gate and every row is written for this repo.

## Invented corpora

`test/bench/corpus/scams.js` (every scam / manipulation category in docs/MISSION.md, at least two items each in English, Bangla and Banglish) and `test/bench/corpus/benign.js` (ordinary messages, including the legitimate look-alikes: real OTP notices, bank and bKash / Nagad alerts, deliveries, recruiter emails, marketing, scam warnings, family chat about money and new phones). Everything is made up: phone numbers use the Ofcom drama range (07700 900xxx) or are masked, domains are invented, names are generic. These corpora are the CI gate (`thresholds.json`).
