# Landscape: related projects, datasets, models and how others measure accuracy

Prepared 30 November 2026 for Scam Bunker contributors. It surveys what already exists, what we can learn from it or reuse, and what we should build next. It complements [BACKLOG.md](BACKLOG.md) (rule fixes and free lookups, 26 November) and the "AI in the platform" section of [PRODUCT.md](PRODUCT.md). No code has been changed.

How the facts were checked:
- Repository licence, stars and last push were read from the GitHub API on 2026-11-30. Stars change daily, so treat them as a rough measure of how widely a project is used.
- Model and dataset facts (licence, files, sizes, languages) were read from the Hugging Face Hub API and model cards on 2026-11-30.
- Provider limits and data policies were read from each provider's own documentation on 2026-11-30. These change often, so re-read them before you build on them.
- **[tested]** means checked live in this session. **[docs]** means taken from the official page but not called. **[verify]** means from a secondary source or memory; confirm before relying on it.

Engineers: a longer list of exact model IDs, file sizes, dataset download URLs and API endpoints was prepared alongside this survey and is not committed. The important entries are repeated in sections 2 and 3 below.

---

## Contents

1. [Related projects](#1-related-projects)
2. [Labelled datasets for an accuracy benchmark](#2-labelled-datasets-for-an-accuracy-benchmark)
3. [Free AI models and APIs](#3-free-ai-models-and-apis)
4. [How the best tools measure and report accuracy](#4-how-the-best-tools-measure-and-report-accuracy)
5. [Licence rules for reuse](#5-licence-rules-for-reuse)
6. [What Scam Bunker adopts next](#6-what-scam-bunker-adopts-next)

---

## 1. Related projects

### 1.1 Community fact-check and scam checkers

| Project | What it is | Licence | Activity (GitHub, 2026-11-30) | Reuse |
|---|---|---|---|---|
| [Cofacts](https://github.com/cofacts) (Taiwan) | A LINE chatbot: people forward a suspicious message, volunteers write replies, the bot answers the next person who forwards the same text | Code MIT ([rumors-api](https://github.com/cofacts/rumors-api), [rumors-line-bot](https://github.com/cofacts/rumors-line-bot)); data CC BY-SA 4.0 ([Cofacts/line-msg-fact-check-tw](https://huggingface.co/datasets/Cofacts/line-msg-fact-check-tw), gated, Chinese) | api 118 stars, pushed 2026-11-28; bot 80 stars, pushed 2026-11-27 | Design and code can be borrowed (MIT). The data is ShareAlike and in Chinese, so use it only as a reference, not inside the repo |
| [CheckMate](https://github.com/bettersg/checkMate) (Singapore, better.sg) | A WhatsApp number. Messages are OCR'd, auto-categorised, matched against earlier messages, then voted on by trained volunteers and AI "checkers"; a generated rationale is sent back | GPL-3.0 | 10 stars, pushed 2026-11-02 | Copyleft: learn from the design, do not copy code |
| [Meedan Check](https://github.com/meedan/check) | Newsroom platform for collaborative annotation and tiplines, with claim matching across languages | MIT ([check](https://github.com/meedan/check), [check-api](https://github.com/meedan/check-api)) | 131 and 21 stars, pushed 2026-09-23 and 2026-11-27 | Status workflow and tipline patterns can be borrowed |
| [Tattle](https://tattle.co.in/) (India), [Feluda](https://github.com/tattle-made/feluda) | Multilingual, multimodal similarity search for Indian-language content, including perceptual hashing of images and video | GPL-3.0 | 97 stars, pushed 2026-10-19 | Copyleft: ideas only |
| [Full Fact AI](https://fullfact.org/ai/) (UK) | Claim detection (fine-tuned BERT), claim matching against earlier fact-checks (now with a generative model), used by more than 40 organisations in 30 countries | Proprietary (paid licence) | n/a | Ideas only. Notable: they scan posts for Google's SynthID watermark ([Nieman Lab, June 2026](https://www.niemanlab.org/2026/06/full-fact-is-battling-ai-generated-elections-content-with-ai-tools-of-its-own/)) |
| [ClaimBuster](https://idir.uta.edu/claimbuster/) (UT Arlington) | Scores how "check-worthy" a sentence is | [claimbuster-spotter](https://github.com/utaresearch/claimbuster-spotter) GPL-3.0 | 87 stars, last push 2023-11-29 | Stale and copyleft. Not needed: our input is usually one message, not a speech |

**What they do well, and what we take:**

- **Answer the next person instantly.** Cofacts and CheckMate both store every checked message and match new ones against it: exact hash, then normalised text, then embedding similarity (CheckMate's `matchType` is `exact | stripped | similarity | none`). Most scam waves are the same script sent to thousands of people, so matching pays off quickly. Scam Bunker already plans local template matching (BACKLOG P2-1); this confirms the design. A shared, curated pattern feed (not an offender list) is the natural next step.
- **Humans decide, AI assists.** CheckMate counts AI as one voter among trained volunteers and records whether each checker agreed with the final majority. Full Fact says its tools are "always used alongside human intelligence". This matches our "leads, not verdicts" principle.
- **Strip personal data before storing.** CheckMate keeps `originalText` and a PII-stripped `text`. We should do the same before any case leaves the device.
- **Category set.** CheckMate's reply categories (scam, illicit, spam, legitimate, untrue, misleading, accurate, satire, unsure, irrelevant) are a tested public vocabulary. "Unsure" and "irrelevant" being first-class answers is worth copying.

### 1.2 Verification and image forensics

| Project | What it does | Licence | Activity | Reuse |
|---|---|---|---|---|
| [InVID-WeVerify verification plugin](https://github.com/AFP-Medialab/verification-plugin) (AFP Medialab, vera.ai) | Browser extension: keyframes, magnifier, metadata, multi-engine reverse search, deepfake and synthetic-image scores with tutorials | MIT | 54 stars, pushed 2026-11-27 | MIT, so UI ideas and small pieces can be reused with attribution. Their detectors run on their servers, not in the plugin |
| [Sherloq](https://github.com/GuidoBartoli/sherloq) | Desktop image-forensics toolkit (ELA, noise, clone detection, JPEG ghosts, and more) | GPL-3.0 | 3,275 stars, pushed 2026-07-16 | Copyleft. Use as a checklist of techniques; write our own |
| [c2pa-js](https://github.com/contentauth/c2pa-js) / [c2pa-rs](https://github.com/contentauth/c2pa-rs) (Content Authenticity Initiative) | Read and validate C2PA Content Credentials | c2pa-js MIT; c2pa-rs licence shows as "other" on GitHub (expected MIT or Apache-2.0 dual) [verify] | c2pa-js 46 stars, pushed 2026-11-25; c2pa-rs 459 stars, pushed 2026-11-29 | c2pa-js (WebAssembly) could replace our string match for `c2pa` with real signature validation. It is a sizeable download, so load it only when a manifest is present |
| [TruFor](https://github.com/grip-unina/TruFor) (GRIP, Naples) | Forgery detection and localisation with a reliability map | Custom: "informational and nonprofit purposes" only; no OSI licence | 290 stars, pushed 2025-05-29 | Not reusable in an MIT repo. Cite it as the state of the art. Its "reliability map" idea (show where the detector is likely wrong) is worth copying in spirit |

### 1.3 Phishing and URL intelligence

| Source | What it is | Licence / terms | Activity | How to use |
|---|---|---|---|---|
| [OpenPhish community feed](https://github.com/openphish/public_feed) | Phishing URLs, updated every 12 hours | Non-commercial use only, under [OpenPhish terms](https://openphish.com/terms.html) | pushed 2026-11-30 | Fetch at runtime and cache. Do not vendor into the repo |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Phishing domains and URLs, re-tested for liveness | MIT | 1,647 stars, pushed 2026-10-02 | MIT, but large. The "active" list moved from the GitHub repo to phish.co.za, which browsers cannot read directly, so the Pages build publishes a copy with the licence (`scripts/fetch-lists.js`) |
| [MetaMask eth-phishing-detect](https://github.com/MetaMask/eth-phishing-detect) | Allow and block list of crypto-phishing domains, with a fuzzy matcher for lookalikes | DBAD Public Licence v1.2 (checked 2026-11-30: use freely with credit; do not rename or sell the unmodified work) | 1,352 stars, pushed 2026-11-30 | Very actively maintained. Check the licence before fetching; the allow-list is useful for lookalike checks |
| [ScamSniffer scam-database](https://github.com/scamsniffer/scam-database) | Crypto-drainer domains | GPL-3.0 | 274 stars, pushed 2026-11-30 | Already in BACKLOG: fetch at runtime, never vendor |
| [CryptoScamDB blacklist](https://github.com/CryptoScamDB/blacklist) | Crypto scam URLs | No licence | last push 2023-04-29 | Stale. Do not use |
| [phishing_catcher](https://github.com/x0rz/phishing_catcher) | Scores newly issued TLS certificates (CertStream) for phishing keywords | GPL-3.0 | 1,833 stars, last push 2024-08-13 | Ideas only: its keyword and TLD weights are a good list of lookalike signals |
| [PhishTank](https://phishtank.net/) | Community-verified phishing URLs | Free API key after registration ([API info](https://phishtank.net/api_info.php)) | live | Optional key, server mode only [verify registration is open] |
| [urlscan.io](https://urlscan.io/) | Sandbox scan of a URL with screenshot and brand detection | Free account with quotas ([pricing](https://urlscan.io/pricing/)) | live | Optional key. Scans are public by default, so warn the user before submitting |
| [Chainabuse](https://chainabuse.readme.io/) | User reports of scam wallets | Free key | live | Already in BACKLOG |

### 1.4 OSINT and coordination

| Project | Licence | Activity | Position for Scam Bunker |
|---|---|---|---|
| [Sherlock](https://github.com/sherlock-project/sherlock) | MIT | 119,567 stars, pushed 2026-11-30 | Username lookup. Our existing exact-username check on about 60 platforms is enough; wider sweeps raise doxxing risk (BACKLOG "things to avoid" 5) |
| [Maigret](https://github.com/soxoj/maigret) | MIT | 41,466 stars, pushed 2026-11-30 | Describes itself as collecting "a dossier on a person". That is the opposite of our ethics rules. Do not integrate |
| [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) | CC BY-SA 4.0 (data) | Archived November 2026 ("final dataset of 691 websites") | Our `data/sites.json` format is modelled on it. No further updates will come from it |
| [Botometer](https://botometer.osome.iu.edu/) (Indiana University OSoMe) | Client library [botometer-python](https://github.com/osome-iu/botometer-python) MIT | Site now scores Bluesky accounts; "Botometer X" is archival for Twitter data before 31 May 2023 | No integration. Platform APIs keep closing; build on our own copy-paste and timing signals instead |
| Hoaxy | n/a | Retired July 2025 (replaced by OSoMeNet) | Historical reference only (already noted in METHODOLOGY) |

### 1.5 Bangladesh and South Asia

| Organisation | What it does | Why it matters to us |
|---|---|---|
| [Rumor Scanner](https://rumorscanner.com/) | Largest Bangladeshi fact-checker by volume (396 items in August 2026, 275 in September, per its own monthly releases). Has a dedicated scam category ("প্রতারণা") and a "Scam-Checker" section. Its IFCN signatory status has lapsed and been re-applied for ([IFCN application](https://ifcncodeofprinciples.poynter.org/application/public/rumor-scanner/661a8b06ba7689d48141d730)) [verify current status] | Best source of current Bangladeshi scam scripts and of real-world examples for our Bangla rules |
| [Dismislab](https://en.dismislab.com/) | Independent verification and research, Bangla and English, with a public tip form | Methodology write-ups on recycled images and AI images in Bangladesh |
| FactWatch, BOOM Bangladesh, Jachai, AFP Fact Check Bangla, BD FactCheck | Bangladeshi fact-check desks | Together they are the source of the BD-FakeDetect dataset (section 2). "Check it yourself" links should search these sites |
| [BanFakeNews](https://github.com/Rowan1224/FakeNews) (SUST, LREC 2020) | Fake-news dataset research | Academic; data on Kaggle, no licence in the repository |

What we take: link Simple-mode users to a site search of Bangladeshi fact-checkers next to Google Fact Check Explorer, since most Bangla fact-checks are not marked up with ClaimReview and will not appear in Google's tool. Seed Bangla rules from these organisations' published scam write-ups, quoting short phrases only.

---

## 2. Labelled datasets for an accuracy benchmark

Rule for every dataset: **download at test time, never commit it.** Several sets contain real phone numbers, names and political content, and the repo rule is "no real people's personal data". The benchmark should download into a git-ignored cache, check a SHA-256, and skip cleanly when offline. The invented corpora already in `test/fixtures/` remain the committed, always-on test.

### 2.1 Scam, spam and phishing messages

| Dataset | Size and labels | Language | Licence | Redistribute in repo? |
|---|---|---|---|---|
| [Bengali SMS Smishing Dataset](https://huggingface.co/datasets/shariul-islam/bengali-sms-smishing-dataset) (SmishDetect-LLM) | 7,005 SMS: `smish`, `promo`, `normal`; fixed train / validation / test (4,903 / 701 / 1,401) | Bengali script, English, Banglish, code-mixed (labelled per row) | MIT | No. MIT allows it, but rows contain phone numbers that may belong to real people. Some political messages are labelled `promo`, so treat that class with care |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/ml/datasets/sms+spam+collection) | 5,574 SMS: ham / spam | English (UK and Singapore) | CC BY 4.0 | Allowed with attribution, but download instead. Old (2011) and contains no modern smishing |
| [SMS Phishing Dataset](https://data.mendeley.com/datasets/f45bkkt8pr/1) (Mishra and Soni, 2022) | 5,971 SMS: 4,844 ham, 489 spam, 638 smishing | English | CC BY 4.0 | Download. About 4,753 rows duplicate the UCI set ([systematic review, arXiv 2604.11429](https://arxiv.org/html/2604.11429v1)), so de-duplicate before scoring |
| [MOZ-Smishing](https://huggingface.co/datasets/MOZNLP/MOZ-Smishing) | Mobile-money smishing | Mozambican Portuguese | CreativeML OpenRAIL-M | Download. Mobile-money fraud is close to bKash / Nagad fraud |
| [bulwark-bench-tr](https://huggingface.co/datasets/SavienWalker/bulwark-bench-tr) | Small (n < 1K) real inbox with masked personal data; genuine bank alerts, OTPs and parcel notices, plus hard contrast pairs | Turkish, English | CC BY 4.0 | Download. The best public test of **false alarms on genuine notifications**, which is our biggest risk |
| [Korean smishing](https://huggingface.co/datasets/jmjmjm3/kor-smishing-message) | Smishing and ham | Korean | CC BY-NC-SA 4.0 | Download only; non-commercial ShareAlike |
| [zefang-liu phishing emails](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset) | ~18K phishing / safe emails | English | LGPL-3.0 | Download only |
| [Enron spam (SetFit)](https://huggingface.co/datasets/SetFit/enron_spam) | ~33K ham / spam emails | English | none stated | Download only |

### 2.2 URLs

| Dataset | Size | Licence | Notes |
|---|---|---|---|
| [PhiUSIIL Phishing URL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) | 235,795 URLs (134,850 legitimate, 100,945 phishing) | CC BY 4.0 | Good for the link-structure engine. Sample a few thousand with a fixed seed |
| [ealvaradob/phishing-dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset) | URLs, texts, emails and HTML combined | Apache-2.0 | Mixed sources; check overlap with PhiUSIIL |
| Live feeds (OpenPhish, Phishing.Database) | n/a | see 1.3 | A "this week's phishing" test with a time split (section 4). The benign side needs a top-sites list such as Tranco [verify licence] |

### 2.3 Claims and misinformation

| Dataset | Size and labels | Language | Licence | Notes |
|---|---|---|---|---|
| [BD-FakeDetect](https://data.mendeley.com/datasets/mc9n3gpw38) (v2, Feb 2026) | 5,929 items from Rumor Scanner, FactWatch, BOOM Bangladesh and Jachai; 8 classes including **Scam**, False, Misleading, Altered, Satire, True; image paths | Bangla | CC BY 4.0 | 1.43 GB with images. The `Scam` rows are a ready Bangladeshi scam test set; the image rows test recycled-image detection |
| [MultiClaim](https://zenodo.org/records/7737983) | 206K fact-checks in 39 languages, 28K posts, 31K post-to-fact-check pairs; includes Bengali fact-checks | 39 | Available on request for research only | Good for claim-matching research. Cannot ship it |
| [claimreview-data](https://github.com/MartinoMensio/claimreview-data) (MisinfoMe) | Daily ClaimReview snapshot with normalised ratings | many | CC BY-NC-SA 4.0 | Non-commercial ShareAlike. Use only for offline evaluation |
| [BanFakeNews](https://github.com/Rowan1224/FakeNews) | ~50K Bangla news articles, ~1.3K fake | Bangla | none stated in the repo; data on Kaggle | Article-level, not message-level. Low priority |
| [Cofacts](https://huggingface.co/datasets/Cofacts/line-msg-fact-check-tw) | Hundreds of thousands of forwarded LINE messages with community replies | Chinese | CC BY-SA 4.0, gated | Reference only |

### 2.4 Images

No public dataset tests "is this AI-generated?" in a way that predicts real-world accuracy (section 4.3). For our purposes, the useful image tests are:
- **Recycled images:** BD-FakeDetect's `Altered` and `False` rows with images, plus our own invented fixtures for perceptual-hash matching.
- **Metadata and provenance:** the C2PA [public test files](https://github.com/c2pa-org/public-testfiles) [verify location and licence] for Content Credentials parsing.

---

## 3. Free AI models and APIs

PRODUCT.md already fixes the architecture: rules always on, an optional on-device classifier, an optional small on-device LLM for explanations, and optional cloud models with the user's own key. This section names the candidates.

### 3.1 On-device text classifiers (transformers.js, ONNX)

Runtime: [transformers.js](https://github.com/huggingface/transformers.js) (Apache-2.0, 16,459 stars, release 4.3.2 on 2026-10-28). Load it from a CDN on first use only; it must not become an npm dependency.

| Model | What it does | Size (ONNX) | Licence | Verdict |
|---|---|---|---|---|
| [onnx-community/phishing-scam-detector-base-ONNX](https://huggingface.co/onnx-community/phishing-scam-detector-base-ONNX) (from [Horizon-Labs/phishing-scam-detector-base](https://huggingface.co/Horizon-Labs/phishing-scam-detector-base), mmBERT-base, 307M parameters) | 3 labels: `fraud`, `spam`, `legitimate`. Lists Bengali, Hindi, Urdu and about 35 other languages | int8 `model_quantized.onnx` 309 MB; q4f16 456 MB; fp16 616 MB | Apache-2.0 | **Best candidate.** Its card reports AUC 0.979 and recall 0.95 on the Bengali/Banglish smishing test split, but also a false-alarm rate of about 11% on normal messages at the default threshold, and **about half of genuine bank, OTP and parcel notifications flagged** on a real Turkish inbox. The card includes a train/test overlap audit. Use it as a moderate signal with a threshold set on our own benchmark, never alone. 309 MB is too big to download without asking: make it an explicit "deeper check" |
| [Xenova/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7](https://huggingface.co/Xenova/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7) | Zero-shot NLI in about 100 languages ("this message asks for a payment before a job starts") | int8 317 MB; q4f16 454 MB | Base model MIT | Useful for typing scams without training data. Same size class as the classifier above, and slower (one pass per label) |
| [Xenova/nli-deberta-v3-xsmall](https://huggingface.co/Xenova/nli-deberta-v3-xsmall) | Zero-shot NLI, English only | small (exact size not recorded) [verify] | Base model Apache-2.0 | English-only fallback |
| [mrm8488/bert-tiny-finetuned-sms-spam-detection](https://huggingface.co/mrm8488/bert-tiny-finetuned-sms-spam-detection) | English SMS spam, 4.4M parameters | ~17 MB float32; **no ONNX file** | **No licence stated** | Do not use. Trained on UCI SMS, so it scores well there and poorly elsewhere (false-alarm rate 0.54 on real smishing in other languages, per the Horizon-Labs comparison) |
| [cybersectony/phishing-email-detection-distilbert_v2.4.1](https://huggingface.co/cybersectony/phishing-email-detection-distilbert_v2.4.1) (+ ONNX conversion) | English emails and URLs | ~67M parameters | Apache-2.0 (base); the ONNX copy states no licence | False-alarm rate 0.88 on non-English smishing in the same comparison. Not for our users |
| [CrabInHoney/urlbert-tiny-v4-phishing-classifier](https://huggingface.co/CrabInHoney/urlbert-tiny-v4-phishing-classifier) | URL-only classifier, 3.7M parameters | ~15 MB; no ONNX in the repo (a v5 exists) | Apache-2.0 | Worth benchmarking against our link rules on PhiUSIIL. Would need an ONNX export |

No small Bangla-specific scam classifier with a licence and evaluation exists on the Hub today. A Hub search for "bangla spam" returns one unlicensed, undocumented upload. Training one is possible (the Bengali smishing set is MIT) but is a project, not a task.

### 3.2 On-device instruct LLMs (explanations only)

| Model | Download (q4f16) | Licence | Notes |
|---|---|---|---|
| [onnx-community/Qwen3-0.6B-ONNX](https://huggingface.co/onnx-community/Qwen3-0.6B-ONNX) | 570 MB | Apache-2.0 (Qwen3) | Smallest usable option. Bangla output quality unknown [verify] |
| [onnx-community/gemma-3-1b-it-ONNX](https://huggingface.co/onnx-community/gemma-3-1b-it-ONNX) | 763 MB | Gemma Terms of Use (not OSI; has a use policy) | Gemma lists broad multilingual training |
| [onnx-community/Llama-3.2-1B-Instruct-ONNX](https://huggingface.co/onnx-community/Llama-3.2-1B-Instruct-ONNX) | 1.09 GB | Llama 3.2 Community Licence (not OSI; attribution and use policy) | |
| [onnx-community/Qwen2.5-1.5B-Instruct](https://huggingface.co/onnx-community/Qwen2.5-1.5B-Instruct) | 1.22 GB | Apache-2.0 (Qwen2.5 1.5B) [verify] | |
| [WebLLM](https://github.com/mlc-ai/web-llm) | model-dependent | Apache-2.0 (engine) | Alternative runtime, WebGPU only, release v0.2.89 on 2026-11-17 |

Honest position: a 0.6B to 1.5B model can rephrase our rule findings into plain language but cannot be trusted to judge a message. It hallucinates and will agree with whatever the prompt implies. Use it only to explain findings that the rules or the classifier have already produced, and label its text as AI-written. Downloads of 0.6 to 1.2 GB rule it out on most phones in our target markets; make it desktop-only and opt-in.

### 3.3 On-device AI-image detectors

Available ONNX or transformers.js-compatible detectors include [umm-maybe/AI-image-detector](https://huggingface.co/umm-maybe/AI-image-detector) (CC BY 4.0, trained in 2022), [Ateeqq/ai-vs-human-image-detector](https://huggingface.co/Ateeqq/ai-vs-human-image-detector) (Apache-2.0), [haywoodsloan/ai-image-detector-deploy](https://huggingface.co/haywoodsloan/ai-image-detector-deploy) (Apache-2.0) and [Organika/sdxl-detector](https://huggingface.co/Organika/sdxl-detector) (CC BY-NC 3.0, non-commercial, so excluded). Research does not support relying on any of them:
- A NeurIPS 2025 benchmark of 11 detectors ("[Is AI-generated image detection a solved problem?](https://neurips.cc/virtual/2025/poster/121688)") found large drops on real-world data: under ordinary perturbations accuracy on fake images often fell below 35%, and on social-media content detectors "often mis-classif[ied] nearly all samples as real".
- Detectors trained on one generator lose 20 to 60 percentage points on unseen generators ([Berkeley iSchool review](https://www.ischool.berkeley.edu/sites/default/files/bb_paper.pdf); [ICML 2026, PROBE](https://proceedings.mlr.press/v306/cao26s.html)).

Recommendation: do not ship a pixel-based AI-image classifier as a signal. Keep the current approach (provenance metadata, C2PA, generator signatures) and the existing rule that statistical signals are weak. If one is ever added, show it only in Investigator mode, labelled weak, with the benchmark result beside it.

### 3.4 OCR for screenshots

[tesseract.js](https://github.com/naptha/tesseract.js) (Apache-2.0, 38,878 stars, v7.0.0 on 2025-12-15, 15 to 35% faster than v6) with Bengali (`ben`) and English (`eng`) models from [tessdata_fast](https://github.com/tesseract-ocr/tessdata_fast) or [tessdata_best](https://github.com/tesseract-ocr/tessdata_best) (both Apache-2.0). Bengali OCR quality on phone screenshots is untested here; measure it on BD-FakeDetect images before promising it. Banglish is Latin script and works with `eng`.

### 3.5 Free cloud APIs with the user's own key

All of these are opt-in, with the key kept in the user's browser. "Data policy" is what happens on the **free** tier, which is what matters for privacy.

| Provider | OpenAI-compatible endpoint | Free allowance | Browser CORS | Free-tier data policy |
|---|---|---|---|---|
| **Google Gemini API** | `https://generativelanguage.googleapis.com/v1beta/openai/` [docs] | Free tier on several Flash and Flash-Lite models and Gemma; per-model limits are shown in AI Studio ([pricing](https://ai.google.dev/gemini-api/docs/pricing), [rate limits](https://ai.google.dev/gemini-api/docs/rate-limits)) | **Yes [tested]**: preflight returned `access-control-allow-origin` for a GitHub Pages origin with `authorization, content-type` | **Prompts and responses are used to improve Google products, and human reviewers may read them**, except for users in the EEA, Switzerland and the UK, where paid-tier terms apply ([terms](https://ai.google.dev/gemini-api/terms)). Bangladesh is not covered by that exception. The opt-in screen must say this plainly |
| **Groq** | `https://api.groq.com/openai/v1` [docs] | Docs table: e.g. `openai/gpt-oss-20b`, `openai/gpt-oss-120b`, `qwen/qwen3.8-27b` at 30 requests/min, 1,000 requests/day, 8K tokens/min, 200K tokens/day ([rate limits](https://console.groq.com/docs/rate-limits)); the page calls these base limits and says your own limits page is authoritative | Widely reported to work [verify] | No retention by default; logs up to 30 days only for troubleshooting or abuse; Zero Data Retention can be switched on by any customer ([your data](https://console.groq.com/docs/your-data)). Best privacy of the free options |
| **Cerebras** | `https://api.cerebras.ai/v1` [docs] | e.g. `gpt-oss-120b`: 5 requests/min, 1M tokens/day ([rate limits](https://inference-docs.cerebras.ai/support/rate-limits)); free tier has a 65K context [verify] | Reported to work from the browser (Big-AGI turns on direct browser calls for Cerebras by default) [verify] | Privacy policy says inputs and outputs of inference are not retained [verify the exact wording] |
| **OpenRouter** (`:free` models) | `https://openrouter.ai/api/v1` | 20 requests/min; 50 requests/day, or 1,000/day after buying at least 10 credits ([limits](https://openrouter.ai/docs/api/reference/limits)) | Yes [verify] | OpenRouter itself stores nothing unless you opt in, but the upstream provider of a free model may log or train on prompts. Users must set the privacy filter to exclude providers that train ([data collection](https://openrouter.ai/docs/guides/privacy/data-collection)) |
| **Mistral** (free "Experiment" plan) | `https://api.mistral.ai/v1` | Roughly 1 request/second and a monthly token allowance [verify] | Reported **not** to send CORS headers [verify] | **May use inputs and outputs for training unless the user opts out** in the admin console [verify on mistral.ai legal terms] |
| **Cloudflare Workers AI** | `https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/ai/v1` | 10,000 Neurons/day free ([pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/)) | The REST API is not meant for browsers [verify]; would need the user to deploy their own Worker | Needs an account ID and token; too technical for Simple mode |
| **Hugging Face Inference Providers** | `https://router.huggingface.co/v1` | **Free accounts get no monthly credits**; PRO gets $2/month ([pricing](https://huggingface.co/docs/inference-providers/pricing)) | [verify] | Not a free option any more |
| **GitHub Models** | n/a | **Retired on 30 July 2026**: playground, catalogue and inference API are gone ([GitHub Docs](https://docs.github.com/en/github-models)) | n/a | Remove from PRODUCT.md's provider list |

Order of preference for the BYO-key picker: Groq (privacy, speed), Cerebras, OpenRouter with the training filter on, then Gemini with a clear warning. Ollama remains the private option for laptops.

---

## 4. How the best tools measure and report accuracy

### 4.1 What good evaluation looks like

1. **Report false alarms on genuine look-alikes separately.** The most useful number in the Horizon-Labs model card is not AUC; it is "about half of genuine bank alerts, one-time codes and parcel notices are flagged" on a real inbox, while the headline smishing tests looked excellent. Genuine notifications are what our users receive most, and a false "scam" on a real bank message teaches people to ignore us. Our benchmark must have a "genuine notifications" slice (invented, plus bulwark-bench-tr) and report its false-alarm rate on its own line.
2. **Report at the operating point, not only AUC.** Give precision, recall and false-alarm rate at each verdict threshold we actually use (Suspicious, Likely scam, Scam), with counts, not just percentages.
3. **Slice by language and source.** The same model scored AUC 0.979 on Bengali SMS but caught only 32% of Portuguese smishing at the default threshold. Report Bengali script, Banglish, English and code-mixed separately.
4. **Check for train/test overlap.** Classic sets leak into training data: the Mendeley smishing set shares about 4,753 rows with UCI, and several English models are trained on UCI, which explains their near-perfect English scores. Before scoring, de-duplicate across sets (normalised text and character 5-gram Jaccard, as the Horizon-Labs audit did) and against our own rule test phrases.
5. **Split by time.** Security classifiers decay as attackers change scripts. TESSERACT ([USENIX Security 2019](https://www.usenix.org/system/files/sec19fall_pendlebury_prepub.pdf)) showed that random train/test splits inflate results by up to 50% and that the test set must keep a realistic ratio of benign to malicious items. For us: score rules written before a date only on messages from after it, and keep a realistic share of benign messages (most messages people check are not scams).
6. **Publish the method and the misses.** IFCN asks for transparent methods and corrections. We should publish the benchmark report with each release, including a list of the worst false positives (invented or masked).

### 4.2 Calibration: what a number shown to users must mean

- Raw classifier outputs are not probabilities. PRODUCT.md currently proposes wording such as "An on-device AI model rates this 92% likely to be a scam". Unless the score has been calibrated on our benchmark (for example by isotonic regression or a simple reliability table), that sentence is false precision. Recommendation: map scores to the existing strength bands (weak / moderate / strong) using thresholds chosen on the benchmark, and show the band. Investigator mode can show the raw score labelled "uncalibrated model score".
- Keep the ICD 203 estimative language (METHODOLOGY 3.2) for the combined verdict. Words such as "likely" should correspond to measured precision bands on the benchmark.

### 4.3 How the best tools combine rules, ML and LLMs

| Tool | Rules / exact matching | ML | LLM | Human |
|---|---|---|---|---|
| CheckMate | Exact hash, stripped text, image hash | Auto-categoriser, embedding similarity, OCR | Writes the rationale; acts as one AI voter | Volunteer vote decides |
| Cofacts | Text match against earlier messages | Similarity search (Elasticsearch) | Experiments with AI replies [verify] | Volunteer replies |
| Full Fact AI | Topic and claim filters | BERT claim detection; hybrid matcher | Generative claim matcher | Journalists decide |
| InVID plugin | Metadata and keyframes | Server-side synthetic-image and deepfake scores, shown as leads | none | Journalist |
| Horizon-Labs classifier | none | Student classifier | 27B teacher labels the training data | Users set threshold |

The common pattern: deterministic matching first (cheap, explainable, near-zero false positives), ML to rank and categorise, LLMs to explain or to label training data, and humans for anything published. None of them lets an LLM alone produce the verdict. Scam Bunker's PRODUCT.md design (rules as the explanation of record, ML as an extra labelled reason, LLM for wording) matches this.

---

## 5. Licence rules for reuse

Scam Bunker's code is MIT. In short:
- **MIT, Apache-2.0, BSD:** code and models may be reused with attribution. Apache-2.0 needs the NOTICE kept.
- **GPL-3.0 / LGPL-3.0 (CheckMate, Feluda, Sherloq, phishing_catcher, ScamSniffer data, zefang-liu emails):** do not copy code or vendor data. Fetch data at runtime, or use only for offline evaluation.
- **CC BY-SA 4.0 (WhatsMyName-derived `data/sites.json`, Cofacts data):** ShareAlike applies to the data file and its adaptations. Keep such files separate and labelled, as `data/README.md` already does.
- **Non-commercial (OpenPhish, claimreview-data, Korean smishing, Organika, TruFor):** keep out of the repo. Using them at runtime in a free tool is a grey area; prefer alternatives.
- **Model licences that are not OSI (Gemma, Llama 3.2):** the user downloads them directly from Hugging Face; we must link the licence and use policy before the download.
- **No licence stated:** treat as all rights reserved.

---

## 6. What Scam Bunker adopts next

Ordered by value to an ordinary person checking a message, then by effort. Items already in BACKLOG.md are referenced rather than repeated.

1. **Build the accuracy benchmark before adding any model** (`test/bench/`, already planned in PRODUCT.md). Download at test time into a git-ignored cache with SHA-256 checks; skip offline. First sets: Bengali SMS Smishing test split (MIT), UCI SMS and Mishra–Soni smishing (CC BY 4.0, de-duplicated), the `Scam` rows of BD-FakeDetect (CC BY 4.0), a seeded PhiUSIIL sample for links (CC BY 4.0), bulwark-bench-tr for genuine notifications (CC BY 4.0), plus our committed invented corpora. Report precision, recall and false-alarm rate per verdict level and per language/script, with a separate "genuine notifications" line and an overlap audit. Run it in CI as a report, not a pass/fail gate, at first.
2. **Fix the PRODUCT.md provider list:** remove GitHub Models (retired 30 July 2026) and note that Hugging Face free accounts no longer get inference credits.
3. **Local template matching** (BACKLOG P2-1), in the CheckMate order: exact hash, then normalised text, then shingle similarity. Store a PII-stripped copy of the text. This gives the fastest real-world gain for repeated scam waves.
4. **Screenshot OCR intake adapter** with tesseract.js v7 and `ben` + `eng` models, loaded only when an image is dropped. Measure Bengali OCR accuracy on BD-FakeDetect images before advertising Bangla OCR.
5. **Optional on-device classifier**: `onnx-community/phishing-scam-detector-base-ONNX`, int8 (309 MB), behind an explicit "deeper check (downloads 309 MB once)" button. Thresholds come from step 1; the score is shown as a weak or moderate band, never as a percentage, and can never produce a "scam" verdict on its own. Ship it only if it improves the combined result on the benchmark, especially the genuine-notification false-alarm rate.
6. **BYO-key cloud models in static mode**, in this order: Groq, Cerebras, OpenRouter (with the "no training" filter), Gemini (with a plain warning that free-tier prompts may be read by Google reviewers and used for training outside the EEA, Switzerland and the UK). Each opt-in screen states what is sent. Mistral and Cloudflare only in server mode, if at all.
7. **Runtime phishing-domain lookups**: Phishing.Database active list (MIT), OpenPhish community feed (non-commercial, runtime only), MetaMask's list after its licence is confirmed, ScamSniffer as already planned. Cache in the browser; grade a hit as community-sourced (C2). Done in `public/feeds.js` / `server/feeds.js`: whole lists downloaded at runtime and matched on the device, never vendored.
8. **Real C2PA validation** with c2pa-js (MIT), loaded only when a manifest marker is found, replacing "Content Credentials present (not validated)" with a validated or failed result.
9. **Bangladeshi fact-check links**: add a "search Bangladeshi fact-checkers" action (Rumor Scanner, Dismislab, FactWatch, BOOM Bangladesh, Jachai, AFP Bangla) beside Google Fact Check Explorer, and seed Bangla rules from their published scam write-ups.
10. **Do not adopt**: pixel-based AI-image detectors as a verdict signal, Maigret-style dossiers, Botometer integration, TruFor or other non-commercial code, small LLMs as judges.

---

## Source index (accessed 2026-11-30)

Repositories and datasets are linked inline. Key pages:
- Horizon-Labs, [phishing-scam-detector-base model card](https://huggingface.co/Horizon-Labs/phishing-scam-detector-base) (evaluation, Turkish inbox false alarms, overlap audit)
- [Bengali SMS Smishing Dataset card](https://huggingface.co/datasets/shariul-islam/bengali-sms-smishing-dataset)
- [BD-FakeDetect](https://data.mendeley.com/datasets/mc9n3gpw38), Mendeley Data, DOI 10.17632/mc9n3gpw38.2
- [SMS phishing attacks and defenses: a systematic review](https://arxiv.org/html/2604.11429v1), arXiv 2604.11429
- Pendlebury et al., [TESSERACT](https://www.usenix.org/system/files/sec19fall_pendlebury_prepub.pdf), USENIX Security 2019
- [Is AI-generated image detection a solved problem?](https://neurips.cc/virtual/2025/poster/121688), NeurIPS 2025
- [CheckMate README](https://github.com/bettersg/checkMate) (architecture and data model)
- [Full Fact AI](https://fullfact.org/ai/); [Full Fact Report 2026](https://fullfact.org/policy/reports/full-fact-report-2026/)
- Gemini API [terms](https://ai.google.dev/gemini-api/terms), [pricing](https://ai.google.dev/gemini-api/docs/pricing), [OpenAI compatibility](https://ai.google.dev/gemini-api/docs/openai)
- Groq [rate limits](https://console.groq.com/docs/rate-limits), [your data](https://console.groq.com/docs/your-data)
- Cerebras [rate limits](https://inference-docs.cerebras.ai/support/rate-limits)
- OpenRouter [limits](https://openrouter.ai/docs/api/reference/limits), [data collection](https://openrouter.ai/docs/guides/privacy/data-collection)
- Cloudflare Workers AI [pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/)
- Hugging Face Inference Providers [pricing](https://huggingface.co/docs/inference-providers/pricing)
- GitHub Models [retirement notice](https://docs.github.com/en/github-models)
- [Botometer](https://botometer.osome.iu.edu/)
