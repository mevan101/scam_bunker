# Scam Bunker: models, datasets and free APIs (engineer list)

_Engineer-facing companion to [LANDSCAPE.md](LANDSCAPE.md). Items are tagged tested / api / docs / verify / unverified. Datasets are downloaded at test time and never committed (several contain real phone numbers)._

Checked 2026-11-30. Companion to `docs/LANDSCAPE.md`.
Status tags: **[tested]** = called live in this session; **[api]** = read from GitHub / Hugging Face API metadata; **[docs]** = official docs page, not called; **[verify]** = secondary source or memory, confirm before building; **[unverified]** = could not check.

General rules
- Zero npm dependencies: load transformers.js / tesseract.js / c2pa-js lazily from a pinned CDN URL (exact version, SRI hash), or self-host under `public/vendor/` if maintainers prefer. Never add to package.json.
- Datasets: download at test time into a git-ignored cache (e.g. `test/bench/.cache/`), verify SHA-256, skip with a clear message when offline. Never commit rows (real phone numbers / political content present in several sets).
- HF file URL pattern: `https://huggingface.co/<repo>/resolve/main/<path>`. HF API tree for sizes: `https://huggingface.co/api/models/<repo>/tree/main/onnx`.

---

## A. On-device text models (transformers.js 4.3.2, Apache-2.0)

CDN: `https://cdn.jsdelivr.net/npm/@huggingface/transformers@4.3.2` [api: release 4.3.2 published 2026-10-28; exact dist file path [verify]].

| HF repo id | Task | ONNX files and sizes [api] | Licence | Notes |
|---|---|---|---|---|
| `onnx-community/phishing-scam-detector-base-ONNX` | text-classification, labels `fraud` / `spam` / `legitimate` | `onnx/model_quantized.onnx` = `model_int8.onnx` 308,518,024 B; `model_uint8.onnx` 308,518,064; `model_q4f16.onnx` 456,294,109; `model_fp16.onnx` 615,770,276; `model_bnb4.onnx` 849,545,051; `model_q4.onnx` 856,474,905; `model.onnx` 1,230,704,952 | Apache-2.0 [api] | Source: `Horizon-Labs/phishing-scam-detector-base` (mmBERT-base, 307,532,547 params, max length 384, langs incl. `bn`, `hi`, `ur`). Use `{ dtype: 'q8' }`. Card metrics: bn/Banglish SMS test AUC 0.979, F1@0.5 0.946, FPR 0.112, recall 0.952; real Turkish inbox genuine-notification false alarms 53% @0.5, 37% @0.7, 15% @0.9 [docs: model card]. Score = P(fraud) (or P(fraud)+P(spam) for "unwanted") |
| `Horizon-Labs/phishing-scam-detector-base` | same | `onnx/model.onnx`, `onnx/model_quantized.onnx` (card says int8-embeddings file is 641 MB) | Apache-2.0 | Original repo; contains `eval/`, `code/`, SHA256SUMS. Prefer the onnx-community copy for transformers.js dtype naming |
| `Xenova/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7` | zero-shot-classification | `model_int8.onnx` 317,250,309; `model_quantized.onnx` 338,679,132; `model_q4f16.onnx` 454,245,538; `model_fp16.onnx` 558,802,560; `model.onnx` 1,116,115,064 | Repo states none; base `MoritzLaurer/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7` is MIT [api] | ~100 languages incl. bn. One forward pass per candidate label |
| `Xenova/nli-deberta-v3-xsmall` | zero-shot, English | sizes not recorded [unverified] | base `cross-encoder/nli-deberta-v3-xsmall` Apache-2.0 | English fallback |
| `onnx-community/phishing-email-detection-distilbert_v2.4.1-ONNX` | English phishing email | full onnx set | Repo states none; base `cybersectony/...` Apache-2.0 | Card comparison: FPR 0.88 on non-English smishing. Not recommended |
| `mrm8488/bert-tiny-finetuned-sms-spam-detection` | English SMS spam | **no ONNX**; 4,386,690 params | **none stated** | Do not use |
| `CrabInHoney/urlbert-tiny-v4-phishing-classifier` | URL classifier | **no ONNX**; 3,686,210 params (~15 MB) | Apache-2.0 | Newer `CrabInHoney/urlbert-tiny-v5` exists [unverified details]. Needs ONNX export to use in browser |
| `jhu-clsp/mmBERT-base` | base encoder for fine-tuning a Bangla model | | [verify licence] | If we train our own on the MIT Bengali smishing set |

Bangla-specific scam classifier with licence + eval: **none found** [api search "bangla spam" -> only `war1971/bangla_spam_detection_model`, MIT, 0 downloads, no card].

## B. On-device instruct LLMs (explanation only)

| HF repo id | q4f16 size [api] | Other sizes [api] | Licence |
|---|---|---|---|
| `onnx-community/Qwen3-0.6B-ONNX` | `model_q4f16.onnx` 569,789,750 B | int8 617,687,478; fp16 1,202,829,402; also `onnxruntime/webgpu/webgpu-int4-kld-block-32/` variant | Qwen3 Apache-2.0 (repo card states none) [verify]. Newer `onnx-community/Qwen3-0.6B-ONNX-OPT` exists |
| `onnx-community/gemma-3-1b-it-ONNX` | `model_q4f16.onnx` 461,341 + `.onnx_data` 763,067,904 | q4 859 MB; int8 1.0 GB | Gemma terms [api] |
| `onnx-community/gemma-3-270m-it-ONNX` | not recorded [unverified] | | Gemma terms |
| `onnx-community/Llama-3.2-1B-Instruct-ONNX` | `model_q4f16.onnx` 149,790 + `.onnx_data` 1,089,605,632 | int8 1.24 GB | llama3.2 [api] |
| `onnx-community/Qwen2.5-1.5B-Instruct` | `model_q4f16.onnx` 1,221,878,940 | int8 1.58 GB | repo states none; Qwen2.5-1.5B Apache-2.0 [verify] |
| `onnx-community/Qwen2.5-0.5B-Instruct` | not recorded | | [verify] |
| `onnx-community/Phi-3.5-mini-instruct-onnx-web` | not recorded (~2 GB+) [unverified] | | MIT [api] |
| `onnx-community/granite-4.0-350m-ONNX-web` | not recorded | | Apache-2.0 [api] |
| WebLLM `mlc-ai/web-llm` v0.2.89 (2026-11-17) | model list at webllm.mlc.ai | | Apache-2.0 engine [api] |

Bangla generation quality of all of these: [unverified]. Benchmark before offering in Bangla.

## C. Image models

| HF repo id | Licence [api] | ONNX | Recommendation |
|---|---|---|---|
| `umm-maybe/AI-image-detector` | CC BY 4.0 | [unverified] | 2022-era; will miss modern generators |
| `Ateeqq/ai-vs-human-image-detector` | Apache-2.0 | [unverified] | |
| `haywoodsloan/ai-image-detector-deploy` | Apache-2.0 | ONNX copy `SoldadoXara/ai-image-detector-deploy-ONNX` (Apache-2.0) | |
| `Organika/sdxl-detector` | CC BY-NC 3.0 | | Excluded (non-commercial) |
| `Smogy/SMOGY-Ai-images-detector` (+ `onnx-community/SMOGY-Ai-images-detector-ONNX`) | CC BY-NC 4.0 | yes | Excluded (non-commercial) |
| `Falconsai/nsfw_image_detection` (+ `onnx-community/nsfw_image_detection-ONNX`) | Apache-2.0 | yes | Possibly useful to blur sextortion evidence previews; not a scam signal |

Overall: do not use AI-image classifiers as verdict signals (NeurIPS 2025 AIGIBench: fake-image accuracy often < 35% under perturbation; social-media content mostly misclassified as real).

## D. OCR

- `tesseract.js` v7.0.0 (2025-12-15), Apache-2.0 [api]. CDN `https://cdn.jsdelivr.net/npm/tesseract.js@7.0.0/dist/tesseract.min.js` [verify path].
- Language data: `ben.traineddata`, `eng.traineddata` from `tesseract-ocr/tessdata_fast` (Apache-2.0, last push 2024-08-01) or `tessdata_best` (Apache-2.0). tesseract.js default langPath serves `.traineddata.gz` via jsDelivr `@tesseract.js-data/<lang>` packages [verify]. File sizes [unverified].
- Bengali accuracy on phone screenshots [unverified]; test on BD-FakeDetect images.

## E. C2PA

- `contentauth/c2pa-js` MIT, pushed 2026-11-25 [api]. npm package name and WASM size [verify]. Load only when JUMBF/`c2pa` marker found.
- `contentauth/c2pa-rs` licence shows NOASSERTION on GitHub [api]; expected MIT/Apache-2.0 dual [verify LICENSE files].

---

## F. Datasets

| Name | Download URL | Size / labels | Licence | Redistribute in repo | Notes |
|---|---|---|---|---|---|
| Bengali SMS Smishing | `https://huggingface.co/datasets/shariul-islam/bengali-sms-smishing-dataset/resolve/main/data/test-00000-of-00001.parquet` (also train/validation parquet) | 7,005 rows; test 1,401; cols `label` (smish/promo/normal), `text`, `source` (Bengali/English/Banglish/CodeMix); ~588 KB total [api] | MIT [api] | No (real-looking BD phone numbers; political "promo" rows) | Parquet: need a small parquet reader, or use HF datasets-server rows API `https://datasets-server.huggingface.co/rows?dataset=shariul-islam/bengali-sms-smishing-dataset&config=default&split=test&offset=0&length=100` (JSON, paginate by 100) [verify endpoint still live]. Mirrors exist (`sujonsamir/`, `MdMaruf120/`, `Piash2026/` ...) – use the original |
| UCI SMS Spam Collection | `https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip` (198.6 KB) | 5,574; ham/spam; TSV `SMSSpamCollection` | CC BY 4.0 [docs] | Allowed with attribution; still prefer download | Also HF `ucirvine/sms_spam` (parquet, licence field "unknown") |
| SMS Phishing (Mishra & Soni 2022) | `https://data.mendeley.com/public-api/zip/f45bkkt8pr/download/1` (463 KB) | 5,971: 4,844 ham, 489 spam, 638 smishing | CC BY 4.0 [docs] | Download | ~4,753 rows overlap UCI: de-duplicate |
| PhiUSIIL Phishing URL | `https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip` (14.7 MB zip; CSV 54.2 MB) | 235,795 URLs (134,850 legit / 100,945 phishing) + features | CC BY 4.0 [docs] | Download; sample with fixed seed | Kaggle mirror says CC BY-SA; use UCI |
| BD-FakeDetect v2 | `https://data.mendeley.com/public-api/zip/mc9n3gpw38/download/2` (1.43 GB) | 5,929 Bangla items, 8 classes incl. Scam; images | CC BY 4.0 [docs] | Download | DOI 10.17632/mc9n3gpw38.2. Text-only subset desirable; check whether a separate CSV can be fetched [unverified] |
| bulwark-bench-tr | `https://huggingface.co/datasets/SavienWalker/bulwark-bench-tr/resolve/main/data/real_sms.jsonl` (+ `real_email.jsonl`, `real_other.jsonl`, `hard_synthetic_v1.jsonl`, `hard_synthetic_v2.jsonl`) | n < 1K; genuine vs unwanted; masked PII | CC BY 4.0 [api] | Download | Exclude rows marked ambiguous (per card) [verify field name] |
| MOZ-Smishing | `https://huggingface.co/datasets/MOZNLP/MOZ-Smishing/resolve/main/test.csv` | mobile-money smishing, pt | creativeml-openrail-m [api] | Download | |
| Korean smishing | `jmjmjm3/kor-smishing-message` | ko | CC BY-NC-SA 4.0 [api] | No | Offline eval only |
| zefang-liu phishing emails | `https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv` | ~18K emails | LGPL-3.0 [api] | No | |
| Enron spam | `https://huggingface.co/datasets/SetFit/enron_spam/resolve/main/test.jsonl` | | none stated [api] | No | |
| ealvaradob/phishing-dataset | `.../resolve/main/combined_reduced.json` (also `texts.json`, `urls.json`, `webs.json`) | mixed | Apache-2.0 [api] | Allowed; still download | Check overlap with UCI / PhiUSIIL |
| SMS Spam multilingual (MT) | `dbarbedillo/SMS_Spam_Multilingual_Collection_Dataset` `data-augmented.csv` | UCI machine-translated to 21 langs incl. bn | "gpl" [api] | No | Machine translation: weak evidence for real Bangla |
| MultiClaim | Zenodo 7737983 (on request) | 206K fact-checks / 28K posts / 31K pairs, 39 langs | research-only on request [docs] | No | |
| claimreview-data | GitHub releases of `MartinoMensio/claimreview-data` | daily ClaimReview snapshot | CC BY-NC-SA 4.0 [api README] | No | |
| Cofacts | `Cofacts/line-msg-fact-check-tw` (gated) | 100K–1M, zh | CC BY-SA 4.0 [api] | No | |
| BanFakeNews | Kaggle `cryptexcode/banfakenews` | ~50K articles | none in repo [api] | No | Needs Kaggle login |

Benign-URL list for link tests: Tranco top list (`https://tranco-list.eu/`) [verify licence/terms].
Phishing feeds for time-split tests: OpenPhish `https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt` [verify path; non-commercial terms]; Phishing.Database active domains (MIT) – file path in repo README [verify].

---

## G. Free cloud LLM APIs (user's own key, browser-direct)

| Provider | Base URL (OpenAI-compatible) | Free limits | CORS from browser | Free-tier data policy |
|---|---|---|---|---|
| Gemini API | `https://generativelanguage.googleapis.com/v1beta/openai/` (chat: `.../chat/completions`; header `Authorization: Bearer <key>`) [docs] | Free tier on Gemini 3.x Flash / Flash-Lite, 2.5 Flash / Flash-Lite / Pro, Gemma 4 per pricing page; per-model RPM/RPD only shown in AI Studio [docs; numbers unverified] | **Yes [tested]**: OPTIONS from `Origin: https://example.github.io` -> 200, `access-control-allow-origin` echoed, methods incl. POST, headers `authorization,content-type` | Free ("Unpaid") use: content used to improve Google products and ML; **human reviewers may read inputs/outputs**; EEA/CH/UK get paid-tier terms (no training) [docs: ai.google.dev/gemini-api/terms] |
| Groq | `https://api.groq.com/openai/v1` [docs] | Docs table: `openai/gpt-oss-20b`, `openai/gpt-oss-120b`, `qwen/qwen3.8-27b`: 30 RPM, 1K RPD, 8K TPM, 200K TPD; `whisper-large-v3(-turbo)`: 20 RPM, 2K RPD [docs; page labels them base limits, account Limits page is authoritative] | [verify] (proxy blocked my test) | Not retained by default; up to 30-day logs only for reliability/abuse; ZDR toggle for all customers [docs] |
| Cerebras | `https://api.cerebras.ai/v1` [docs] | `gpt-oss-120b`: 5 RPM, 30K uncached TPM, 1M TPH, 1M TPD; `qwen-3.8-27b`: 300 RPM [docs, table not labelled free vs paid – verify]; free context 65K [verify] | Reported yes (Big-AGI enables direct browser calls by default) [verify] | Privacy policy: inference inputs/outputs not retained [verify wording] |
| OpenRouter | `https://openrouter.ai/api/v1` | `:free` models: 20 RPM; 50 RPD (<10 credits ever bought) or 1,000 RPD (>=10) [docs] | [verify] | OpenRouter stores nothing unless opted in; upstream free providers may log/train – set account privacy to exclude training providers [docs] |
| Mistral (Experiment plan) | `https://api.mistral.ai/v1` | ~1 req/s; monthly token allowance [verify] | Reported no CORS (Codestral endpoint, 2024 forum report) [verify] | Free plan may train on inputs/outputs unless user opts out [verify on Mistral legal page] |
| Cloudflare Workers AI | `https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/ai/v1` (native: `/ai/run/{model}`) | 10,000 Neurons/day free; Workers Paid $0.011 / 1K Neurons above [docs] | Likely no for REST API [verify]; workaround is a user-deployed Worker | [unverified] |
| Hugging Face Inference Providers | `https://router.huggingface.co/v1` | **Free users: no monthly credits** (must buy); PRO $2/month [docs] | [verify] | provider-dependent |
| GitHub Models | — | **Retired 2026-07-30** [docs: docs.github.com/en/github-models] | — | Remove from PRODUCT.md |
| Ollama (local) | `http://localhost:11434/v1` | unlimited, local | Needs `OLLAMA_ORIGINS` set to allow a GitHub Pages origin [verify] | Nothing leaves the machine |

My CORS test command (only Gemini reachable through this sandbox's proxy):
```
curl -s -o /dev/null -D - -X OPTIONS "<endpoint>/chat/completions" -H "Origin: https://example.github.io" -H "Access-Control-Request-Method: POST" -H "Access-Control-Request-Headers: authorization,content-type"
```
Re-run it for Groq, Cerebras, OpenRouter, Mistral, HF router and Cloudflare from an unrestricted machine before building `public/ai-cloud.js`.

---

## H. Phishing / scam data feeds (runtime fetch only)

| Feed | URL | Licence/terms | Status [api] |
|---|---|---|---|
| OpenPhish community | `github.com/openphish/public_feed` | Non-commercial; OpenPhish ToU | pushed 2026-11-30, every 12 h |
| Phishing.Database | `github.com/Phishing-Database/Phishing.Database` | MIT | pushed 2026-10-02 |
| MetaMask eth-phishing-detect | `github.com/MetaMask/eth-phishing-detect` (`src/config.json`) [verify path] | NOASSERTION on GitHub [verify] | pushed 2026-11-30 |
| ScamSniffer | `raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json` | GPL-3.0 | pushed 2026-11-30 |
| PhishTank | `https://checkurl.phishtank.com/checkurl/` | Free key after registration [docs] | registration open? [verify] |
| CryptoScamDB | — | none | stale (2023-04-29); do not use |

## I. Unverified items to confirm first
1. CORS for Groq, Cerebras, OpenRouter, Mistral, HF router, Cloudflare.
2. Gemini free-tier per-model RPM/RPD (AI Studio only).
3. Mistral free-plan limits and training opt-out wording.
4. Cerebras training/retention wording.
5. MetaMask eth-phishing-detect and c2pa-rs licence files.
6. tesseract.js Bengali accuracy and traineddata sizes.
7. Qwen3 / Qwen2.5 licence on the onnx-community copies (repos state none).
8. Whether BD-FakeDetect has a text-only CSV downloadable without the 1.43 GB zip.
