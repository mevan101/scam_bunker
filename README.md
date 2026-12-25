# Scam Bunker

**Got a suspicious message, link, QR code, photo or claim? Check it here, free, in under a minute.**

**Try it now: https://mevan101.github.io/scam_bunker/** (works on any phone, nothing to install, checked on your device)

Scam Bunker is a free, open-source debunker for everyday people and the people who protect them. Paste a message or link, or drop a screenshot, photo or video. You get a plain answer ("this is very likely a scam", "this photo is older than the post claims"), the evidence behind it, what to do now, and how to check it yourself. Fact-checkers, journalists and community moderators can switch to **Investigator mode** for the deeper tools: image provenance and dating, timelines, repeat-offender dossiers, event-listing overlap checks, evidence grading and a tamper-evident case log.

It covers the deception people actually meet: phishing and smishing, QR-code scams, investment and crypto fraud, fake jobs and task scams, mobile-money fraud (bKash, Nagad, Rocket), impersonation, fake shops and giveaways, sextortion, spam and comment rings, recycled or AI-generated images, and false claims. English, Bangla and Banglish.

**Why we built it and the principles we hold to:** [docs/MISSION.md](docs/MISSION.md). **What we are building next:** [docs/PRODUCT.md](docs/PRODUCT.md). **How verification works here:** [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

![Scam Bunker in Simple mode: a fake job offer checked, with a plain verdict, the reasons quoting the exact words, and what to do now](docs/screenshot.png)

<p>
  <img src="docs/screenshot-dark.png" alt="A crypto “mentor” message checked in Simple mode, dark theme" width="68%">
  <img src="docs/screenshot-mobile.png" alt="A bank text message checked on a phone: “This is very likely a scam”" width="28%">
</p>

The interface follows a small design system documented in [docs/DESIGN.md](docs/DESIGN.md).

## What it does

| Capability | How |
|---|---|
| **Dates an image** | EXIF `DateTimeOriginal`/`Digitized`, XMP create/modify, Photoshop edit history, PNG `tIME`, GPS date stamps. Each is ranked by how far it can be trusted and shown on a timeline |
| **Detects AI generation** | C2PA / Content Credentials, IPTC `DigitalSourceType = trainedAlgorithmicMedia`, embedded Stable Diffusion / ComfyUI prompts, and signatures from Midjourney, DALL·E, Firefly, Imagen, FLUX, Ideogram, Leonardo and others. Generator canvas sizes and noise statistics count only as weak signals |
| **Exposes hidden data** | GPS (with map), camera serial number, owner and author fields, original-document IDs, embedded prompts and comments |
| **Detects manipulation** | Error-level analysis heatmap with hotspot statistics, editing-software traces, impossible timestamp orderings |
| **Finds the original source** | Provenance tab: fetches copies you found by reverse image search, compares them with perceptual hashes (dHash + pHash, crop and mirror aware), ranks which copy is closest to the original, and dates them via EXIF, `Last-Modified` and the Wayback Machine. Flags recycled images (archived years before the claimed event) and forged capture dates. Optional automatic reverse search with `SERPAPI_API_KEY` |
| **Traces where it's been** | Facebook `FBMD` markers, platform resize dimensions (Instagram, Facebook, X, WhatsApp), stripped EXIF, recompression quality |
| **Classifies scams** | Phishing, investment/crypto, romance/pig-butchering, job/task, giveaway, advance-fee, impersonation, tech support, recovery scams, marketplace fraud |
| **Detects coordination** | Copy-paste comment rings, hashtag stuffing, mass-tagging, "my advisor" testimonial networks |
| **Dissects links** | Typosquats, punycode homographs, brand-in-subdomain tricks, `@` tricks, shorteners, high-abuse TLDs, redirect chains, tracking parameters |
| **Profiles repeat offenders** | Every case adds the scammer's wallets, handles, phone numbers, emails, domains, image hashes and camera serials to a local offender index. New cases are matched against it automatically, and reuse is flagged as strong evidence |
| **Investigates a subject** | **Subjects** opens a workspace for one suspected actor. It checks an exact username on about 60 public platforms (found / not found / unknown / blocked, never guessed), reads domain age and registrar from RDAP, and summarises wallets from public ledgers (BTC via mempool.space, TRON via TronGrid, ETH with an Etherscan key). It does no people-search, address or relatives lookups |
| **Builds offender dossiers** | Union-find entity resolution links every saved case that shares a wallet, handle, phone, email, domain, image or camera serial into one actor profile with aliases, identifiers (first and last seen), platforms, linked cases and a timeline. Exports a printable report with a SHA-256 for chain of custody |
| **Extracts entities** | Crypto wallets (with block-explorer links), phone numbers, handles, emails, money amounts |
| **Agent team** | Image Forensics (vision), Fraud Analyst, OSINT & Platform Analyst and Fact Checker run in parallel. The Lead Investigator then reconciles their reports and returns a structured verdict |

Every finding is labelled **proof**, **strong** or **weak**. Missing metadata is never treated as proof of AI.

## Use it now

**Hosted version:** https://mevan101.github.io/scam_bunker/. It runs entirely in your browser: image and video forensics, scam detection, the offender index, grading, the custody log and the "Investigate with Claude" agent handoff. Features that need a server (page fetching, username sweeps, domain and wallet lookups, built-in agents) are available in the local app below.

## Quick start

Requires Node.js 22 or later. There are no dependencies to install.

```bash
git clone https://github.com/mevan101/scam_bunker.git
cd scam_bunker
cp .env.example .env    # optional — works with no keys at all
npm start               # → http://localhost:4400
```

### Live development

```bash
npm run dev
```

This starts the app with live reload. Edits under `public/` refresh the open page right away. Edits to `server.js` or `server/` restart the server, and the page reloads when it reconnects.

### Deploying to GitHub Pages

Every push to `main` runs the tests, builds the browser app (`npm run build:pages` → `_site/`) and publishes it to the `gh-pages` branch. In the repository settings, Pages should be set to **Deploy from a branch → gh-pages → / (root)**.

## Running the agent team: no API key required

| Mode | Setup | Cost |
|---|---|---|
| **Investigate with Claude** | None. The button packs the case and all five agent roles into one prompt and opens claude.ai | Your existing Claude plan |
| **Ollama (local)** | Install [Ollama](https://ollama.com), then run `ollama pull gemma3`. Scam Bunker detects it on start | Free, offline, private |
| **OmniRoute (local gateway)** | Run [OmniRoute](https://github.com/cheaper-inference/omniroute) (`npm install -g omniroute`), connect free providers in its dashboard, then set `LLM_BASE_URL=http://localhost:20128/v1`, `LLM_API_KEY=<OmniRoute key>`, `LLM_MODEL=auto`. It falls back automatically when one provider's free quota runs out | Free tiers |
| **OpenAI-compatible API** | `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` (Groq, OpenRouter, LM Studio and others) | Free tiers available |
| **Anthropic API** | `ANTHROPIC_API_KEY` | Pay per use |

**Privacy and terms when routing through a gateway:** a case is only as private as the provider that answers it. In OmniRoute, build the combo from providers whose free tier does not train on prompts (for example Groq or Cerebras) and use their official API keys. Do not route Scam Bunker through connections that reuse a consumer chat subscription or another tool's login; that can break those services' terms and exposes case data to accounts you don't control.

With a vision-capable model (Gemma 3, Llama 3.2 Vision, Qwen-VL, Claude), the Image Forensics agent looks at the image itself as well as the metadata. Text-only models fall back to the metadata automatically. Add `FIRECRAWL_API_KEY` to fetch pages and search the web for corroboration. See `.env.example`.

## Make it your investigator

Open **Investigator profile** and describe who you are, what you investigate and how you want the reasoning done. You can paste in the instructions of an existing assistant, such as your own "Sherlock" bot. Every agent reads this profile before it starts.

## Privacy

Images are parsed **in your browser**. Nothing leaves your machine unless you choose to. With Ollama, nothing ever leaves it. With a cloud provider or the claude.ai handoff, the extracted findings (and, for vision models, a downscaled copy of the image) go to that provider. Case history lives in your browser's localStorage.

## Run your own Telegram checker

People can forward a suspicious message (or paste its text or link) to a Telegram bot and get the same plain answer as the website: the verdict, the top three reasons, what to do now and where to report it in their country, in English or Bangla. The bot lives in `bots/telegram/`, has no dependencies and runs the site's own engine (`public/scam.js` and the Simple-mode wording in `public/shared/plain-words.js`).

1. In Telegram, open **@BotFather**, send `/newbot` and copy the token it gives you.
2. Put it in `.env` (never commit it): `TELEGRAM_BOT_TOKEN=123456:ABC...`
3. Run `npm start` (the app and the bot together) or `npm run telegram` (the bot alone). The log says `Telegram checker: on as @your_bot`.

Optional settings in `.env`: `SB_PUBLIC_URL` (the app link in replies, default the GitHub Pages site) and `TELEGRAM_DEFAULT_COUNTRY` (`BD`, `IN`, `UK`, `US` or `EU`: reporting routes when a user's Telegram language doesn't say the country).

- **No webhook, no open port.** The bot uses long polling (`getUpdates`): it only makes outbound HTTPS requests to `api.telegram.org`, so it works behind a home router and the local server keeps refusing outside requests.
- **Privacy.** Messages are checked in memory and forgotten. Nothing is written to disk, nothing is sent anywhere except the reply to Telegram, links in messages are never opened, and the logs contain counts only, never text, names or chat ids. Telegram and the computer running the bot can see what people send; `/start` says so and asks people never to send PINs, OTPs or passwords. Photos and files are not downloaded: the bot points to the app, which checks them on the phone.
- **Language.** Bangla when the user's Telegram language is Bangla, or when they write in Bangla; English otherwise.
- **Commands.** `/start` and `/privacy` (privacy notice), `/help`, `/report [country]` (official reporting routes), `/check` (in groups, as a reply to the message to check; mentioning the bot in a reply works too).
- **Rate limit.** 20 messages a minute per chat (per person in groups), 600 replies a minute in total. Extra messages get one "please wait" and are then ignored.

To keep it running, use any always-on computer: a Raspberry Pi, a small VM, or `systemd`/`pm2` on a server. Run only one copy per token; Telegram allows one long-poll at a time.

## Architecture

```
public/forensics.js   image container parsers (JPEG/PNG/WebP/HEIC), EXIF/XMP/IPTC/C2PA, ELA, AI signatures
public/scam.js        rule engine: scam patterns, link analysis, entity extraction, coordination signals
public/app.js         case orchestration, local reasoning, Investigator report
public/simple.js      Simple mode: mode switch, smart input + intake adapters, plain-language answer, module contracts
public/going-abroad.html  Awareness page: six visa, job and admission tricks and what to check, English and Bangla
public/agency-check.js  Simple mode: is this agency on the government list? (list: shared/agency-list.js, refresh: scripts/fetch-agencies.js, plan for ratings: docs/AGENCIES.md)
public/visa-check.js  Simple mode: guided check for visa, job-abroad and admission offers (facts: shared/visa-core.js, research: docs/VISA_JOB_ADMISSION.md)
public/offer-check.js Simple mode: reads offer letters and saved emails, checks them (shared/doc-read.js, eml-read.js, offer-core.js; docs/OFFER_LETTERS.md)
public/provenance.js  original-source trace: perceptual hashing, copy comparison, provenance verdict, Provenance tab
public/osint.js       subject workspace, username sweep UI, dossiers, export, domain-age observations
public/dossier.js     pure entity-resolution (union-find), risk scoring, SHA-256
server/osint.js       /api/osint/username · /api/osint/domain (RDAP) · /api/osint/wallet
data/sites.json       username-check definitions (CC BY-SA 4.0, see data/README.md)
server.js             zero-dependency Node server: static files + /api/agent, /api/lead, /api/fetch, /api/search
server/provenance.js  /api/provenance/* : SSRF-guarded image fetch, Wayback CDX, page publish date, optional SerpApi reverse search
server/net-guard.js   shared SSRF guard (checks the address actually connected to, on every redirect)
test/run.js           npm test (heuristics)
test/provenance.test.js  npm test (hashing, verdict, Wayback parser, SSRF guard)
```

## Limitations

- Metadata can be forged or stripped. Scam Bunker reports what the file says and how far to trust it.
- Statistical AI detection is unreliable on its own. Scam Bunker treats it as a weak signal by design.
- Facebook, Instagram and LinkedIn block anonymous page fetches. Paste the post text instead.
- Username sweeps show that a profile with that exact name exists, not who runs it. Many big platforms (Instagram, Facebook, X, LinkedIn, TikTok) block anonymous checks, so they are reported as unknown with a link to check by hand.
- This is an aid to judgement and does not replace it. Verify before you accuse anyone publicly.

## Testing

```bash
npm test                     # unit tests, zero dependencies
```

The browser suite in `test/e2e/` uses Playwright. Playwright is a dev-only tool with its own `package.json`; the app stays zero-dependency and `npm start` never needs it.

```bash
cd test/e2e
npm ci                                            # pinned @playwright/test + axe-core
npx playwright@1.65.1 install --with-deps chromium
npx playwright test                               # both modes
npx playwright test --project=server              # npm start, with /api
npx playwright test --project=static              # npm run build:pages, served under /scam_bunker/, no /api
```

Every test runs in both modes. The suite covers the five samples, an AI-generated PNG and a geotagged JPEG (both generated at test time), every report section, keyboard navigation, the claude.ai handoff, repeat-offender linking, light and dark themes, a 390px layout and axe-core (WCAG 2.2 AA) in both themes. Report tests run in Investigator mode. A Simple-mode block checks every sample, the 390px layout and axe-core, and it skips itself until `ScamBunker.mode()` exists. The browser can reach only the local app. All fixtures are invented. The `E2E` GitHub Actions workflow runs the suite on every push and pull request and uploads the HTML report.

## Contributing

Read [docs/MISSION.md](docs/MISSION.md) and [docs/PRODUCT.md](docs/PRODUCT.md) first, then [AGENTS.md](AGENTS.md) for the working rules (they apply to humans and AI agents alike). Scam Bunker is built in the open by people working alongside AI agents: Claude Code coordinates, reviews and does final QA, and Devin sessions build features in parallel. Every change goes through review and is tested in both the local app and the hosted site.

New scam patterns, generator signatures and platform fingerprints are the most valuable contributions. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Code: [MIT](LICENSE). `data/sites.json` is CC BY-SA 4.0. Its format is modelled on [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) (CC BY-SA 4.0, archived November 2026). See [data/README.md](data/README.md).
