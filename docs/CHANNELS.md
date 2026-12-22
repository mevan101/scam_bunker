# Channels: bringing Scam Bunker into the apps people already use

Prepared 30 November 2026 for Scam Bunker contributors. Most scams reach people in Bangladesh and South Asia through Facebook, WhatsApp, IMO, Messenger, Telegram and SMS (see [THREATS_SOUTH_ASIA.md](THREATS_SOUTH_ASIA.md)). Today, someone who gets a suspicious message has to open the website and paste it in. This document compares the free or near-free ways to put the checker one tap away, recommends an order, and sketches the first two. No code has been changed.

How the facts were checked: prices, limits and policies were read from each provider's own documentation on 2026-11-30, unless a line says otherwise. **[verify]** marks secondary sources or memory. Prices change often, so re-read them before you build.

---

## Contents

1. [Constraints that decide the design](#1-constraints-that-decide-the-design)
2. [Recommendation](#2-recommendation)
3. [Comparison table](#3-comparison-table)
4. [How others do it](#4-how-others-do-it)
5. [Channel notes](#5-channel-notes)
6. [Implementation sketch 1: "Share to Scam Bunker" (Web Share Target)](#6-implementation-sketch-1-share-to-scam-bunker)
7. [Implementation sketch 2: Telegram bot](#7-implementation-sketch-2-telegram-bot)
8. [Abuse and safety checklist for any bot](#8-abuse-and-safety-checklist-for-any-bot)
9. [Sources](#9-sources)

---

## 1. Constraints that decide the design

- **Static first.** The public site is GitHub Pages. It cannot receive webhooks or run server code, and it does register a service worker (`public/pwa.js` registers `sw.js` only in static mode).
- **The optional Node server is local and closed to the internet.** `server.js` refuses foreign `Host` and `Origin` headers and non-JSON POSTs. That is right for a laptop app, and it means **no platform can deliver a webhook to it**. A bot on the local server must *pull* messages (long polling) rather than receive pushes.
- **Zero npm dependencies.** Bots must use `fetch` and Node built-ins, and load `public/scam.js` in a `vm` context the way `test/rules.test.js` does.
- **Private by default** (MISSION.md). On-device checking is the gold standard. Any channel that sends message text to a server (Meta, Telegram, our host) needs a clear notice and no storage by default.
- **Rules are the engine that can run anywhere.** OCR, on-device AI and media forensics run in the browser. A bot can run the rules on text and links and should hand screenshots and media back to the app.

---

## 2. Recommendation

In order, cheapest, most private and widest reach first:

| # | Channel | Why this position |
|---|---|---|
| 1 | **"Share to Scam Bunker" on Android** (Web Share Target in the installed PWA), plus a `#text=` deep link | Free, works on GitHub Pages, analysis stays on the device, and it reaches every app with a Share button (browser, SMS, Facebook, IMO media, gallery screenshots). Android dominates phones in Bangladesh [verify current share]. |
| 2 | **Telegram bot** (long polling from the optional server, or a free Cloudflare Worker) | Free API, no business verification, about a day of work. It reaches people inside a chat app, and Telegram is where many task and exam scams run. |
| 3 | **Browser extension** ("Check with Scam Bunker" in the right-click menu) | Free on Firefox and Edge, a one-time $5 on Chrome. On-device. Mainly helps desktop users: fact-checkers, moderators and newsrooms (Investigator mode). |
| 4 | **WhatsApp tipline**, preferably by partnering with an existing fact-checker tipline | The biggest reach, but since 1 October 2026 service replies cost money after 1,000 free a month per number. It needs a Meta business setup, a payment method and a public HTTPS host, and Meta handles the message content. |
| 5 | **Messenger Page bot** | Free inside the 24-hour window and Facebook is the main entry point for scams here, but it needs a Page, a Meta app, App Review for `pages_messaging` and a public host. |
| — | Not recommended now | **Viber** (EUR 115 a month per bot), **SMS short code** (operator contracts plus per-SMS cost), **IMO** (no public bot API: use route 1 instead), **LINE** (little used in South Asia). |

---

## 3. Comparison table

| Channel | Cost (2026-11) | Setup | Privacy | Hosting needed | Reach (Bangladesh) | Main abuse risks |
|---|---|---|---|---|---|---|
| PWA Share Target | Free | Manifest field + service-worker branch + one new module | Content never leaves the device | GitHub Pages (as now) | Android Chrome / Samsung Internet users who install the app; **not iOS or Firefox** | Very low |
| `#text=` deep link | Free | Small module | The fragment is not sent to the server | GitHub Pages | Everyone (target for bots and extensions) | Crafted links that pre-fill text (harmless: the user still sees it and nothing runs automatically) |
| Telegram bot | Free | BotFather token; long polling or webhook | Text passes through Telegram's cloud and our host; bots are not end-to-end encrypted | Always-on process: our server, a free Worker or a small VM | Medium; high among students and job seekers | Flooding, adversarial probing, lookalike bots |
| Browser extension | Chrome $5 once; Firefox and Edge free | Manifest V3, `contextMenus` permission only | On-device if it just opens the app | None | Low (desktop) | Store-listing lookalikes; permission creep |
| WhatsApp Cloud API | 1,000 free service messages a month per number from 1 Oct 2026, then the Bangladesh rate; payment method required | Meta business portfolio, phone number, display-name review, webhook, token | Meta processes the content; our host sees it | Public HTTPS webhook | Very high | Number bans for spam reports, cost spikes, impersonation |
| Messenger Platform | Free inside the standard window | Page + app + App Review (Advanced Access) + webhook; reply within 30 s | Meta and our host see the content | Public HTTPS webhook | Very high (Facebook is the main scam entry) | Page takeover, review rejection |
| Viber bot | EUR 115 a month per bot + bot-initiated messages | Viber commercial terms | Viber and our host | Public HTTPS webhook | Low–medium [verify] | — |
| IMO | No API | — | — | — | High among migrant families [verify] | — |
| SMS short code | Per SMS (BD aggregators list about Tk 0.35 non-masked; BTRC bulk floor Tk 0.19 [secondary]; global APIs about $0.39–0.43 per SMS to BD) + short-code contracts | Operator and aggregator agreements | Operators see content | Public host + aggregator | Highest (feature phones) | Cost abuse (people spamming the number) |

---

## 4. How others do it

| Project | Channels | How it works | Lesson for us |
|---|---|---|---|
| **CheckMate** (Singapore, better.sg), GPL-3.0 | WhatsApp bot for the public; Telegram bot and Telegram WebApp for volunteer checkers | WhatsApp Cloud API → Firebase Functions, Firestore, Cloud Run. Images are OCR'd (PaddleOCR or Vertex), text is embedded and matched against earlier messages, and new messages go to volunteer checkers who vote; a generated rationale is sent back. Last commit on the GitHub page: 11 November 2025. | Match repeats first (most scams are one script sent to thousands). Telegram is a cheap back office for volunteers. Copyleft: learn from it, don't copy code. |
| **Cofacts** (Taiwan), MIT | LINE bot | Users forward a message; volunteers write replies; the bot answers the next person with the stored reply. LINE "reply" messages use a reply token from the user's own message. Code (`rumors-api`, `rumors-line-bot`) and data (`cofacts/opendata`) are open; all pushed in late November 2026. | Answering inside the user's turn is the cheapest pattern on every platform (LINE reply token, WhatsApp and Messenger service window, Telegram reply). |
| **Meedan Check**, MIT | Tiplines on WhatsApp, Messenger, Telegram, LINE and Viber | Fact-checking newsrooms run tiplines on Check; bots route and answer. The 2019 Indian election tipline (Checkpoint) received 88,662 texts and 34,655 unique images. | Rather than run our own WhatsApp number, offer Scam Bunker's rule engine to partners who already run Check tiplines (Bangladeshi fact-checkers included). |
| **Tattle** (India), GPL-3.0 | **Uli** browser extension (online gender-based violence, Indian languages), still actively developed; Feluda similarity search | An extension that works inside social sites for Indian-language users | Extensions can serve South Asian languages; keep ours to a context menu with minimal permissions. |
| **ScamAdviser** (commercial) | Chrome extension and mobile app ("link checks, caller ID, browser shield"); sells a bundle with a VPN | Server-side site scoring from 40+ data points | Users understand "check before you tap". Our edge is privacy and explaining *why*. |

Agent Reach GitHub search also found several small hobby "scam checker" Telegram and WhatsApp bots (2025–2026). None is maintained or licensed in a way we could reuse; they confirm that the pattern is common and easy.

---

## 5. Channel notes

### 5.1 Web Share Target (Android "Share to Scam Bunker")

- **Status: built.** `share_target` is added by `public/share-sw.js` (loaded by `sw.js`) when the worker serves `public/manifest.webmanifest`; the static file has none, so GitHub Pages never offers a share address a browser without the worker would POST to. `index.html` has no manifest link either: `share-target.js` adds it once the worker controls the page, so the app can only be installed with the share option. Also `public/share-target.js`, `public/share-target.js` and the `public/share-target/` fallback page; tests in `test/share-target.test.js` and `test/e2e/share-target.spec.js` (the e2e test reads the network log to show a handled share never reaches the host). Only a top-level POST from the share sheet, opened in the installed app window, runs the check by itself; links and forms from other sites only fill the box, and only pictures and videos are kept. Static (hosted) app only: the local server registers no service worker.
- **Support** (MDN browser-compat-data via OpenPWA, verified 2026-10-20): Chrome Android 76+, Samsung Internet 12+, Chrome and Edge desktop 89+. **Not supported:** Safari (iOS and macOS), Firefox (Android and desktop), Android WebView. The app must be **installed** before it appears in the share sheet (Chrome docs).
- **Where it helps:** sharing a link from a browser or Facebook, text from SMS apps, and screenshots or photos from the gallery (the most common case: "most scams arrive as screenshots", PRODUCT.md). Whether WhatsApp's own message menu offers *Share* for plain text varies by version; copy-paste remains the fallback [verify on devices].
- **iOS fallback:** a "Paste from clipboard" button and the `#text=` deep link. An iOS Shortcut that opens the deep link is possible [verify].
- **Privacy:** use `method: "POST"` with the service worker intercepting it, so shared text and images never reach GitHub's servers. A GET share target would put the text in the query string, which is sent to the server.

### 5.2 Telegram Bot API

- **Cost:** free. Create a bot with @BotFather and get a token.
- **Receiving:** long polling (`getUpdates`) or a webhook (`setWebhook`). Webhooks need HTTPS on port 443, 80, 88 or 8443. Set `secret_token` so each request carries `X-Telegram-Bot-Api-Secret-Token` and can be verified.
- **Files:** bots can download files up to 20 MB with `getFile` (Bots FAQ).
- **Groups:** with privacy mode on (the default), a bot in a group sees only commands, replies to it and mentions. Keep it on.
- **Privacy:** bot chats are cloud chats, not end-to-end encrypted. Telegram and the bot host see the text.
- **Hosting:**
  - (a) the optional Node server with long polling: outbound HTTPS only, so it works behind home routers and keeps the server's Host/Origin refusal intact, but it is only online while the laptop runs;
  - (b) a Cloudflare Worker with a webhook: the free plan allows 100,000 requests a day and **10 ms CPU per request**, so measure `analyze()` time on long messages first;
  - (c) any small always-on VM running the same file as (a).

### 5.3 Browser extension

- **Costs:** Chrome Web Store developer registration is a one-time US$5; Firefox Add-ons and Edge Add-ons are free.
- **Design:** Manifest V3, `contextMenus` permission only. "Check with Scam Bunker" on selected text, a link or an image opens `https://<site>/#text=<selection>` (or `#url=`) in a new tab. No host permissions and no content scripts, so it cannot read pages and there is nothing to review beyond the menu.
- **Later:** an "Investigator" variant with an `activeTab`-triggered page capture for fact-checkers (custody log), still opt-in per click.

### 5.4 WhatsApp Business Platform (Cloud API)

- **Pricing** (Meta developer docs, last updated 18 November 2026):
  - Per-message pricing since 1 July 2025.
  - **From 1 October 2026, Meta resumed charging for service messages** (free-form replies to users), with **1,000 free service messages per business phone number per month**, no roll-over.
  - Utility templates sent inside the customer-service window are charged again.
  - Without a payment method in Billing Hub, service messages stop after the free tier.
  - Bangladesh, Nepal and Sri Lanka became standalone rate-card markets on 1 October 2026; Pakistan and India were already standalone.
  - Messages sent within the free entry-point window after a Click-to-WhatsApp ad are free.
- **Setup:** Meta developer app with the WhatsApp product, a business portfolio, a phone number not registered on the consumer WhatsApp app, display-name review, a system-user token, and a webhook (HTTPS, verify token, `X-Hub-Signature-256` check). Raising messaging limits needs business verification [verify current thresholds].
- **Privacy:** Meta hosts the Cloud API, so message content is processed by Meta for the business, and our webhook host sees it too. Say this plainly in the bot's first message.
- **Our recommendation:** do not run a Scam Bunker WhatsApp number at first. Offer the rule engine to fact-checkers who already run tiplines (Meedan Check partners) and point users to the PWA. Pilot our own number only within the free tier, with a hard monthly cap in code.

### 5.5 Messenger Platform

- **Cost:** free; there is no per-message fee inside the standard window.
- **Rules:** the standard messaging window is 24 hours (up to 7 days after a Click-to-Messenger ad). Bots must respond within 30 seconds. To talk to people who have no role on the app, `pages_messaging` needs Advanced Access through App Review. The API allows 200 calls × engaged users per 24 hours (secondary source).
- **Hosting:** a public HTTPS webhook.
- **Fit:** Facebook pages and ads are where Bangladeshi scams start (THREATS section 2), so a Page that answers "is this a scam?" is valuable later, ideally run by a partner newsroom with an established Page.

### 5.6 Viber, IMO, LINE, SMS

- **Viber:** the bot commercial model charges a monthly maintenance fee of **EUR 115 per bot** plus bot-initiated messages (Viber Help Center). Not worth it for a free project.
- **IMO:** no public bot or business API. The old imo.im API that unofficial clients used is no longer functional (archived client README). Reach IMO users through Android share (5.1) and "copy and paste" teaching in the tour.
- **LINE:** the Cofacts model is excellent, but LINE is rarely used in South Asia.
- **SMS short code:** needs agreements with each operator (or an approved aggregator) and costs money per reply. Aggregator price lists show about Tk 0.35 per non-masked SMS; BTRC set a Tk 0.19 floor for bulk SMS (secondary); international APIs quote about $0.39–0.43 per SMS to Bangladesh (Plivo). It would reach feature phones, but it is expensive and easy to abuse. Revisit only with an operator or regulator partner.

---

## 6. Implementation sketch 1: "Share to Scam Bunker"

Goal: on an installed Android PWA, the user taps **Share → Scam Bunker** on a screenshot, a link or some text, and the Simple-mode check runs on the device.

### Files (new files where possible, per AGENTS.md)

- `public/manifest.webmanifest`: add one field.

  ```json
  "share_target": {
    "action": "./share-target",
    "method": "POST",
    "enctype": "multipart/form-data",
    "params": {
      "title": "title", "text": "text", "url": "url",
      "files": [{ "name": "media", "accept": ["image/*", "video/*"] }]
    }
  }
  ```

- `public/share-sw.js` (new), pulled into `sw.js` with one `importScripts('share-sw.js')` line. It handles only `POST …/share-target`:

  ```js
  // Keep shared material on the device: stash it in Cache Storage under a random id, then open the app.
  self.addEventListener('fetch', (event) => {
    const u = new URL(event.request.url);
    if (event.request.method !== 'POST' || !u.pathname.endsWith('/share-target')) return;
    event.respondWith((async () => {
      const form = await event.request.formData();
      const id = crypto.randomUUID();
      const cache = await caches.open('sb-share-inbox');
      const text = [form.get('title'), form.get('text'), form.get('url')].filter(Boolean).join('\n');
      await cache.put(`./share-inbox/${id}/text`, new Response(text));
      const file = form.get('media');
      if (file && file.size) await cache.put(`./share-inbox/${id}/file`, new Response(file, { headers: { 'Content-Type': file.type, 'X-Name': encodeURIComponent(file.name || 'shared') } }));
      return Response.redirect(`./#shared=${id}`, 303);
    })());
  });
  ```

  The service worker's own cache cleanup must skip `sb-share-inbox`. The id travels in the URL fragment, which the browser never sends to the server.

- `public/share-target.js` (new module, one `<script>` tag in `index.html`). On load, it reads `#shared=<id>` or `#text=` / `#url=`, loads and **deletes** the stash, clears the fragment with `history.replaceState`, switches to Simple mode, fills the input and submits. Simple mode needs one small public hook so a module can attach a file, for example `ScamBunker.simpleInput({ text, file })`, which calls the existing `setFile()` and `form.requestSubmit()`. `#text=` and `#url=` give bots and the extension a way to open the app pre-filled. Never auto-submit a `#text=` link that came from outside without showing the text first: auto-run only for `#shared=` (the user just chose to share) and show a "Check it" button for `#text=`.

### States

- Not installed, or the browser is unsupported: nothing changes. The tour on Android Chrome adds one step: "Install the app to check things straight from the Share menu."
- Service worker missing (evicted or updating) when a share arrives: the POST would reach GitHub Pages. Built: the static manifest has no `share_target`; only the worker's copy of the manifest has it, so the share option is only installed on a device that runs the worker. Add a static `public/share-target/index.html` that says "Open Scam Bunker and paste what you wanted to check", and test what GitHub Pages returns for a POST [verify: it is likely 405].
- Server mode: no service worker is registered, so the share target is a static-mode feature. Say so in the docs.

### Tests

- `test/share-target.test.js` (zero-dependency): the manifest has a valid `share_target` with `POST` and a `files` accept list; `share-sw.js` stores text and file and redirects to `#shared=` (mock `caches`, `FormData` and `Response`); `share-target.js` deletes the stash after reading it.
- Playwright (static build): with the service worker active, `fetch('./share-target', { method: 'POST', body: formData })` from the page, follow the redirect, and assert that the Simple verdict renders and that no request reached the network for `/share-target`. Add one Bangla text case and one screenshot case (OCR).

### Effort and privacy

About one to two days. Nothing leaves the device. This is the most private channel, and it serves IMO, WhatsApp-image and SMS users too.

---

## 7. Implementation sketch 2: Telegram bot

> Implemented in `bots/telegram/` (README, "Run your own Telegram checker"). The wording is shared with the site through `public/shared/plain-words.js`.

Goal: a free `@<ScamBunker>_bot` that answers any forwarded or pasted message with a plain verdict, up to three reasons and what to do next, in Bangla or English, and links to the app for screenshots and deeper checks.

### Architecture

```
Telegram  <--HTTPS long poll--  server/telegram-bot.js  (optional; started only when TELEGRAM_BOT_TOKEN is set)
                                   |  vm-loads public/scam.js (same engine as the site)
                                   |  in-memory rate limit, no message storage
                                   +--> sendMessage reply (text + "Open in Scam Bunker" #text= link)
Alternative host: deploy/telegram-worker.js on Cloudflare Workers (webhook + secret_token), same handler.
```

- **Why long polling:** the local server refuses foreign `Host` and `Origin` by design, and long polling needs only outbound HTTPS to the fixed host `api.telegram.org`. The bot never fetches URLs found in messages. Link checks stay structural, as in static mode. Any future URL expansion must go through `guardedRequest`.
- **Hook into the server:** one line in `server.js`, `if (process.env.TELEGRAM_BOT_TOKEN) require('./server/telegram-bot').start();`. All logic lives in the new file.

### Handler sketch (zero dependencies)

```js
// server/telegram-bot.js
const fs = require('fs'), path = require('path'), vm = require('vm');
const ctx = { window: {}, URL }; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../public/scam.js'), 'utf8'), ctx);
const H = ctx.window.DeduceHeuristics;
const API = `https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}`;
const SITE = process.env.SB_PUBLIC_URL || 'https://<pages-site>/';
const seen = new Map(); // chat id -> timestamps, for rate limiting; never stores text

async function call(method, body) {
  const r = await fetch(`${API}/${method}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return r.json();
}
function limited(chat) { const now = Date.now(), t = (seen.get(chat) || []).filter(x => now - x < 60e3); t.push(now); seen.set(chat, t); return t.length > 20; }
const isBangla = s => /[ঀ-৿]/.test(s);

function reply(text) {
  const r = H.analyze({ text });
  const bn = isBangla(text);
  const verdict = { 'Scam': bn ? 'এটি খুব সম্ভবত প্রতারণা' : 'This is very likely a scam', 'Likely scam': bn ? 'প্রতারণার জোরালো লক্ষণ আছে' : 'Strong signs of a scam', 'Suspicious': bn ? 'সতর্ক হওয়ার মতো লক্ষণ আছে' : 'We found warning signs' }[r.verdict]
    || (bn ? 'স্পষ্ট কোনো লক্ষণ পাইনি, তবুও সাবধান থাকুন' : 'No clear warning signs, but stay careful');
  const reasons = r.hits.sort((a, b) => b.weight - a.weight).slice(0, 3).map(h => '• ' + h.label);
  const open = text.length <= 1500 ? `${SITE}#text=${encodeURIComponent(text)}` : SITE;
  return [verdict, ...reasons, '', bn ? 'স্ক্রিনশট বা পুরো যাচাইয়ের জন্য:' : 'For screenshots or a full check:', open].join('\n');
}

async function handle(u) {
  const m = u.message; if (!m || limited(m.chat.id)) return;
  if (m.text === '/start' || m.text === '/privacy') return call('sendMessage', { chat_id: m.chat.id, text: PRIVACY_NOTICE });
  const text = m.text || m.caption || '';
  if (!text.trim()) return call('sendMessage', { chat_id: m.chat.id, text: 'Send the text, or open the app to check a photo: ' + SITE });
  return call('sendMessage', { chat_id: m.chat.id, reply_to_message_id: m.message_id, text: reply(text), link_preview_options: { is_disabled: true } });
}

async function start() {
  let offset = 0;
  for (;;) {
    try {
      const r = await call('getUpdates', { offset, timeout: 50, allowed_updates: ['message'] });
      for (const u of r.result || []) { offset = u.update_id + 1; await handle(u).catch(() => {}); }
    } catch { await new Promise(res => setTimeout(res, 5000)); } // network down: back off, never crash the app server
  }
}
module.exports = { start, reply };
```

Notes:
- Use the Simple-mode reason texts (plain language, Bangla where available) instead of raw rule labels once `ScamBunker.addReasons` texts are shared via `public/shared/`.
- Telegram limits one message to 4,096 characters, so keep replies short.
- `PRIVACY_NOTICE`, in English and Bangla: "This bot checks the text you send with Scam Bunker's open rules. Telegram and the computer running this bot see your message. We do not save it. Don't send your PIN, OTP or passwords. For screenshots, use the app; it checks them on your phone."
- Photos: do not download them (no OCR on the server, zero dependencies, and avoiding the handling of possibly illegal images). Reply with the app link.
- Logging: counts and verdict categories only, never text, chat ids or usernames.

### BotFather setup

1. `/newbot` → name "Scam Bunker" → a username ending in `bot`; store the token as `TELEGRAM_BOT_TOKEN` (env only, never committed).
2. `/setdescription` and `/setabouttext` in Bangla and English, including "Unofficial copies exist; the real bot is linked from <site>".
3. `/setcommands`: `start`, `privacy`, `help`.
4. Leave privacy mode **on** (`/setprivacy` → Enable).
5. Link the official bot handle from the website footer and the README, so users can tell it from lookalikes.

### Cloudflare Worker variant (always on, free)

The same `reply()` is bundled with `scam.js` into one Worker file. It registers with `setWebhook(url, secret_token)` and rejects requests whose `X-Telegram-Bot-Api-Secret-Token` does not match. Free plan: 100,000 requests a day and 10 ms CPU per request, so **benchmark `analyze()` on a 4,000-character Bangla message first**. If it is over the limit, use the VM option. Deploy by pasting into the dashboard or with Wrangler (a tool on the deployer's machine, not a repo dependency).

### Tests

`test/telegram-bot.test.js`, zero dependencies with a mocked `fetch`:
- a `getUpdates` message in Bangla gets a Bangla verdict;
- the reply contains no more than three reasons and an app link;
- the 21st message in a minute is ignored;
- `/start` returns the privacy notice;
- nothing is written to `console.log` containing the message text;
- a network error backs off and does not throw.

### Effort

About one day for the long-polling bot and tests; half a day more for the Worker variant.

---

## 8. Abuse and safety checklist for any bot

| Risk | Mitigation |
|---|---|
| Scammers probe the bot to tune their messages | The rules are public anyway. Don't add a "score" API; keep replies to plain bands. Rate-limit per chat. |
| Flooding or cost attacks (WhatsApp, SMS) | Per-user rate limits; a hard monthly cap in code below the free tier; alerts. |
| Lookalike "Scam Bunker" bots that phish users | Publish the official handles on the site and README; the bot never asks for codes, money or personal data, and says so in `/start`. |
| Users send their own OTP, PIN or NID | Never echo input back. Don't store it. Warn in the privacy notice. Optionally mask 4–8 digit runs in anything logged (nothing should be logged). |
| Illegal images (CSAM, intimate images) | Don't download media on the server; route to the on-device app. |
| Naming people as criminals | Bots assess messages and links, not people. Use the same "leads, not verdicts" wording; never reply "this person is a scammer". |
| Bots used in groups to shame individuals | Privacy mode on; only answer replies and mentions; neutral wording. |
| Platform policy changes or bans | Keep the PWA and share target as the primary channel; bots are additive. |

---

## 9. Sources

Read on 2026-11-30.

- Meta for Developers, "Pricing on the WhatsApp Business Platform" (last updated 18 November 2026). https://developers.facebook.com/documentation/business-messaging/whatsapp/pricing
- Meta for Developers, "Messenger Platform and IG Messaging API policy" and "Send a message". https://developers.facebook.com/documentation/business-messaging/messenger-platform/policy
- Unipile, "Facebook Messenger API Pricing" (secondary; rate-limit figure). https://www.unipile.com/facebook-messenger-api-pricing/
- Telegram, "Marvin's Marvellous Guide to All Things Webhook" (ports 443, 80, 88, 8443). https://core.telegram.org/bots/webhooks
- Telegram, Bots FAQ (getFile limit 20 MB). https://core.telegram.org/bots/faq
- Telegram Bot API reference. https://core.telegram.org/bots/api (could not be fetched by the scraper; facts cross-checked with the two pages above)
- Viber Help Center, "Bot commercial model" (EUR 115 per bot per month). https://help.viber.com/hc/en-us/articles/15247629658525-Bot-commercial-model
- MDN, `share_target` manifest member. https://developer.mozilla.org/en-US/docs/Web/Progressive_web_apps/Manifest/Reference/share_target
- OpenPWA, "Manifest share_target browser support" (verified 2026-10-20). https://openpwa.net/compatibility/manifest-share-target/
- Chrome for Developers, "Receiving shared data with the Web Share Target API". https://developer.chrome.com/docs/capabilities/web-apis/web-share-target
- Chrome for Developers, "Register your developer account" (one-time fee). https://developer.chrome.com/docs/webstore/register
- Cloudflare Workers limits and pricing. https://developers.cloudflare.com/workers/platform/limits/ and https://developers.cloudflare.com/workers/platform/pricing/
- LINE Developers, "Send messages" (reply tokens). https://developers.line.biz/en/docs/messaging-api/sending-messages/
- CheckMate repository (GPL-3.0). https://github.com/bettersg/checkMate ; better.sg project page. https://better.sg/projects/checkmate
- Cofacts repositories (MIT): `cofacts/rumors-api`, `cofacts/rumors-line-bot`, `cofacts/opendata` (via Agent Reach GitHub search, 2026-11-30).
- Meedan Check. https://meedan.org/check ; Harvard Misinformation Review, "Tiplines to uncover misinformation on encrypted platforms" (2019 Indian election tipline figures).
- Tattle `tattle-made/Uli` (GPL-3.0, via Agent Reach GitHub search, pushed 2026-11-30).
- ScamAdviser app and extension pages. https://app-download.scamadviser.com/
- imo.im unofficial API client (README: "The original imo.im API is no longer functional"). https://github.com/DanH42/imoapi-nodejs
- SMS prices: Plivo Bangladesh pricing (https://www.plivo.com/sms/pricing/bd/); bulksmsbd.com short-code page; SAMENA Daily News on the BTRC SMS floor price (secondary).

**Research method note.** Firecrawl was used for search and page reads. Of Agent Reach's channels, GitHub search worked (repository lists above). YouTube, Reddit, web read and GitHub repository reads were blocked by this sandbox's network proxy.
