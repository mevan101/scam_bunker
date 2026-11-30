# Design audit: Simple and Investigator mode (Impeccable critique + audit, November 2026)

`⚠️ DEGRADED: single-context (no sub-agent tool exposed; Impeccable launcher not run, so no detector scan)`

The method follows the Impeccable playbooks: `critique.md` with `critique-rubric.md` (Nielsen heuristics, cognitive load, personas), `audit.md` (five technical dimensions), and `craft-floor.md`, `polish.md`, `distill.md`, `clarify.md`, `typeset.md` and `layout.md` for the fixes. There were two deviations:

- **The launcher was not run** (it downloads an engine). Its "look at the rendered result" step was replaced by our own Playwright captures, and its detector by axe-core and manual review.
- **Assessment A (design review) and Assessment B (evidence) ran in one context**, because no sub-agent tool was available. Hence the degraded banner above.

**Surfaces reviewed.** Simple mode (home, first-visit tour steps 1–5, results for a bank SMS, a viral claim, fake reviews and a photo, the empty-input error), Investigator mode (Deduction, Links & entities, Timeline for text and image cases, Checklist), the Subjects dialog and dossiers, the link graph, and the user guide. Each was captured in light and dark at 1440×900 and 390×844 (88 captures per pass, before and after).

**Mode.** Simple mode is an **Operate/Read** surface for anxious, ordinary people: someone holding a suspicious message who wants a calm, correct answer. Ambition shows as precision and restraint, and patterns people already know earn their place. Investigator mode is an Operate surface for analysts.

## Scores

| # | Nielsen heuristic | Before | After | Key finding |
|---|---|---|---|---|
| 1 | Visibility of system status | 3 | 3 | Checking state, live-region status, tour progress and tab state are clear. No determinate progress for long agent runs. |
| 2 | Match with the real world | 3 | 3 | Simple speaks plainly. Investigator keeps professional terms (Admiralty grades such as "D4", "Deduction"), which suit its audience. |
| 3 | User control and freedom | 3 | 3 | The tour is skippable and Esc closes it; mode is one tap; files are removable. |
| 4 | Consistency and standards | 2 | 3 | Before: the guide's top bar was broken (brand and links stacked at the left), and there were three styles of note box (side bars, tints, borders), UA-grey checkboxes in dark mode and "×" glyphs. Now these are unified. |
| 5 | Error prevention | 2 | 2 | "Clear all" in Case files still deletes every saved case without confirmation (app.js logic, out of scope; recommended). |
| 6 | Recognition rather than recall | 3 | 3 | Examples, labelled modes, and a grouped section nav. |
| 7 | Flexibility and efficiency | 3 | 3 | Ctrl/⌘+Enter, keyboard tabs, two modes. |
| 8 | Aesthetic and minimalist design | 2 | 3 | Before: the Simple result nested cards inside a card (reasons, tools, risk box), put a coloured bar down every reason, shouted "STRONG SIGN" in caps, and repeated "report it to Google" twice. Now it is a flat list with sentence-case labels and one step per destination. |
| 9 | Error recovery | 3 | 3 | Empty or unreadable input says what happened and what to do; there are no stuck spinners. |
| 10 | Help and documentation | 3 | 3 | A first-visit tour and a full guide, now with a working header. |
| | **Total** | **27/40 (Acceptable)** | **29/40 (Good)** | |

| # | Audit dimension | Before | After | Key finding |
|---|---|---|---|---|
| 1 | Accessibility | 3 | 4 | axe-core was already clean; the remaining issues were craft ones. The tour drew a focus ring around its own heading on every step. Checkboxes rendered as grey slabs in dark mode. |
| 2 | Performance | 3 | 3 | Zero-dependency vanilla JS. Fonts come from Google with `display=swap`; the Bengali face loads only when Bengali text appears (unicode-range). |
| 3 | Theming | 3 | 4 | Tokens are used throughout. The last physical glyphs (⚠ in the timeline, × on close buttons) are now drawn from `currentColor`. |
| 4 | Responsive | 3 | 3 | No horizontal scroll at 390. The Simple result is still long on phones (about 3,700px for a phishing SMS), mostly module sections and seven checklist steps. |
| 5 | Implementation integrity | 2 | 3 | Craft-floor bans were present: eyebrows above headings, one-sided bars on rounded boxes, cards nested in cards, and unicode glyphs as icons. Most are now removed; see "Not done". |
| | **Total** | **14/20 (Good, low)** | **17/20 (Good)** | |

**Cognitive load (Simple home and result).** Before, 3 checklist items failed: chunking, with 7 action steps; minimal choices, with 7 actions plus 3 footer buttons plus 2 to 8 tool links; and visual hierarchy, with every reason carrying a red or amber bar and a caps badge. After, 2 failed: chunking (still up to 6–7 steps, because module steps are legitimate) and minimal choices. The decision point "what do I do now" is numbered and ordered, so the load is moderate rather than high.

## Design specificity

Simple mode reads as a product for this job: the question "Is this a scam?", one box, and an answer phrased as a sentence that quotes the message's own words back. The weakest part was the result. Its card-in-card scaffolding with coloured side bars is the category default for "AI dashboard results" and undercut the calm, trustworthy tone the mission asks for. The signature move this product has earned is the **quoted evidence**: every reason cites the exact words from the message. The polish gives that room (a 17px quote, sentence-case strength labels) instead of competing chrome.

## Priority issues (before), with evidence

1. **[P1] The guide's top bar was broken at every width.** guide.html uses the one-row top-bar markup, but app.css had moved to a two-row `.topbar-row` layout. The captures show the brand, "Open the lab", "Guide" and the theme toggle stacked against the left edge at 1440 and 390. *Fix:* the guide keeps a one-row flex top bar (`.gd-page > .topbar`), with the current page marked. Layout fix.
2. **[P1] The Simple result over-decorated a calm answer.** Each reason was a bordered card inside the "Why we think so" card, with a 4px red or amber bar and an all-caps 11px badge ("STRONG SIGN"). The tools were cards inside a card, and the risk meter sat in its own box inside the verdict card. A kicker ("DANGER") stood above the verdict heading. *Fix:* reasons and tools became divided lists inside one card each. Strength labels are sentence case at 13px and keep the signal-bar glyph (shape plus words plus colour, never colour alone). The tone word is visually hidden but announced. The icon sits beside the verdict sentence, and the risk meter is unboxed. Distill and layout.
3. **[P1] The checklist repeated itself.** The shell's "Report the website…" and the Corroborate module's "If the link looks fake, report it to Google…" both linked to Google Safe Browsing. *Fix:* the Simple checklist now de-duplicates by destination as well as text. This is one line of logic, with no string changes.
4. **[P2] The tour drew a focus ring around its own heading.** Programmatic focus moved to the step heading counts as focus-visible in Chrome, so every step showed a heavy blue box around the title. The "TOUR · STEP 1 OF 5" kicker sat above it. *Fix:* no ring on the programmatically focused heading (the card is the context). The step count becomes a quiet line above the buttons, in sentence case with tabular numbers. Polish.
5. **[P2] Several craft-floor bans were present across modules.**
   - One-sided bars on rounded boxes: `.advice`, `.hit`, `.agent.lead`, the offender link card, the best provenance card, the Subjects ethics note, the graph note, and timeline contradiction rows.
   - Eyebrows: "New case", "Case report", "User guide", and the verdict's source line above the title.
   - Glyph icons: ⚠ and ×.
   - Checkboxes: the UA grey checkbox in dark mode, which looked disabled in the link graph.

   *Fix:* full borders or tints instead of side bars. The eyebrows are hidden, or the line moves below the facts as a footnote (verdict source). The icons are drawn. Checkboxes are drawn from the palette, keeping the 24px target. Polish.
6. **[P2] Investigator verdict meta started wrapped lines with a separator dot** ("· AI: none detected"). *Fix:* spacing separates the facts.

### Persona red flags (before)

- **Jordan (first-timer, phone).** Arrives on a phone and gets a 3,700px result. The first screen is good (the verdict sentence), but seven numbered steps plus duplicates feel like homework, and "STRONG SIGN" in caps reads as alarm rather than explanation.
- **Sam (screen reader, keyboard).** Fine overall. The tour moves focus correctly and Esc closes it. The tone word was useful and stays for screen readers.
- **Casey (one-handed, interrupted).** The tour card covers the bottom 46% of the phone viewport, including the example chips it introduces in step 2. It is non-modal, so tapping still works around it, but the overlap is real (see "Not done").
- **Rumi (project persona: a Bangla-speaking first-time user, from MISSION.md).** IBM Plex has no Bengali glyphs. Before this pass the stack fell straight to whatever the OS had, with Latin line-height (1.5) and negative tracking on headings, which crowds conjuncts and vowel signs. *Fix:* see below.

## Bangla readiness (translation in progress)

- The font stack is `'IBM Plex Sans', 'Noto Sans Bengali', system-ui, …`. Noto Sans Bengali is requested from Google Fonts with `unicode-range` subsets, so English pages never download it.
- Under `:lang(bn)`: body line-height is 1.7, headings 1.4 and textareas 1.75; letter-spacing is forced to normal (tracking breaks conjunct shaping in some engines); uppercase transforms are removed from labels.
- Controls use `min-height` instead of fixed `height`, so a longer translated label grows instead of clipping. The Simple footer buttons may wrap.
- Verified by rendering Bengali strings on the Simple home and result at 390 in light and dark: the font loads, there is no overflow, and conjuncts are clear. Translators only need to set `lang="bn"` on `<html>` (or on the translated element).

## What shipped in this pass

- `public/app.css`:
  - Simple result distilled: flat lists, no nested cards, no side bars, verdict icon beside the sentence, unboxed risk meter, sentence-case strength labels, one authored motion (the verdict settles in from an already-visible state; off under reduced motion).
  - Drawn close icon and checkboxes; browser surfaces themed (caret, scrollbar, underline thickness); `text-wrap: balance` on headings and `pretty` on prose; `min-height` controls.
  - Eyebrows removed; Bangla rules.
- `public/guide.css`: guide top bar; tour heading focus and step line.
- `public/osint.css`, `public/graph.css`, `public/timeline.css`: side bars replaced with full borders or tints; drawn warning glyph.
- `public/simple.js`: one line, de-duplicating steps by link. No copy changed, because Bangla translation is in progress.
- `public/index.html`, `public/guide.html`: Noto Sans Bengali added to the font request.

## Not done (recommended next)

- **[P1] Confirm "Clear all" in Case files**, or offer undo (`/impeccable harden`). It deletes every saved case and the offender index in one click. This needs an app.js change.
- **[P2] Shorten the mobile Simple result** (`/impeccable distill`). Show the first four "What to do now" steps and put the rest behind "More steps". Module sections ("How old is the website?") could sit under "Check it yourself" rather than as their own card. This needs new strings, so it should follow the Bangla pass.
- **[P2] Tour on phones** (`/impeccable onboard`). Dock the card to the top while the highlighted target is near the bottom, so it never covers what it describes.
- **[P3] "↗" in button labels** ("Investigate with Claude ↗", "Ask Claude about this ↗") is a glyph in translated strings. Replace it with a drawn icon once the strings settle.
- **[P3] Kickers in module markup** ("Scheduling observations" in Events, eyebrows in the graph side panel). These belong to the Devin modules and should be handled with their owners.

## Verification

- `npm test`: all test files pass.
- The Playwright e2e suite passes, in both server and static (GitHub Pages) projects.
- axe-core (WCAG 2.0/2.1/2.2 AA plus best practice) reports zero violations:
  - Simple mode: home, five examples, file attached, image result, error.
  - Investigator mode: every section for a text case and an image case, all samples, a repeat case, and the Case files, Investigator profile and Subjects dialogs, including dossiers.
  - Every tour step, the link graph (graph and table views) and the guide.
  - All in system light, system dark, forced dark and forced light, at 390 and 1440.
- No horizontal scroll at 390; no page errors.
