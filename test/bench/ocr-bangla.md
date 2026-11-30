# Bangla OCR benchmark (public/intake-media.js)

Run with `node test/bench/ocr-bangla.js` (needs the dev-only Playwright install in `test/e2e`). It is not part of `npm test`: it downloads BD-FakeDetect v2 images (CC BY 4.0, DOI 10.17632/mc9n3gpw38.2) at run time into the git-ignored `test/bench/.cache/`. No dataset image or text is committed. Below are only the aggregate numbers.

Pipeline: Tesseract.js 7.0.0, `eng+ben` (`@tesseract.js-data/eng` and `ben` 1.0.0), the same code path as the app (`ScamBunkerIntakeMedia.process(file, { ocr: true })`) in headless Chromium.

Last run: 2026-12-01, seed 7, 100 real images (all 66 Scam items with an image, plus 34 others).

## Synthetic phone screenshots (invented messages, exact CER)

| Script | Messages | Words read exactly | Median CER | Mean CER | Mean OCR confidence | Flagged from original text | Flagged from OCR text |
|---|---|---|---|---|---|---|---|
| English | 10 | 99.0% | 0.0% | 0.7% | 93 | 9 | 9 |
| Bangla | 10 | 100.0% | 0.0% | 0.0% | 93 | 3 | 3 |

## Real Bangla screenshots (BD-FakeDetect v2, 100 images: 66 Scam + 34 seeded sample)

- Images where at least 5 Bangla words were read: 84/100 (84.0%)
- Bangla words read that are real words (in the dataset's own text): 88.5% (4656/5260); median per image 87.8%
- Median OCR confidence: 67
- Detected as a screenshot (OCR would run automatically): 72/100
- Scam items flagged (Suspicious or above) by the rules: from the OCR text 3/66; from the fact-checker's text of the claim 0/66
- Other items flagged from the OCR text (false alarms on non-scam misinformation): 0/34

## What this means

- Clean on-screen Bangla text is read as well as English (synthetic CER below 1% for both).
- Real Bangla photo cards (stylised fonts, text over photos, busy backgrounds) are read less reliably: about 1 in 9 Bangla words read is not a real word, and 1 in 6 images gave fewer than 5 Bangla words. The UI says this ("Bangla is read less reliably than English…").
- The low Scam detection (3 of 66) is mostly not an OCR problem: the rules flag none of these 66 items even from the fact-checker's own text of the claim. The Bangla rules in `public/scam.js` do not cover these scam types yet.
- Limits: there is no ground-truth transcript of the real images, so the real-word share is a proxy (a misread that happens to be a real word is not counted as an error). The synthetic set is 10 invented messages per script.
