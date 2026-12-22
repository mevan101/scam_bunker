#!/usr/bin/env node
// Scam Bunker accuracy benchmark. Zero dependencies.
//   node test/bench/run.js                       rule engine on every corpus (public datasets downloaded to test/bench/.cache)
//   --offline                                    committed invented corpora only (no network)
//   --only invented,uci-sms                      pick corpora
//   --detector rules|ensemble|path/to/module.js  module exports a detector { id, predict(item) } or a provider { id, classify(text, { lang }) }
//   --classifier path/to/provider.js             classifier used by --detector ensemble
//   --weights path/to/ensemble-weights.json      weights used by --detector ensemble (default public/shared/ensemble-weights.json)
//   --rules path/to/scam.js                      score another copy of the rule engine (e.g. the PR base's, for comparison)
//   --out dir                                    where report.md / report.json go (default test/bench)
//   --write-report                               overwrite report.md / report.json even when external datasets were skipped
//   --check                                      exit 1 if a gated corpus breaks test/bench/thresholds.json (external corpora: report only)
//   --baseline path/to/report.json               show deltas against that report; with --check also fail on regressions
//   --worst N                                    false positives / negatives listed per kind (default 20)
const fs = require('fs'), path = require('path');
const { loadCorpora, CACHE } = require('./datasets.js');
const { evaluate, genuine, confusion, breakdown } = require('./metrics.js');
const { resolve } = require('./detectors.js');

function args(argv) {
  const o = { out: __dirname, worst: 20 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], next = () => argv[++i];
    if (a === '--offline') o.offline = true; else if (a === '--check') o.check = true;
    else if (a === '--only') o.only = next().split(','); else if (a === '--detector') o.detector = next();
    else if (a === '--classifier') o.classifier = next(); else if (a === '--rules') o.rules = path.resolve(next());
    else if (a === '--weights') o.weights = next(); else if (a === '--out') { o.out = path.resolve(next()); o.customOut = true; }
    else if (a === '--write-report') o.writeReport = true;
    else if (a === '--baseline') o.baseline = next(); else if (a === '--worst') o.worst = +next();
    else if (a === '--quiet') o.quiet = true; else throw new Error(`unknown option ${a}`);
  }
  return o;
}

// Public datasets contain real people's messages: their text never goes into report.md / report.json (which are
// committed and pasted into PRs). Redacted excerpts for local triage go to the git-ignored cache instead.
const redact = s => String(s).replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, '[email]').replace(/\+?\d[\d\s-]{6,}\d/g, m => m.replace(/\d/g, 'X')).replace(/\s+/g, ' ').trim();
const clip = (s, n = 150) => s.length > n ? s.slice(0, n - 1) + '…' : s;
const pct = x => x == null ? '–' : (x * 100).toFixed(1) + '%';
const excerpt = p => clip(redact([p.text, p.url].filter(Boolean).join(' ')));

async function runDetector(detector, corpora) {
  const results = {}, preds = {};
  for (const [name, items] of Object.entries(corpora)) {
    const p = [];
    for (const it of items) {
      const r = await detector.predict(it);
      p.push({ id: it.id, source: it.source, split: it.split, label: it.label, category: it.category, lang: it.lang, script: it.script, genuine: !!it.genuine, text: it.text, url: it.url, public: !!it.public,
        score: r.score, flagged: !!r.flagged, strong: r.strong, verdict: r.verdict, predictedCategory: r.category, reasons: r.reasons || [] });
    }
    preds[name] = p; results[name] = evaluate(p);
    // External corpora: DEV (rules may be tuned on it) and TEST (never inspected; the headline number) reported apart.
    if (p.some(x => x.public)) for (const half of ['dev', 'test']) { const h = p.filter(x => x.split === half); results[name][half] = { overall: confusion(h), strong: confusion(h.map(x => ({ ...x, flagged: x.strong ?? x.flagged }))), genuine: genuine(h), byLanguage: breakdown(h, x => x.lang) }; }
  }
  return { results, preds };
}

// Only DEV rows of public corpora are ever listed: TEST misses must not be read while writing rules.
function worst(preds, n, { withPublicText = false } = {}) {
  preds = Object.fromEntries(Object.entries(preds).map(([k, v]) => [k, v.filter(p => !p.public || p.split !== 'test')]));
  const row = p => ({ id: p.id, category: p.category, lang: p.lang, score: +p.score.toFixed(2), verdict: p.verdict, predictedCategory: p.predictedCategory, reasons: p.reasons,
    excerpt: p.public && !withPublicText ? null : excerpt(p) });
  const byId = (a, b) => a.id < b.id ? -1 : 1;
  // Round-robin across corpora (each sorted worst-first) so one large corpus cannot fill the whole list.
  const pick = (keep, cmp) => {
    const lists = Object.values(preds).map(p => p.filter(keep).sort((a, b) => cmp(a, b) || byId(a, b))), out = [];
    for (let i = 0; out.length < n && lists.some(l => l.length > i); i++) for (const l of lists) if (l[i] && out.length < n) out.push(l[i]);
    return out.sort((a, b) => cmp(a, b) || byId(a, b)).map(row);
  };
  return { falsePositives: pick(p => !p.label && p.flagged, (a, b) => b.score - a.score), falseNegatives: pick(p => p.label && !p.flagged, (a, b) => a.score - b.score) };
}

// Hard gate: only corpora listed in thresholds.json (our committed corpora). External datasets are report-only.
function check(report, thresholds, baseline) {
  const failures = [], reg = thresholds.regression || {};
  for (const [name, t] of Object.entries(thresholds.corpora)) {
    const r = report.corpora[name];
    if (!r) { failures.push(`${name}: gated corpus missing from the run`); continue; }
    const o = r.overall, g = r.genuine;
    if (t.minF1 != null && o.f1 < t.minF1) failures.push(`${name}: F1 ${pct(o.f1)} < minimum ${pct(t.minF1)}`);
    if (t.minRecall != null && o.recall < t.minRecall) failures.push(`${name}: recall ${pct(o.recall)} < minimum ${pct(t.minRecall)}`);
    if (t.maxFpr != null && o.fpr > t.maxFpr) failures.push(`${name}: benign false-positive rate ${pct(o.fpr)} > maximum ${pct(t.maxFpr)}`);
    if (t.maxGenuineFalseAlarmRate != null && g && g.falseAlarmRate > t.maxGenuineFalseAlarmRate) failures.push(`${name}: genuine-notification false alarms ${pct(g.falseAlarmRate)} > maximum ${pct(t.maxGenuineFalseAlarmRate)}`);
    const b = baseline?.corpora?.[name]?.overall;
    if (b) {
      if (reg.maxF1Drop != null && b.f1 - o.f1 > reg.maxF1Drop + 1e-9) failures.push(`${name}: F1 dropped ${pct(b.f1)} → ${pct(o.f1)} (allowed drop ${pct(reg.maxF1Drop)})`);
      if (reg.maxFprRise != null && o.fpr - b.fpr > reg.maxFprRise + 1e-9) failures.push(`${name}: benign false-positive rate rose ${pct(b.fpr)} → ${pct(o.fpr)} (allowed rise ${pct(reg.maxFprRise)})`);
    }
  }
  return failures;
}

function markdown(report, baseline) {
  const L = [], { corpora, meta } = report;
  const delta = (name, k) => { const b = baseline?.corpora?.[name]?.overall?.[k], v = corpora[name].overall[k]; return b == null || v == null || Math.abs(v - b) < 5e-4 ? '' : ` (${v > b ? '+' : ''}${((v - b) * 100).toFixed(1)})`; };
  L.push(`# Scam Bunker benchmark: ${report.detector.label}`, '',
    'Generated by `node test/bench/run.js`. Corpora, licences and SHA-256 pins: [DATASETS.md](DATASETS.md). Positive = scam, spam or manipulation; negative = benign. ' +
    '"Flagged" = any warning (for the rule engine: every verdict except "No strong red flags"); "strong" = Likely scam / Scam. ' +
    'Only the committed invented corpora are a CI gate; external datasets are report-only. Text from public datasets is never written here (real people\'s messages).', '');
  if (Object.keys(report.skipped).length) L.push(`Skipped corpora: ${Object.entries(report.skipped).map(([k, v]) => `${k} (${v})`).join('; ')}.`, '');
  const split = Object.entries(corpora).filter(([, r]) => r.test);
  if (split.length) {
    const cell = c => `${c.n} (${c.positives} / ${c.negatives}) | ${pct(c.precision)} | ${pct(c.recall)} | ${pct(c.fpr)}`;
    L.push('## Headline: TEST half of each external corpus', '', 'Every external corpus is split 50/50 by a hash of the normalised text (DATASETS.md "DEV / TEST split"). Rules are written and tuned on DEV only; TEST rows are never inspected, so **TEST is the number to quote**.', '',
      '| Corpus | TEST items (pos / neg) | TEST precision | TEST recall | TEST benign FPR | DEV items (pos / neg) | DEV precision | DEV recall | DEV benign FPR |', '|---|---|---|---|---|---|---|---|---|');
    for (const [name, r] of split) L.push(`| ${name} | ${cell(r.test.overall)} | ${cell(r.dev.overall)} |`);
    L.push('', '### TEST / DEV per language', '', '| Corpus | Language | TEST pos / neg | TEST precision | TEST recall | DEV pos / neg | DEV precision | DEV recall |', '|---|---|---|---|---|---|---|---|');
    for (const [name, r] of split) for (const lang of [...new Set([...Object.keys(r.test.byLanguage), ...Object.keys(r.dev.byLanguage)])].sort()) {
      const t = r.test.byLanguage[lang], d = r.dev.byLanguage[lang], c = x => x ? `${x.positives} / ${x.negatives} | ${pct(x.precision)} | ${pct(x.recall)}` : '– | – | –';
      L.push(`| ${name} | ${lang} | ${c(t)} | ${c(d)} |`);
    }
    const gt = split.map(([, r]) => r.test.genuine).filter(Boolean);
    if (gt.length) L.push('', `Genuine notifications in TEST halves: ${gt.reduce((a, g) => a + g.falseAlarms, 0)} / ${gt.reduce((a, g) => a + g.n, 0)} false alarms.`);
    L.push('');
  }
  L.push('## Overall (all rows: DEV + TEST)', '', '| Corpus | Gate | Items (pos / neg) | Precision | Recall | F1 | Benign FPR | Strong: precision / recall / FPR | ECE | Brier |', '|---|---|---|---|---|---|---|---|---|---|');
  for (const [name, r] of Object.entries(corpora)) { const o = r.overall, s = r.strong; L.push(`| ${name} | ${meta[name]?.committed ? 'CI gate' : 'report'} | ${o.n} (${o.positives} / ${o.negatives}) | ${pct(o.precision)}${delta(name, 'precision')} | ${pct(o.recall)}${delta(name, 'recall')} | ${pct(o.f1)}${delta(name, 'f1')} | ${pct(o.fpr)}${delta(name, 'fpr')} | ${pct(s.precision)} / ${pct(s.recall)} / ${pct(s.fpr)} | ${r.calibration.ece?.toFixed(3) ?? '–'} | ${r.calibration.brier?.toFixed(3) ?? '–'} |`); }
  L.push('', '## Genuine notifications (false alarms)', '', 'OTP codes, bank and mobile-money alerts, parcel updates and bills that are real. A false alarm here teaches people to ignore warnings.', '',
    '| Corpus | Genuine items | Any warning | Strong warning |', '|---|---|---|---|');
  for (const [name, r] of Object.entries(corpora)) if (r.genuine) L.push(`| ${name} | ${r.genuine.n} | ${r.genuine.falseAlarms} (${pct(r.genuine.falseAlarmRate)}) | ${r.genuine.strongFalseAlarms} (${pct(r.genuine.strongFalseAlarmRate)}) |`);
  if (report.genuineAll) L.push(`| **all** | ${report.genuineAll.n} | ${report.genuineAll.falseAlarms} (${pct(report.genuineAll.falseAlarmRate)}) | ${report.genuineAll.strongFalseAlarms} (${pct(report.genuineAll.strongFalseAlarmRate)}) |`);
  const a = report.audit;
  L.push('', '## Overlap audit', '', 'Exact matches after normalising case, punctuation and whitespace.', '');
  for (const [name, m] of Object.entries(meta)) if (m.excluded) for (const [why, n] of Object.entries(m.excluded)) L.push(`- ${name}: ${n} rows excluded: ${why}.`);
  L.push(`- Duplicates inside a corpus: ${Object.entries(a.withinDuplicates).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}.`,
    `- Shared between corpora (after de-duplication): ${Object.entries(a.between).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}.`, `- Duplicates with conflicting labels: ${a.labelConflicts}.`);
  for (const [name, r] of Object.entries(corpora)) {
    L.push('', `## ${name}`, '', meta[name]?.title || '', '', '### Per verdict level', '', '| Verdict | Flagged? | Scam / spam | Benign | Scam share |', '|---|---|---|---|---|');
    for (const [k, v] of Object.entries(r.byVerdict).sort((x, y) => (y[1].positives + y[1].negatives) - (x[1].positives + x[1].negatives))) L.push(`| ${k} | ${v.flagged ? 'yes' : 'no'} | ${v.positives} | ${v.negatives} | ${pct(v.scamShare)} |`);
    for (const [title, key] of [['Per language', 'byLanguage'], ['Per script', 'byScript']]) {
      L.push('', `### ${title}`, '', '| Group | Pos / neg | Precision | Recall | F1 | Benign FPR |', '|---|---|---|---|---|---|');
      for (const [k, c] of Object.entries(r[key])) L.push(`| ${k} | ${c.positives} / ${c.negatives} | ${pct(c.precision)} | ${pct(c.recall)} | ${pct(c.f1)} | ${pct(c.fpr)} |`);
    }
    L.push('', '### Per category', '', '| Category | Pos / neg | Recall | Benign FPR |', '|---|---|---|---|');
    for (const [k, c] of Object.entries(r.byCategory)) L.push(`| ${k} | ${c.positives} / ${c.negatives} | ${pct(c.recall)} | ${pct(c.fpr)} |`);
    const o = r.overall;
    L.push('', '### Confusion', '', '| | Flagged | Not flagged |', '|---|---|---|', `| **Scam / spam** | ${o.tp} (TP) | ${o.fn} (FN) |`, `| **Benign** | ${o.fp} (FP) | ${o.tn} (TN) |`);
    const cc = Object.entries(r.categoryConfusion);
    if (cc.length && Object.keys(r.byCategory).length > 2) { L.push('', 'Category the detector named, per true category (positives):', ''); for (const [k, row] of cc) L.push(`- **${k}**: ${Object.entries(row).sort((x, y) => y[1] - x[1]).map(([p, n]) => `${p} ${n}`).join(', ')}`); }
    L.push('', '### Calibration (reliability bins)', '', '| Score bin | Items | Mean score | Observed scam rate |', '|---|---|---|---|');
    for (const b of r.calibration.bins) if (b.n) L.push(`| ${b.lo.toFixed(1)}–${b.hi.toFixed(1)} | ${b.n} | ${b.meanScore.toFixed(2)} | ${pct(b.observed)} |`);
  }
  const w = report.worst, list = (title, rows) => {
    L.push('', `## ${title}`, '', '| # | Item | Category / lang | Score | Verdict | Signals fired | Excerpt |', '|---|---|---|---|---|---|---|');
    rows.forEach((x, i) => L.push(`| ${i + 1} | ${x.id} | ${x.category} / ${x.lang} | ${x.score} | ${x.verdict || '–'} | ${x.reasons.join(', ') || '–'} | ${x.excerpt == null ? '_(public dataset: text withheld)_' : x.excerpt.replace(/\|/g, '\\|')} |`));
  };
  list(`Worst ${w.falsePositives.length} false positives (benign, highest score)`, w.falsePositives);
  list(`Worst ${w.falseNegatives.length} false negatives (scam, lowest score)`, w.falseNegatives);
  return L.join('\n') + '\n';
}

async function main() {
  const o = args(process.argv.slice(2));
  const log = o.quiet ? () => {} : m => console.error(m);
  const detector = await resolve(o.detector, { rulesFile: o.rules, classifier: o.classifier, weightsFile: o.weights });
  const { corpora, skipped, meta, audit } = await loadCorpora({ offline: o.offline, only: o.only, log });
  for (const [k, v] of Object.entries(skipped)) if (v !== 'offline') { log(`warning: corpus ${k} skipped: ${v}`); if (process.env.GITHUB_ACTIONS) console.log(`::warning::bench corpus ${k} skipped: ${v}`); }
  const { results, preds } = await runDetector(detector, corpora);
  const report = { detector: { id: detector.id, label: detector.label }, skipped, meta, audit, genuineAll: genuine(Object.values(preds).flat()), corpora: results, worst: worst(preds, o.worst) };
  const baseline = o.baseline && fs.existsSync(o.baseline) ? JSON.parse(fs.readFileSync(o.baseline, 'utf8')) : null;
  const writingCommitted = path.resolve(o.out) === path.resolve(__dirname);
  const partial = !o.writeReport && writingCommitted && (Object.keys(skipped).length > 0 || (o.only && o.only.length > 0));
  const outDir = partial ? CACHE : o.out;
  const jsonFile = path.join(outDir, partial ? 'report.partial.json' : 'report.json');
  const mdFile = path.join(outDir, partial ? 'report.partial.md' : 'report.md');
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(jsonFile, JSON.stringify(report, null, 1) + '\n');
  fs.writeFileSync(mdFile, markdown(report, baseline));
  if (Object.values(meta).some(m => !m.committed)) {
    const local = worst(preds, o.worst, { withPublicText: true });
    fs.mkdirSync(CACHE, { recursive: true });
    fs.writeFileSync(path.join(CACHE, 'worst-excerpts.md'), '# Local only (git-ignored): redacted excerpts incl. public datasets. Do not commit or paste.\n\n' +
      ['falsePositives', 'falseNegatives'].map(k => `## ${k}\n\n` + local[k].map((x, i) => `${i + 1}. ${x.id} [${x.score}, ${x.verdict || '–'}; ${x.reasons.join(', ') || '–'}] ${x.excerpt}`).join('\n')).join('\n\n') + '\n');
  }
  for (const [name, r] of Object.entries(results)) for (const [tag, x] of r.test ? [['TEST', r.test.overall], ['dev', r.dev.overall]] : [['', r.overall]]) { console.log(`${(name + (tag ? ` ${tag}` : "")).padEnd(24)} n=${String(x.n).padStart(5)}  precision ${pct(x.precision).padStart(6)}  recall ${pct(x.recall).padStart(6)}  F1 ${pct(x.f1).padStart(6)}  benign FPR ${pct(x.fpr).padStart(6)}`); }
  if (report.genuineAll) console.log(`genuine notifications: ${report.genuineAll.falseAlarms}/${report.genuineAll.n} false alarms (${pct(report.genuineAll.falseAlarmRate)})`);
  if (partial) {
    console.log(`partial report (external datasets skipped: ${Object.keys(skipped).join(', ')}; committed report left untouched — pass --write-report to overwrite): ${path.relative(process.cwd(), mdFile)}`);
  } else {
    console.log(`report: ${path.relative(process.cwd(), mdFile)}`);
  }
  if (o.check) {
    const failures = check(report, JSON.parse(fs.readFileSync(path.join(__dirname, 'thresholds.json'), 'utf8')), baseline);
    if (failures.length) { console.log('\n✗ benchmark thresholds failed:\n  ' + failures.join('\n  ')); process.exitCode = 1; } else console.log('✓ benchmark thresholds met (gated corpora)');
  }
}

if (require.main === module) main().catch(e => { console.error(e); process.exit(2); });
module.exports = { runDetector, worst, check, markdown, redact };
