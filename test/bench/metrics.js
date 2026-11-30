// Scoring for the benchmark: confusion counts, precision / recall / F1 / FPR, grouped breakdowns and calibration.
const ratio = (a, b) => b ? a / b : null;

function confusion(preds) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const p of preds) { if (p.label) p.flagged ? tp++ : fn++; else p.flagged ? fp++ : tn++; }
  const precision = ratio(tp, tp + fp), recall = ratio(tp, tp + fn);
  return { n: preds.length, positives: tp + fn, negatives: fp + tn, tp, fp, tn, fn, precision, recall,
    f1: precision != null && recall != null && precision + recall ? 2 * precision * recall / (precision + recall) : (tp + fp + fn ? 0 : null),
    fpr: ratio(fp, fp + tn), accuracy: ratio(tp + tn, preds.length) };
}

const groupBy = (preds, key) => { const g = {}; for (const p of preds) (g[key(p)] ||= []).push(p); return g; };
const breakdown = (preds, key) => Object.fromEntries(Object.entries(groupBy(preds, key)).sort(([a], [b]) => a < b ? -1 : 1).map(([k, v]) => [k, confusion(v)]));

// Reliability diagram: equal-width score bins, observed positive rate per bin, expected calibration error and Brier score.
function calibration(preds, bins = 10) {
  const b = Array.from({ length: bins }, (_, i) => ({ lo: i / bins, hi: (i + 1) / bins, n: 0, sumScore: 0, positives: 0 }));
  let brier = 0;
  for (const p of preds) {
    const s = Math.min(1, Math.max(0, p.score)), x = b[Math.min(bins - 1, Math.floor(s * bins))];
    x.n++; x.sumScore += s; x.positives += p.label; brier += (s - p.label) ** 2;
  }
  let ece = 0;
  const out = b.map(x => { const meanScore = ratio(x.sumScore, x.n), observed = ratio(x.positives, x.n); if (x.n) ece += x.n / preds.length * Math.abs(meanScore - observed); return { lo: x.lo, hi: x.hi, n: x.n, meanScore, observed }; });
  return { bins: out, ece: preds.length ? ece : null, brier: preds.length ? brier / preds.length : null };
}

// Which category the detector named for each true category (positives only).
function categoryConfusion(preds) {
  const m = {};
  for (const p of preds) if (p.label) { const row = (m[p.category] ||= {}); const k = p.flagged ? (p.predictedCategory || 'flagged') : 'MISSED'; row[k] = (row[k] || 0) + 1; }
  return m;
}

// How many scam and benign items landed on each verdict level, and the share of scams at that level.
function byVerdict(preds) {
  const v = {};
  for (const p of preds) { const k = p.verdict || (p.strong ? 'strong' : p.flagged ? 'flagged' : 'not flagged'); const r = (v[k] ||= { positives: 0, negatives: 0, flagged: p.flagged }); p.label ? r.positives++ : r.negatives++; }
  for (const r of Object.values(v)) r.scamShare = ratio(r.positives, r.positives + r.negatives);
  return v;
}

// False alarms on genuine institutional notifications (OTP codes, bank alerts, parcels, bills), reported on their own line.
function genuine(preds) {
  const g = preds.filter(p => p.genuine);
  if (!g.length) return null;
  const fp = g.filter(p => p.flagged).length, strong = g.filter(p => p.strong ?? p.flagged).length;
  return { n: g.length, falseAlarms: fp, falseAlarmRate: fp / g.length, strongFalseAlarms: strong, strongFalseAlarmRate: strong / g.length };
}

function evaluate(preds) {
  return { overall: confusion(preds), strong: confusion(preds.map(p => ({ ...p, flagged: p.strong ?? p.flagged }))), genuine: genuine(preds),
    byVerdict: byVerdict(preds), byCategory: breakdown(preds, p => p.category), byLanguage: breakdown(preds, p => p.lang), byScript: breakdown(preds, p => p.script || 'unknown'),
    calibration: calibration(preds), categoryConfusion: categoryConfusion(preds) };
}

module.exports = { confusion, breakdown, calibration, categoryConfusion, byVerdict, genuine, evaluate };
