#!/usr/bin/env node
// Precision of the real-world reviews as an independent model marker judged them (evals/results/real/model-marks.json),
// broken down by set, gate state, origin and severity. Node built-ins only:
//   node scripts/model-marks-report.mjs            the reviews as they are now (fixes 1–9)
//   node scripts/model-marks-report.mjs --before   the reviews before severity calibration (fix 8, the -precal reports)
import { readFileSync } from 'node:fs';

const before = process.argv.includes('--before');
const { marks } = JSON.parse(readFileSync(before ? 'evals/results/real/model-marks.json' : 'evals/results/real/model-marks-calibrated.json', 'utf8'));
const byKey = new Map(marks.map((m) => [m.key, m]));
const shown = new Map();
for (const set of ['positive', 'expert', 'benign', 'heldout', 'heldout2', 'edge']) {
  const r = JSON.parse(readFileSync(before ? `evals/results/2026-12-02-real-${set}-precal.json` : `evals/results/2026-12-03-real-${set}.json`, 'utf8'));
  for (const c of r.results) for (const t of c.threats ?? []) shown.set(`${c.id}~T${t.n}`, { set, ...t });
}
const missing = marks.filter((m) => !shown.has(m.key)).map((m) => m.key);
if (missing.length) throw new Error(`marks with no reviewed threat: ${missing.slice(0, 5).join(', ')}`);

const pct = (a, b) => (b ? `${((a / b) * 100).toFixed(1)}%` : 'n/a');
const row = (label, keep) => {
  const ks = [...shown.keys()].filter((k) => byKey.has(k) && keep(shown.get(k)));
  const n = (f) => ks.filter((k) => f(byKey.get(k))).length;
  const real = n((m) => m.verdict === 'real');
  return `| ${label} | ${ks.length} | ${real} (${pct(real, ks.length)}) | ${n((m) => m.verdict === 'duplicate')} | ${n((m) => m.verdict === 'noise')} | ${pct(
    n((m) => m.severity === 'too_high'),
    ks.length,
  )} | ${pct(
    n((m) => m.severity === 'too_low'),
    ks.length,
  )} |`;
};
const lines = [
  '| Threats shown | n | Real | Duplicate | Noise | Severity too high | Too low |',
  '| --- | --- | --- | --- | --- | --- | --- |',
  row('All', () => true),
  row('Real designs (KEPs, CVE features)', (t) => t.set === 'positive'),
  row('Expert threat models', (t) => t.set === 'expert'),
  row('Harmless tickets (all three sets)', (t) => t.set === 'benign' || t.set.startsWith('heldout')),
  row('Edge cases', (t) => t.set === 'edge'),
  row('Matched to an expected threat by the judge', (t) => Boolean(t.matched)),
  row('Blocking, accepted (the review stands behind it)', (t) => t.blocking && t.state === 'accepted'),
  row('Waiting for a champion (the verifier doubted it)', (t) => t.state === 'needs_human'),
  row('Rule-based (keyword floor)', (t) => t.origin === 'baseline'),
  row('— still gating (a run failed or injection was suspected)', (t) => t.origin === 'baseline' && t.blocking),
  row('— listed for information (fix 9)', (t) => t.origin === 'baseline' && Boolean(t.advisory)),
  row('Advisory: no security impact', (t) => t.origin !== 'baseline' && Boolean(t.advisory)),
  ...['Critical', 'High', 'Medium', 'Low'].map((s) => row(`Rated ${s}`, (t) => t.severity === s)),
];
console.log(lines.join('\n'));
