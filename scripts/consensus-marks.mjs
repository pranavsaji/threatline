#!/usr/bin/env node
// Consensus of three independent model markers on every threat the real-world reviews showed (docs/REAL_EVAL.md):
// the first marking (Opus, evals/results/real/model-marks-calibrated.json) and two more from other model families
// (evals/results/real/consensus-marks.json). A threat's consensus verdict is the one at least two markers gave; when all
// three differ it is "split" and counts as not real. Node built-ins only:
//   node scripts/consensus-marks.mjs            tables for the reviews as they are now
//   node scripts/consensus-marks.mjs --json     the per-threat consensus, as JSON
import { readFileSync } from 'node:fs';

const SETS = ['positive', 'expert', 'benign', 'heldout', 'heldout2', 'heldout3', 'edge'];
const REPORT = (set) => `evals/results/2026-12-03-real-${set}.json`;
const first = new Map(JSON.parse(readFileSync('evals/results/real/model-marks-calibrated.json', 'utf8')).marks.map((m) => [m.key, m]));
const more = JSON.parse(readFileSync('evals/results/real/consensus-marks.json', 'utf8'));
const markers = [{ name: 'opus', get: (k) => first.get(k) }, ...more.markers.map((name) => ({ name, get: (k) => more.marks[name]?.[k] }))];

const shown = [];
for (const set of SETS) {
  const r = JSON.parse(readFileSync(REPORT(set), 'utf8'));
  // The full threat model's threats (listed for completeness, never gating) are marked separately, below.
  for (const c of r.results) for (const t of c.threats ?? []) if (!t.coverage) shown.push({ key: `${c.id}~T${t.n}`, set, ...t });
}

const majority = (xs) => {
  const n = new Map();
  for (const x of xs) if (x) n.set(x, (n.get(x) ?? 0) + 1);
  const [best, count] = [...n.entries()].sort((a, b) => b[1] - a[1])[0] ?? [undefined, 0];
  return count >= 2 ? best : 'split';
};
const rows = shown.map((t) => {
  const ms = markers.map((m) => m.get(t.key));
  return { ...t, marks: ms.map((m) => m?.verdict ?? null), verdict: majority(ms.map((m) => m?.verdict)), sevMark: majority(ms.map((m) => m?.severity)), complete: ms.every(Boolean) };
});

if (process.argv.includes('--json')) {
  console.log(JSON.stringify(rows.map(({ key, verdict, sevMark, marks }) => ({ key, verdict, severity: sevMark, marks })), null, 1));
  process.exit(0);
}

// Fleiss' kappa over the threats every marker marked (three categories).
const cats = ['real', 'duplicate', 'noise'];
const full = rows.filter((r) => r.complete);
const k = markers.length;
const p = cats.map((c) => full.reduce((a, r) => a + r.marks.filter((m) => m === c).length, 0) / (full.length * k));
const Pi = full.map((r) => (cats.reduce((a, c) => a + r.marks.filter((m) => m === c).length ** 2, 0) - k) / (k * (k - 1)));
const Pbar = Pi.reduce((a, b) => a + b, 0) / full.length;
const Pe = p.reduce((a, b) => a + b * b, 0);
const kappa = (Pbar - Pe) / (1 - Pe);
const unanimous = full.filter((r) => new Set(r.marks).size === 1).length;

const pct = (a, b) => (b ? `${((a / b) * 100).toFixed(1)}%` : 'n/a');
const wilson = (x, n) => {
  if (!n) return '';
  const z = 1.96, ph = x / n, d = 1 + (z * z) / n;
  const c = (ph + (z * z) / (2 * n)) / d, h = (z * Math.sqrt((ph * (1 - ph)) / n + (z * z) / (4 * n * n))) / d;
  return `${Math.round((c - h) * 100)}–${Math.round((c + h) * 100)}%`;
};
const line = (label, keep) => {
  const xs = rows.filter(keep);
  const real = xs.filter((r) => r.verdict === 'real').length;
  const all3 = xs.filter((r) => r.marks.every((m) => m === 'real')).length;
  return `| ${label} | ${xs.length} | ${real} (${pct(real, xs.length)}; ${wilson(real, xs.length)}) | ${all3} | ${xs.filter((r) => r.verdict === 'duplicate').length} | ${xs.filter((r) => r.verdict === 'noise').length} | ${xs.filter((r) => r.verdict === 'split').length} | ${pct(xs.filter((r) => r.sevMark === 'too_high').length, xs.length)} |`;
};
// A threat waiting for a champion gates unless it is listed for information (a doubted threat on a change with no impact).
const gating = (t) => (t.state === 'needs_human' && !t.advisory) || t.blocking;
console.log(`Markers: ${markers.map((m) => m.name).join(', ')}. Threats: ${rows.length}, marked by all ${k}: ${full.length}.`);
console.log(`Agreement: unanimous on ${unanimous} of ${full.length} (${pct(unanimous, full.length)}); Fleiss' kappa ${kappa.toFixed(2)}.\n`);
console.log('| Threats shown | n | Real by majority (95% CI) | Real by all three | Duplicate | Noise | Split | Severity too high |');
console.log('| --- | --- | --- | --- | --- | --- | --- | --- |');
for (const l of [
  line('All', () => true),
  line('Real designs (KEPs, CVE features)', (t) => t.set === 'positive'),
  line('Expert threat models', (t) => t.set === 'expert'),
  line('Harmless tickets (all four sets)', (t) => t.set === 'benign' || t.set.startsWith('heldout')),
  line('Edge cases', (t) => t.set === 'edge'),
  line('Matched to an expected threat by the judge', (t) => Boolean(t.matched)),
  line('Gating Done (blocking or waiting for a champion)', gating),
  line('— blocking outright (the review stands behind it)', (t) => t.blocking && t.state === 'accepted'),
  line('— waiting for a champion (the verifier doubted it)', (t) => t.state === 'needs_human' && !t.advisory),
  line('For information: doubted, on a change with no security impact (fix 10)', (t) => t.state === 'needs_human' && Boolean(t.advisory)),
  line('Not gating (below the blocking level or for information)', (t) => !gating(t)),
  line('Rule-based (keyword floor)', (t) => t.origin === 'baseline'),
  line('Added by the gap check', (t) => Boolean(t.gap)),
  ...['Critical', 'High', 'Medium', 'Low'].map((s) => line(`Rated ${s}`, (t) => t.severity === s)),
]) console.log(l);

// The full threat model (core/coverage.ts): a sample marked by three markers with a whole-system rubric
// (evals/results/real/full-model-marks.json), counted over the threats the reports show now (the first six its check
// kept), matched by case and title (the check renumbers the list). scripts/full-model-check.mjs has the full comparison.
const norm = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
const fullMarks = new Map(Object.entries(JSON.parse(readFileSync('evals/results/real/full-model-marks.json', 'utf8')).marks).map(([k, m]) => [`${k.split('~')[0]}~${norm(m.title)}`, m]));
const fullShown = [];
for (const set of SETS) {
  const r = JSON.parse(readFileSync(REPORT(set), 'utf8'));
  for (const c of r.results) for (const t of c.threats ?? []) if (t.coverage && fullMarks.has(`${c.id}~${norm(t.title)}`)) fullShown.push(fullMarks.get(`${c.id}~${norm(t.title)}`));
}
const fr = fullShown.filter((m) => m.verdict === 'real').length;
console.log(`\nFull threat model (dev sample, shown now): ${fullShown.length} marked, ${fr} real by majority (${pct(fr, fullShown.length)}; ${wilson(fr, fullShown.length)}), ${fullShown.filter((m) => m.verdict === 'duplicate').length} duplicate, ${fullShown.filter((m) => m.verdict === 'noise').length} noise.`);
