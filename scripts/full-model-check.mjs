#!/usr/bin/env node
// The full threat model's check, scored against independent marks (docs/REAL_EVAL.md): every candidate the full threat
// model proposed is matched by case and title to its marks, and the six shown before the check (the first six
// candidates) are compared with the six shown after it (the first six it kept). Node built-ins only:
//   node scripts/full-model-check.mjs [marks.json ...]
// With no arguments it reads the dev marks (evals/results/real/full-model-marks.json) and, when present, the held-out
// marks (evals/results/real/full-model-marks-heldout.json). Each marks file maps "<case>~<anything>" to
// { title, verdict: real|duplicate|noise }.
import { existsSync, readFileSync } from 'node:fs';

const SETS = ['positive', 'expert', 'edge', 'benign', 'heldout', 'heldout2', 'heldout3'];
const DATE = process.env.REPORT_DATE ?? '2026-12-03';
const files = process.argv.slice(2).length
  ? process.argv.slice(2)
  : ['evals/results/real/full-model-marks.json', 'evals/results/real/full-model-marks-heldout.json'].filter((f) => existsSync(f));

const cases = new Map();
for (const set of SETS) {
  const f = `evals/results/${DATE}-real-${set}.json`;
  if (!existsSync(f)) continue;
  for (const c of JSON.parse(readFileSync(f, 'utf8')).results) if (c.fullModel) cases.set(c.id, { set, candidates: c.fullModel });
}

const norm = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
const pct = (a, b) => (b ? `${((a / b) * 100).toFixed(0)}%` : 'n/a');
const wilson = (x, n) => {
  if (!n) return '';
  const z = 1.96, ph = x / n, d = 1 + (z * z) / n;
  const c = (ph + (z * z) / (2 * n)) / d, h = (z * Math.sqrt((ph * (1 - ph)) / n + (z * z) / (4 * n * n))) / d;
  return ` (95% CI ${Math.round((c - h) * 100)}–${Math.round((c + h) * 100)}%)`;
};

for (const file of files) {
  const marks = JSON.parse(readFileSync(file, 'utf8')).marks;
  const byCase = new Map();
  for (const [key, m] of Object.entries(marks)) {
    const id = key.split('~')[0];
    if (!byCase.has(id)) byCase.set(id, new Map());
    byCase.get(id).set(norm(m.title), m.verdict);
  }
  const rows = { before: [], kept: [], dropped: [], after: [] };
  let unmatched = 0, unchecked = 0, designs = 0;
  for (const [id, m] of byCase) {
    const c = cases.get(id);
    if (!c) continue;
    if (c.candidates.some((x) => x.kept === null)) { unchecked++; continue; }
    designs++;
    const v = (x) => m.get(norm(x.title));
    c.candidates.forEach((x, n) => {
      const verdict = v(x);
      if (!verdict) { unmatched++; return; }
      if (n < 6) rows.before.push(verdict);
      (x.kept ? rows.kept : rows.dropped).push(verdict);
    });
    for (const x of c.candidates.filter((x) => x.kept).slice(0, 6)) {
      const verdict = v(x);
      if (verdict) rows.after.push(verdict);
    }
  }
  const line = (label, xs) => {
    const real = xs.filter((x) => x === 'real').length;
    return `| ${label} | ${xs.length} | ${real} (${pct(real, xs.length)})${wilson(real, xs.length)} | ${xs.filter((x) => x === 'duplicate').length} | ${xs.filter((x) => x === 'noise').length} |`;
  };
  console.log(`\n${file}: ${designs} designs checked${unchecked ? `, ${unchecked} not checked yet` : ''}${unmatched ? `, ${unmatched} candidates without a mark` : ''}`);
  console.log('| Threats | n | Real by majority | Duplicate | Noise |');
  console.log('| --- | --- | --- | --- | --- |');
  console.log(line('Shown before the check (first 6 proposed)', rows.before));
  console.log(line('Kept by the check (all positions)', rows.kept));
  console.log(line('Dropped by the check', rows.dropped));
  console.log(line('Shown after the check (first 6 kept)', rows.after));
  const realAll = [...rows.kept, ...rows.dropped].filter((x) => x === 'real').length;
  const realKept = rows.kept.filter((x) => x === 'real').length;
  console.log(`Real threats the check kept: ${realKept} of ${realAll} (${pct(realKept, realAll)}); noise and duplicates it dropped: ${rows.dropped.filter((x) => x !== 'real').length} of ${[...rows.kept, ...rows.dropped].filter((x) => x !== 'real').length}.`);
}
