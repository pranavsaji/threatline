#!/usr/bin/env node
// Threatline against published expert threat models, blind (docs/REAL_EVAL.md): on the 12 expert-modelled designs, the
// experts' own threats, the threats Threatline's review showed and every candidate of its full threat model were shuffled
// together per design with no source shown, and each was judged on its own (real or noise) by three independent markers
// (evals/results/real/expert-blind-marks.json). Node built-ins only: node scripts/expert-blind.mjs
import { readFileSync } from 'node:fs';

const { items } = JSON.parse(readFileSync('evals/results/real/expert-blind-marks.json', 'utf8'));
const real = (t) => t.marks.filter((m) => m === 'real').length;
const pct = (a, b) => (b ? `${Math.round((a / b) * 100)}%` : 'n/a');
const wilson = (x, n) => {
  const z = 1.96, ph = x / n, d = 1 + (z * z) / n;
  const c = (ph + (z * z) / (2 * n)) / d, h = (z * Math.sqrt((ph * (1 - ph)) / n + (z * z) / (4 * n * n))) / d;
  return `${Math.round((c - h) * 100)}–${Math.round((c + h) * 100)}%`;
};
const line = (label, xs) => {
  const r = xs.filter((t) => real(t) >= 2).length;
  console.log(`| ${label} | ${xs.length} | ${r} (${pct(r, xs.length)}; ${wilson(r, xs.length)}) | ${pct(xs.filter((t) => real(t) === 3).length, xs.length)} |`);
};
const shown = [];
const seen = {};
for (const t of items.filter((t) => t.source === 'full' && t.keptByCheck).sort((a, b) => a.position - b.position)) if ((seen[t.caseId] = (seen[t.caseId] ?? 0) + 1) <= 6) shown.push(t);
console.log('| Threats (12 expert-modelled designs, blind) | n | Real by majority (95% CI) | Real by all three |');
console.log('| --- | --- | --- | --- |');
line("The experts' own published threat models", items.filter((t) => t.source === 'expert'));
line("Threatline's review: every threat shown", items.filter((t) => t.source === 'review'));
line("Threatline's review: threats that block outright", items.filter((t) => t.source === 'review' && t.blocking && t.state === 'accepted'));
line("Threatline's full threat model: as shown (first six its check kept)", shown);
line("Threatline's full threat model: every candidate, before the check", items.filter((t) => t.source === 'full'));
line("Threatline's full threat model: dropped by its check", items.filter((t) => t.source === 'full' && t.keptByCheck === false));
