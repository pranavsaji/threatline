#!/usr/bin/env node
// Scores the third-party model's marks on the fixed 50 (scripts/third-party-marks.mjs) by stratum, and lines them up
// against the three Claude markers' consensus wherever that consensus exists (matched by case and title):
//   node scripts/third-party-compare.mjs [evals/results/real/third-party-marks.json]
import { readFileSync } from 'node:fs';

const path = process.argv[2] ?? 'evals/results/real/third-party-marks.json';
const first = JSON.parse(readFileSync('evals/results/real/human-first50.json', 'utf8')).items;
const third = new Map(JSON.parse(readFileSync(path, 'utf8')).marks.map((m) => [m.key, m]));
const ct = (caseId, title) => `${caseId}|${title}`;
const majority = (xs) => {
  const n = new Map();
  for (const x of xs) if (x) n.set(x, (n.get(x) ?? 0) + 1);
  const [best, count] = [...n.entries()].sort((a, b) => b[1] - a[1])[0] ?? [null, 0];
  return count >= 2 ? best : 'split';
};

// Claude consensus, keyed by case and title: the threats the reviews showed (scripts/consensus-marks.mjs) and the
// full threat model's marked samples.
const consensus = new Map();
const opus = new Map(JSON.parse(readFileSync('evals/results/real/model-marks-calibrated.json', 'utf8')).marks.map((m) => [m.key, m.verdict]));
const more = JSON.parse(readFileSync('evals/results/real/consensus-marks.json', 'utf8'));
for (const set of ['positive', 'expert', 'benign', 'heldout', 'heldout2', 'heldout3', 'edge']) {
  for (const c of JSON.parse(readFileSync(`evals/results/2026-12-03-real-${set}.json`, 'utf8')).results) {
    for (const t of c.threats ?? []) {
      if (t.coverage) continue;
      const k = `${c.id}~T${t.n}`;
      const ms = [opus.get(k), ...more.markers.map((m) => more.marks[m]?.[k]?.verdict)];
      if (ms.filter(Boolean).length >= 2) consensus.set(ct(c.id, t.title), majority(ms));
    }
  }
}
for (const f of ['full-model-marks.json', 'full-model-marks-heldout.json']) {
  for (const [k, m] of Object.entries(JSON.parse(readFileSync(`evals/results/real/${f}`, 'utf8')).marks)) consensus.set(ct(k.split('~')[0], m.title), m.verdict);
}

const LABEL = { blocking: 'Block Done outright', champion: 'Wait for a champion', fullKept: 'Full threat model, kept by its check', fullDropped: 'Full threat model, dropped by its check', harmless: 'Shown on harmless tickets' };
const pct = (a, b) => (b ? `${Math.round((a / b) * 100)}%` : 'n/a');
console.log(`Marked ${first.filter((i) => third.get(i.key)).length} of ${first.length}.\n`);
console.log('| Stratum | Marked | Real | Duplicate | Noise | Split | Severity too high (of real) | Claude consensus: real |');
console.log('| --- | --- | --- | --- | --- | --- | --- | --- |');
for (const s of [...Object.keys(LABEL), 'all']) {
  const its = first.filter((i) => s === 'all' || i.stratum === s);
  const ms = its.map((i) => third.get(i.key)).filter(Boolean);
  const n = (v) => ms.filter((m) => m.verdict === v).length;
  const real = ms.filter((m) => m.verdict === 'real');
  const cs = its.map((i) => consensus.get(ct(i.caseId, i.title))).filter(Boolean);
  const cr = cs.filter((v) => v === 'real').length;
  console.log(`| ${LABEL[s] ?? '**All 50**'} | ${ms.length} | ${n('real')} (${pct(n('real'), ms.length)}) | ${n('duplicate')} | ${n('noise')} | ${n('split')} | ${real.filter((m) => m.severity === 'too_high').length} of ${real.length} | ${cr} of ${cs.length} (${pct(cr, cs.length)}) |`);
}
let agree = 0;
let both = 0;
const rows = [];
for (const i of first) {
  const m = third.get(i.key);
  const c = consensus.get(ct(i.caseId, i.title));
  if (!m || !c) continue;
  both++;
  if ((m.verdict === 'real') === (c === 'real')) agree++;
  else rows.push(`- ${i.stratum}: "${i.title}" (${i.caseId}): third party ${m.verdict}, Claude ${c}`);
}
console.log(`\nReal / not-real agreement with the Claude consensus, where both marked: ${agree} of ${both} (${pct(agree, both)}).`);
if (rows.length) console.log(`\nDisagreements:\n${rows.join('\n')}`);
