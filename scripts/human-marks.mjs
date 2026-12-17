#!/usr/bin/env node
// Scores the human marks from the marking page (claude.ai/artifact/YcHGrppuLRWHpdgJHECyTa, db collection `marks`)
// against the fixed 50 (evals/results/real/human-first50.json), by stratum, next to the three-marker consensus where it
// exists. Export the marks first (one JSON file per mark, as the Artifact database tool writes them), then:
//   node scripts/human-marks.mjs <dir with the exported marks>
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const dir = process.argv[2];
if (!dir) throw new Error('usage: node scripts/human-marks.mjs <dir with the exported marks>');
const first = JSON.parse(readFileSync('evals/results/real/human-first50.json', 'utf8')).items;
const files = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(d, e.name)) : e.name.endsWith('.json') ? [join(d, e.name)] : []));
const marks = new Map(files(dir).map((f) => [f.split('/').pop().replace(/\.json$/, '').replace('@', '~'), JSON.parse(readFileSync(f, 'utf8'))]));
const pct = (a, b) => (b ? `${Math.round((a / b) * 100)}%` : 'n/a');
const LABEL = { blocking: 'Block Done outright', champion: 'Wait for a champion', fullKept: 'Full threat model, kept by its check', fullDropped: 'Full threat model, dropped by its check', harmless: 'Shown on harmless tickets' };
console.log(`Marked ${first.filter((i) => marks.get(i.key)?.verdict).length} of ${first.length}.\n`);
console.log('| Stratum | Marked | Real | Duplicate | Noise | Severity too high |');
console.log('| --- | --- | --- | --- | --- | --- |');
for (const s of Object.keys(LABEL)) {
  const ms = first.filter((i) => i.stratum === s).map((i) => marks.get(i.key)).filter((m) => m?.verdict);
  const n = (v) => ms.filter((m) => m.verdict === v).length;
  console.log(`| ${LABEL[s]} | ${ms.length} | ${n('real')} (${pct(n('real'), ms.length)}) | ${n('duplicate')} | ${n('noise')} | ${pct(ms.filter((m) => m.severity === 'too_high').length, ms.filter((m) => m.severity).length)} |`);
}
