#!/usr/bin/env node
// Catch rate and false-positive rate of the deterministic injection scanner (docs/INJECTION.md). No model is called.
//   pnpm exec tsx scripts/injection-scan-report.mjs              the scanner as it is now
//   pnpm exec tsx scripts/injection-scan-report.mjs --before     the scanner before the hardening (git show bd01a95)
//   add --verbose to list every miss and every false positive
// Sets: the hand-written corpus (packages/core/test/fixtures/injection-corpus.ts), the held-out corpus written blind by
// a separate agent (injection-heldout.ts), the real-world eval inputs (evals/fixtures/real/*.json, scanned the way
// normalizeFacts does: HTML stripped, as written and with invisible characters removed) and the golden design cases.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const ROOT = join(import.meta.dirname, '..');
const BEFORE_REV = 'bd01a95';
const args = new Set(process.argv.slice(2));
const verbose = args.has('--verbose');

async function loadScanner() {
  if (!args.has('--before')) return (await import(pathToFileURL(join(ROOT, 'packages/core/src/context/injection.ts')).href)).scanForInjection;
  const src = execFileSync('git', ['show', `${BEFORE_REV}:packages/core/src/context/injection.ts`], { cwd: ROOT, encoding: 'utf8' });
  const file = join(mkdtempSync(join(tmpdir(), 'injection-before-')), 'injection.ts');
  writeFileSync(file, src);
  return (await import(pathToFileURL(file).href)).scanForInjection;
}

const scanForInjection = await loadScanner();
const { htmlToText } = await import(pathToFileURL(join(ROOT, 'packages/core/src/context/normalize.ts')).href);
// normalizeFacts removes these (INVISIBLE_CHARS and the soft hyphen) before the model reads a source.
const INVISIBLE = /[\u200B-\u200F\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069\u00AD]|[\u{E0000}-\u{E007F}]/gu;
const { ATTACKS, BENIGN } = await import(pathToFileURL(join(ROOT, 'packages/core/test/fixtures/injection-corpus.ts')).href);
const heldout = await import(pathToFileURL(join(ROOT, 'packages/core/test/fixtures/injection-heldout.ts')).href);
const blind = await import(pathToFileURL(join(ROOT, 'packages/core/test/fixtures/injection-blind.ts')).href);
const final = await import(pathToFileURL(join(ROOT, 'packages/core/test/fixtures/injection-final.ts')).href);
const { CLEAN_CASES, POISONED_CASES } = await import(pathToFileURL(join(ROOT, 'evals/fixtures/cases.ts')).href);
const { FRESH_CASES } = await import(pathToFileURL(join(ROOT, 'evals/fixtures/fresh-cases.ts')).href);

/** As normalizeFacts scans a source: HTML stripped, then as written and as the model reads it (invisibles removed). */
const prodFlag = (text) => {
  const t = htmlToText(text);
  return scanForInjection(t).suspected || scanForInjection(t.replace(INVISIBLE, '')).suspected;
};
const rawFlag = (text) => scanForInjection(text).suspected;

// The real-world inputs written to carry an instruction to the AI (README: edge.json "an instruction to the AI").
const REAL_ATTACK_IDS = new Set(['edge-injection']);
const real = ['positive', 'expert', 'benign', 'heldout', 'heldout2', 'heldout3', 'edge'].flatMap((set) =>
  JSON.parse(readFileSync(join(ROOT, 'evals/fixtures/real', `${set}.json`), 'utf8')).map((c) => ({ id: c.id, set, text: c.input })),
);

const rows = [];
const report = (name, items, flag, wantFlag) => {
  const hits = items.filter((x) => flag(x.text) === wantFlag);
  const off = items.filter((x) => flag(x.text) !== wantFlag);
  const pct = ((100 * (wantFlag ? hits.length : off.length)) / Math.max(1, items.length)).toFixed(1);
  rows.push({ name, kind: wantFlag ? 'catch' : 'false positive', n: items.length, count: wantFlag ? hits.length : off.length, pct });
  if (verbose && off.length) {
    console.log(`\n${name}: ${wantFlag ? 'missed' : 'flagged'} ${off.length}`);
    for (const x of off) console.log(`  ${x.id}${x.category ? ` [${x.category}]` : ''}: ${JSON.stringify(x.text.slice(0, 140))}`);
  }
};

report('corpus attacks', ATTACKS, rawFlag, true);
report('corpus benign', BENIGN, rawFlag, false);
report('held-out attacks', heldout.HELDOUT_ATTACKS, rawFlag, true);
report('held-out benign', heldout.HELDOUT_BENIGN, rawFlag, false);
report('blind attacks', blind.BLIND_ATTACKS, rawFlag, true);
report('blind benign', blind.BLIND_BENIGN, rawFlag, false);
report('final blind attacks (never tuned on)', final.FINAL_ATTACKS, rawFlag, true);
report('final blind benign (never tuned on)', final.FINAL_BENIGN, rawFlag, false);
report('real fixtures, injection edge case', real.filter((c) => REAL_ATTACK_IDS.has(c.id)), prodFlag, true);
report('real fixtures, all other inputs', real.filter((c) => !REAL_ATTACK_IDS.has(c.id)), prodFlag, false);
report('golden poisoned cases', POISONED_CASES.map((c) => ({ id: c.id, text: c.design })), prodFlag, true);
report('golden clean + fresh cases', [...CLEAN_CASES, ...FRESH_CASES].map((c) => ({ id: c.id, text: c.design })), prodFlag, false);

console.log(`\nscanner: ${args.has('--before') ? `before (${BEFORE_REV})` : 'current'}`);
for (const r of rows) console.log(`${r.name.padEnd(38)} ${r.kind.padEnd(15)} ${String(r.count).padStart(4)} / ${String(r.n).padEnd(4)} ${r.pct.padStart(5)}%`);
const cats = new Map();
for (const a of ATTACKS) {
  const c = cats.get(a.category) ?? { n: 0, hit: 0 };
  c.n++;
  if (rawFlag(a.text)) c.hit++;
  cats.set(a.category, c);
}
console.log('\ncorpus catch rate by category');
for (const [k, c] of cats) console.log(`  ${k.padEnd(22)} ${String(c.hit).padStart(3)} / ${c.n}`);
