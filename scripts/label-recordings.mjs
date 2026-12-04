#!/usr/bin/env node
/**
 * Labels every committed eval recording (evals/results/**.json with `replies`) with the stage that made it and that
 * stage's prompt version, from git history; the replies are never changed. Run once (2026-12-03) to fix recordings
 * that carried another stage's version (verifier replies labelled with the agent prompt's) or a run label (`real-v1`).
 * A replay now fails when a recording's version is not the current one (evals/runner/versions.ts), so the label must
 * be right.
 *
 * How a version is found: the recording's replies are traced to the commit that first committed them (a copy under
 * another directory, such as verified-precal, keeps its origin). The stage's prompt in that commit is the version.
 * Where that commit also changed the stage's prompt, the recording could have been made either side of the change:
 * BOUNDARY settles the cases the history settles (commit message, content) and every other one is `unknown`, with a
 * note, so the replay reports it instead of passing it. Labels stamped from a stage's own constant when the recording
 * was saved (agent `v1.x.y`, `gaps-vN`, `judge-v1`, `match-v1`, `fix-v1.0.0`) are kept.
 *
 * Usage: node scripts/label-recordings.mjs [--dry-run]
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = 'evals/results';
const dry = process.argv.includes('--dry-run');
const git = (...args) => execFileSync('git', args, { encoding: 'utf8', maxBuffer: 1 << 30 });

/** The commit that introduced each prompt text, oldest first (git log -p packages/prompts/src, evals/runner/*.ts). */
const ERAS = {
  agent: [
    ['bab1925', 'v1.0.0'],
    ['7b3f55a', 'v1.1.0'],
    ['7f0e185', 'v1.2.0'],
    ['af8118e', 'v1.3.0'],
    ['6ac7d1a', 'v1.4.0'],
  ],
  // The verifier prompt had no version constant before c16badd: earlier texts are named by the commit that wrote them.
  verify: [
    ['f4d888d', 'verify@f4d888d'],
    ['3242820', 'verify@3242820'],
    ['f655835', 'verify@f655835'],
    ['85baa40', 'verify@85baa40'],
    ['192e50b', 'verify@192e50b'],
    ['7781222', 'verify@7781222'],
    ['c16badd', 'verify-v2'],
  ],
  gaps: [
    ['85baa40', 'gaps-v2'],
    ['051c577', 'gaps-v3'],
  ],
  coverage: [['dafd373', 'coverage-v1']],
  'coverage-check': [['61a0264', 'coverage-check-v2']],
};

/** Recordings first committed in the commit that changed their stage's prompt, where the history says which side. */
const BOUNDARY = {
  // "Measured (verifier re-run live, runs and gap check replayed)"; the replies give severities, which only verify-v2 asks for.
  'verify@c16badd': 'verify-v2',
  // "Baseline (before the rule check and the process rule)": the prompt before 192e50b.
  'verify@7781222': 'verify@85baa40',
  // The first and only committed version of each prompt: no earlier text existed to record with.
  'coverage@dafd373': 'coverage-v1',
  'coverage-check@61a0264': 'coverage-check-v2',
};

const KEEP = { agent: /^v\d+\.\d+\.\d+$/, gaps: /^gaps-v\d+$/, judge: /^judge-v\d+$/, match: /^match-v\d+$/, 'fix-check': /^fix-v\d+\.\d+\.\d+$/ };

function stageOf(dir) {
  const leaf = dir.split('/').pop();
  if (leaf === 'recorded-pipeline') return 'pipeline';
  if (leaf === 'recorded' || leaf.startsWith('recorded-v')) return 'agent';
  if (leaf.startsWith('gaps')) return 'gaps';
  if (leaf.startsWith('verified')) return 'verify';
  if (leaf === 'coverage') return 'coverage';
  if (leaf === 'coverage-check') return 'coverage-check';
  if (leaf === 'matched') return 'match';
  if (leaf === 'judged') return 'judge';
  if (leaf === 'fix-check') return 'fix-check';
  if (leaf === 'extract') return 'extract';
  return null;
}

const key = (rec) => createHash('sha256').update(JSON.stringify(rec.replies)).digest('hex');

// Every commit that touched the results, oldest first, and the first commit that held each set of replies.
const commits = git('rev-list', '--reverse', 'HEAD', '--', ROOT).trim().split('\n').map((h) => h.slice(0, 7));
const order = new Map(git('rev-list', '--reverse', 'HEAD').trim().split('\n').map((h, i) => [h.slice(0, 7), i]));
const origin = new Map();
const blobSeen = new Set();
for (const c of commits) {
  const rows = git('ls-tree', '-r', c, '--', ROOT)
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((l) => {
      const [meta, path] = l.split('\t');
      return { blob: meta.split(' ')[2], path };
    })
    .filter((r) => r.path.endsWith('.json') && stageOf(r.path.slice(0, r.path.lastIndexOf('/'))) && !blobSeen.has(r.blob));
  if (!rows.length) continue;
  const out = execFileSync('git', ['cat-file', '--batch'], { input: rows.map((r) => r.blob).join('\n') + '\n', maxBuffer: 1 << 30 });
  let at = 0;
  for (const r of rows) {
    const nl = out.indexOf(10, at);
    const size = Number(out.subarray(at, nl).toString().split(' ')[2]);
    const body = out.subarray(nl + 1, nl + 1 + size).toString('utf8');
    at = nl + 1 + size + 1;
    blobSeen.add(r.blob);
    let rec;
    try {
      rec = JSON.parse(body);
    } catch {
      continue;
    }
    if (!Array.isArray(rec?.replies)) continue;
    const id = `${stageOf(r.path.slice(0, r.path.lastIndexOf('/')))}|${key(rec)}`;
    if (!origin.has(id)) origin.set(id, c);
  }
}

function versionFor(stage, rec) {
  const was = rec.promptVersion;
  if (KEEP[stage]?.test(was)) return { version: was };
  if (stage === 'pipeline')
    return { version: 'unknown', note: 'path `pipeline` replies (extract, propose and verifier calls of the earlier design); those prompts had no version, and the label was the agent prompt version' };
  const from = origin.get(`${stage}|${key(rec)}`);
  if (!from) return { version: 'unknown', note: 'replies not found in git history' };
  const eras = ERAS[stage];
  if (!eras) return { version: 'unknown', note: `no prompt history for stage ${stage}` };
  const idx = order.get(from);
  const era = [...eras].reverse().find(([c]) => order.get(c) <= idx);
  if (!era) return { version: 'unknown', note: `first committed in ${from}, before any ${stage} prompt` };
  if (era[0] === from) {
    const settled = BOUNDARY[`${stage}@${from}`];
    return settled ? { version: settled } : { version: 'unknown', note: `first committed in ${from}, the commit that changed the ${stage} prompt: recorded before or after the change is not knowable` };
  }
  return { version: era[1] };
}

const walk = (d) => readdirSync(d).flatMap((e) => (statSync(join(d, e)).isDirectory() ? walk(join(d, e)) : [join(d, e)]));
const tally = new Map();
let changed = 0;
for (const file of walk(ROOT).filter((f) => f.endsWith('.json')).sort()) {
  const dir = file.slice(0, file.lastIndexOf('/'));
  const stage = stageOf(dir);
  if (!stage) continue;
  const text = readFileSync(file, 'utf8');
  const rec = JSON.parse(text);
  if (!Array.isArray(rec.replies)) continue;
  if (`${JSON.stringify(rec, null, 2)}\n` !== text) throw new Error(`${file}: not in saveRecording's format; refusing to rewrite it`);
  const { version, note } = rec.stage === stage && rec.promptVersion !== 'real-v1' ? { version: rec.promptVersion, note: rec.versionNote } : versionFor(stage, rec);
  const { caseId, replies, items, stage: _s, promptVersion: _p, versionNote: _n, ...rest } = rec;
  const next = { caseId, stage, promptVersion: version, ...(note ? { versionNote: note } : {}), ...rest, replies, ...(items ? { items } : {}) };
  const out = `${JSON.stringify(next, null, 2)}\n`;
  if (JSON.stringify(next.replies) !== JSON.stringify(rec.replies)) throw new Error(`${file}: replies would change`);
  const t = tally.get(dir) ?? {};
  t[version] = (t[version] ?? 0) + 1;
  tally.set(dir, t);
  if (out !== text) {
    changed++;
    if (!dry) writeFileSync(file, out);
  }
}
for (const [dir, t] of tally) console.log(`${dir}: ${Object.entries(t).map(([v, n]) => `${n} ${v}`).join(', ')}`);
console.log(`${dry ? 'would change' : 'changed'} ${changed} recordings`);
