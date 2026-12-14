import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { loadRecording, replayFrom, type Recording } from './recorded.js';
import { REAL_SETS } from './real.js';
import type { EvalOptions } from './run.js';
import { staleness, type Stage } from './versions.js';

/** The committed recordings and reports (evals/results). */
export const RESULTS = join(import.meta.dirname, '..', 'results');

/** The production configuration's golden-set recordings (Opus 5, agent prompt v1.4.0, gap check, verifier, judge). */
export const PRODUCTION_SET = join(RESULTS, 'opus-5-v1.5');

/**
 * Frozen sets the older gates replay: Sonnet 4.5 runs of agent prompt v1.3.0 (`recorded/`, the F1 baseline since
 * 2026-11-20) and a verifier recorded on them (`verified-engine/`). They gate today's code (parsing, grounding, voting,
 * scoring) on fixed outputs, not today's prompts, so they are pinned to the version they were recorded with, and a
 * recording of any other version fails them too. The production gates replay today's prompts and fail on any change.
 */
export const FROZEN = {
  agent: { dir: join(RESULTS, 'recorded'), stage: 'agent', pin: 'v1.3.0' },
  judge: { dir: join(RESULTS, 'judged'), stage: 'judge' },
  verify: { dir: join(RESULTS, 'verified-engine'), stage: 'verify', pin: 'verify@7781222' },
} as const satisfies Record<string, GatedDir>;

/** What the production gates replay (gate.test.ts): every stage checked against today's prompt version. */
export function productionReplay(root = PRODUCTION_SET): Pick<EvalOptions, 'llmFor' | 'gaps' | 'surface' | 'verify' | 'judge'> {
  return {
    llmFor: replayFrom(join(root, 'recorded'), 'agent'),
    gaps: { llmFor: replayFrom(join(root, 'gaps'), 'gaps') },
    // The security surface check (core/surface.ts), where recorded: a case with no recording runs without it.
    surface: { llmFor: replayFrom(join(root, 'surface'), 'surface') },
    verify: { llmFor: replayFrom(join(root, 'verified'), 'verify') },
    judge: { llmFor: replayFrom(join(root, 'judged'), 'judge'), recordingFor: (id) => loadRecording(join(root, 'judged'), id) },
  };
}

export interface GatedDir {
  dir: string;
  stage: Stage;
  /** A frozen set's recorded version (see FROZEN); absent: the stage's current version. */
  pin?: string;
}

/**
 * Every recording directory a CI gate replays: the golden-set gates, the fix-check gate, and the real-world sets the
 * headline figures are replayed from (headline.test.ts). versions.test.ts checks each one against today's prompts.
 */
export function gatedDirs(): GatedDir[] {
  const real = REAL_SETS.flatMap((set) =>
    (
      [
        ['recorded', 'agent'],
        ['gaps', 'gaps'],
        ['verified', 'verify'],
        ['coverage', 'coverage'],
        ['coverage-check', 'coverage-check'],
        ['extract', 'extract'],
        ['surface', 'surface'],
        ['lens', 'lens'],
        ['matched', 'match'],
      ] as const
    ).map(([leaf, stage]) => ({ dir: join(RESULTS, 'real', set, leaf), stage })),
  );
  const production = (
    [
      ['recorded', 'agent'],
      ['gaps', 'gaps'],
      ['surface', 'surface'],
      ['verified', 'verify'],
      ['judged', 'judge'],
    ] as const
  ).map(([leaf, stage]) => ({ dir: join(PRODUCTION_SET, leaf), stage }));
  return [...production, ...Object.values(FROZEN), { dir: join(RESULTS, 'fix-check'), stage: 'fix-check' as const }, ...real].filter((d) => existsSync(d.dir));
}

/**
 * Every recording in a gated directory that may not be replayed today (wrong stage, another prompt version than the
 * stage's current or pinned one, or an unknown version), as "<dir>/<case>, stage <s>: recorded with <x>, current <y>".
 */
export function staleRecordings(dirs: GatedDir[] = gatedDirs()): string[] {
  const out: string[] = [];
  for (const d of dirs) {
    for (const f of readdirSync(d.dir).filter((x) => x.endsWith('.json')).sort()) {
      const rec = JSON.parse(readFileSync(join(d.dir, f), 'utf8')) as Recording;
      if (!Array.isArray(rec.replies)) continue;
      const why = staleness(rec, d.stage, d.pin);
      if (why) out.push(`${relative(RESULTS, d.dir)}/${why}`);
    }
  }
  return out;
}
