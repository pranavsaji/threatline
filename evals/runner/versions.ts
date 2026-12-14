import * as prompts from '@threatline/prompts';
import { JUDGE_VERSION } from './judge.js';
import { MATCH_VERSION } from './match.js';

/**
 * Which call made a recording. Each has its own prompt and so its own version: a recording replays only against the
 * prompt that produced it, so editing a prompt (and bumping its version) fails every gate that replays that stage
 * until it is re-recorded.
 */
export const STAGES = ['agent', 'extract', 'gaps', 'verify', 'coverage', 'coverage-check', 'surface', 'lens', 'fix-check', 'match', 'judge', 'pipeline'] as const;
export type Stage = (typeof STAGES)[number];

/** A recording whose prompt version history cannot tell (scripts/label-recordings.mjs); it never replays as current. */
export const UNKNOWN_VERSION = 'unknown';

/** The stage's prompt version today. Read on every call, never cached, so a bumped constant takes effect at once. */
export function currentVersion(stage: Stage): string {
  switch (stage) {
    case 'agent':
      return prompts.PROMPT_VERSION;
    case 'extract':
      return prompts.EXTRACT_PROMPT_VERSION;
    case 'gaps':
      return prompts.GAP_PROMPT_VERSION;
    case 'verify':
      return prompts.VERIFY_PROMPT_VERSION;
    case 'coverage':
      return prompts.COVERAGE_PROMPT_VERSION;
    case 'coverage-check':
      return prompts.COVERAGE_CHECK_PROMPT_VERSION;
    case 'surface':
      return prompts.SURFACE_PROMPT_VERSION;
    case 'lens':
      return prompts.LENS_PROMPT_VERSION;
    case 'fix-check':
      return prompts.FIX_CHECK_PROMPT_VERSION;
    case 'match':
      return MATCH_VERSION;
    case 'judge':
      return JUDGE_VERSION;
    case 'pipeline':
      // One recording holds every call of the earlier extract→propose design, so it carries all three versions.
      return `${prompts.EXTRACT_PROMPT_VERSION}+${prompts.PROPOSE_PROMPT_VERSION}+${prompts.VERIFY_PROMPT_VERSION}`;
  }
}

export interface Versioned {
  caseId: string;
  stage?: Stage;
  promptVersion: string;
  versionNote?: string;
}

/**
 * Why a recording may not be replayed as `stage` today, or null when it may. `pin` names the version a gate
 * deliberately replays instead of the current one (a frozen set that tests code, not the prompt); the recording must
 * still match it exactly.
 */
export function staleness(rec: Versioned, stage: Stage, pin?: string): string | null {
  const want = pin ?? currentVersion(stage);
  const what = pin ? `pinned ${want}` : `current ${want}`;
  if (rec.stage !== undefined && rec.stage !== stage) return `${rec.caseId}: a ${rec.stage} recording replayed as stage ${stage}`;
  if (rec.promptVersion === UNKNOWN_VERSION) return `${rec.caseId}, stage ${stage}: recorded with an unknown prompt version (${rec.versionNote ?? 'no note'}); ${what}`;
  if (rec.promptVersion !== want) return `${rec.caseId}, stage ${stage}: recorded with ${rec.promptVersion}, ${what}`;
  return null;
}

export class StaleRecordingError extends Error {
  constructor(why: string) {
    super(`stale recording: ${why}. Re-record this stage (or pin the gate to the recorded version).`);
    this.name = 'StaleRecordingError';
  }
}

/** Throws when the recording may not be replayed as `stage`. */
export function assertCurrent(rec: Versioned, stage: Stage, pin?: string): void {
  const why = staleness(rec, stage, pin);
  if (why) throw new StaleRecordingError(why);
}
