import { ok, type ContextBundle, type Result, type Review } from '@threatline/shared';
import { SurfaceSchema, surfacePrompt, type SurfaceAnswer } from '@threatline/prompts';
import { callStage, type StageDeps, type Usage } from './pipeline.js';
import { buildReviewContext, renderReviewContext } from './review-context.js';

/**
 * The security surface check's judgement of the change (Threatline Engine, beside the gap check; docs/REAL_EVAL.md fix
 * 15). `none` only when two independent calls each listed no surface and said none; anything else is `security`.
 */
export interface SurfaceJudgement {
  surface: 'none' | 'security';
  /** The kinds of surface the first call that found one listed (empty when none). */
  kinds: string[];
  /** How many calls it took: 1 when the first found a surface, 2 otherwise. */
  calls: number;
}

/** An answer says "none" only when it lists no surface at all: a listed surface keeps the gate, whatever the verdict. */
const saysNone = (a: SurfaceAnswer): boolean => a.verdict === 'none' && a.surfaces.length === 0;

/**
 * Threatline Engine, the security surface check: one deep-tier call reads the same nonce-fenced review context the runs
 * read (never the threats) and says whether the change adds or alters a security surface. When it says none, a second,
 * independent call must agree: on the dev sets one call's "none" flipped on two of the 19 designs it said it for, and two
 * agreeing calls cost a second call only on the changes that might relax the gate. A failed or malformed answer is an
 * error, which never relaxes anything (the caller stores no judgement).
 */
export async function engineSurfaceCheck(deps: Pick<StageDeps, 'llm' | 'policy' | 'budget'>, review: Review, bundle: ContextBundle, usage: Usage): Promise<Result<SurfaceJudgement>> {
  const context = renderReviewContext(buildReviewContext(bundle, { revision: review.revision }));
  const req = { ...surfacePrompt({ context }), purpose: 'surface' as const, tier: 'deep' as const, maxOutputTokens: 2500 };
  const first = await callStage(deps, usage, req, SurfaceSchema, null);
  if (!first.ok) return first;
  if (!saysNone(first.value)) return ok({ surface: 'security', kinds: [...new Set(first.value.surfaces.map((s) => s.kind))].slice(0, 8), calls: 1 });
  const second = await callStage(deps, usage, req, SurfaceSchema, null);
  if (!second.ok) return second;
  if (!saysNone(second.value)) return ok({ surface: 'security', kinds: [...new Set(second.value.surfaces.map((s) => s.kind))].slice(0, 8), calls: 2 });
  return ok({ surface: 'none', kinds: [], calls: 2 });
}
