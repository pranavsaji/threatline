import { appError, err, ok, severityRank, type ContextBundle, type Result, type Review, type Severity, type Threat } from '@threatline/shared';
import { coveragePrompt, MAX_COVERAGE_THREATS } from '@threatline/prompts';
import { coverageCandidates, reviewSignals } from './ingest.js';
import { agentSampleFromText, callText, type StageDeps, type Usage } from './pipeline.js';
import { buildReviewContext, renderReviewContext } from './review-context.js';
import type { Sample } from './ports.js';

/** The note on a threat the full threat model added (advisory kind `coverage`). */
export const COVERAGE_REASON = 'From the full threat model of the design: listed for completeness, it does not block Done or merge.';

/**
 * Whether a review earns a full threat model: the gap check found security impact and the review stands behind a threat
 * that blocks (accepted, not advisory, at or above the blocking level). On the real-world eval this kept it on every real
 * design and expert model and took it off 21 of the 22 harmless tickets it would otherwise have run on (docs/REAL_EVAL.md).
 */
export function wantsFullModel(threats: readonly Threat[], impact: { impact: string } | null, blockAtOrAbove: Severity): boolean {
  return impact?.impact === 'security' && threats.some((t) => t.state === 'accepted' && !t.advisory && t.foundBy !== 'coverage' && severityRank(t.severity) >= severityRank(blockAtOrAbove));
}

/** Threats a reader sees (what the coverage pass is told the review already lists). */
const listed = (t: Threat) => t.state === 'accepted' || t.state === 'needs_human';

/**
 * Threatline Engine, the full threat model (after the verifier): one deep-tier call walks the design element by element
 * (STRIDE per element) over the same nonce-fenced review context and names what a complete threat model contains that
 * the review does not. Its threats are grounded word for word like any other, never cite a flagged source, and are
 * stored accepted but advisory (kind `coverage`): they never gate Done or merge and open no requirement
 * (suppressions.ts `gateThreats`); a champion can make one blocking. The caller runs it only on a change with security
 * impact and no suspected injection.
 */
export async function engineCoverage(
  deps: Pick<StageDeps, 'llm' | 'policy' | 'budget'>,
  review: Review,
  bundle: ContextBundle,
  threats: readonly Threat[],
  samples: readonly Sample[],
  usage: Usage,
): Promise<Result<Threat[]>> {
  const context = renderReviewContext(buildReviewContext(bundle, { revision: review.revision }));
  const p = coveragePrompt({ issueKey: bundle.issueKey, context, found: threats.filter(listed).map((t) => ({ stride: t.stride, severity: t.severity, title: t.title })) });
  const req = { ...p, purpose: 'coverage' as const, tier: 'deep' as const, maxOutputTokens: 4000 + 900 * MAX_COVERAGE_THREATS };
  const r = await callText(deps, usage, req);
  if (!r.ok) return r;
  let sample = agentSampleFromText(r.value, bundle.issueKey);
  if ('failed' in sample) {
    const again = await callText(deps, usage, { ...req, user: `${req.user}\n\nYour previous answer was not a valid threat model JSON object (${sample.failed}). Return the element inventory, then only the corrected JSON object.` });
    if (!again.ok) return again;
    sample = agentSampleFromText(again.value, bundle.issueKey);
  }
  if ('failed' in sample) return err(appError('schema', `full threat model answer did not match the threat model format (${sample.failed})`));
  const llmFeatures = reviewSignals(bundle.facts, samples).llmFeatures;
  return ok(coverageCandidates({ review, bundle, threats, sample, llmFeatures }));
}
