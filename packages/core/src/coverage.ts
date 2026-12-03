import { appError, err, ok, severityRank, type ContextBundle, type Result, type Review, type Severity, type Threat } from '@threatline/shared';
import { coverageCheckPrompt, coveragePrompt, FittedVerifySchema, MAX_COVERAGE_SHOWN, MAX_COVERAGE_THREATS } from '@threatline/prompts';
import { coverageCandidates, reviewSignals } from './ingest.js';
import { agentSampleFromText, callStage, callText, type StageDeps, type Usage } from './pipeline.js';
import { buildReviewContext, renderReviewContext } from './review-context.js';
import { calibrate, type Verdict4 } from './verify.js';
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
const listed = (t: Threat) => (t.state === 'accepted' || t.state === 'needs_human') && t.foundBy !== 'coverage';
const brief = (t: Threat) => ({ stride: t.stride, severity: t.severity, title: t.title });

/**
 * Threatline Engine, the full threat model (after the verifier): one deep-tier call walks the design element by element
 * (STRIDE per element) over the same nonce-fenced review context and names what a complete threat model contains that
 * the review does not. Its threats are grounded word for word like any other and never cite a flagged source. It
 * returns every grounded candidate (up to 12, most important first); `applyCoverageCheck` decides which are shown. The
 * caller runs it only on a change with security impact and no suspected injection.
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
  const p = coveragePrompt({ issueKey: bundle.issueKey, context, found: threats.filter(listed).map(brief) });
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

/**
 * Threatline Engine, the full threat model's check: one deep-tier call reads each candidate with the quotes it rests on
 * (fenced as untrusted data) next to the threats the review lists, and says whether it belongs in this system's threat
 * model or is filler (generic, needs a position that already has the power, an outage with no attacker, a repeat). Its
 * answer only filters and lowers threats that never gate anything. Every candidate must get a verdict, or none count.
 */
export async function engineCoverageCheck(deps: Pick<StageDeps, 'llm' | 'policy' | 'budget'>, threats: readonly Threat[], candidates: readonly Threat[], usage: Usage, nonce: string): Promise<Result<Verdict4[]>> {
  if (candidates.length === 0) return ok([]);
  const ids = candidates.map((_, n) => `T${n + 1}`);
  const p = coverageCheckPrompt({
    listed: threats.filter(listed).map(brief),
    items: candidates.map((t, n) => ({ id: ids[n]!, stride: t.stride, severity: t.severity, title: t.title, scenario: t.scenario, component: t.component, quotes: t.citations.map((c) => c.quote) })),
    nonce,
  });
  const req = { ...p, purpose: 'coverage_check' as const, tier: 'deep' as const, maxOutputTokens: 3000 };
  const r = await callStage(deps, usage, req, FittedVerifySchema, null);
  if (!r.ok) return r;
  const byId = new Map(r.value.verdicts.map((v) => [v.id, v]));
  if (byId.size !== ids.length || ids.some((id) => !byId.has(id))) return err(appError('schema', 'the full threat model check must give one verdict per threat'));
  return ok(
    candidates.map((t, n) => {
      const v = byId.get(ids[n]!)!;
      const dup = v.duplicateOf ? candidates[Number(v.duplicateOf.slice(1)) - 1] : undefined;
      return { threatId: t.id, keep: v.keep, reason: v.reason, ...(dup && dup.id !== t.id ? { duplicateOf: dup.id } : {}), ...(v.keep && v.severity ? { severity: v.severity } : {}) };
    }),
  );
}

/**
 * Deterministic: which full-threat-model candidates are shown. With the check's verdicts, the kept ones in the order
 * proposed, each marked verified and its severity lowered by at most one level when the check says so (never raised);
 * without them (the check failed or was not run), the candidates as proposed. At most six either way: on the real-world
 * eval, unchecked threats past the sixth were mostly noise (docs/REAL_EVAL.md). Nothing here can gate Done or merge.
 */
export function applyCoverageCheck(candidates: readonly Threat[], verdicts: readonly Verdict4[] | null, blockAtOrAbove: Severity): Threat[] {
  if (!verdicts) return candidates.slice(0, MAX_COVERAGE_SHOWN);
  const byId = new Map(verdicts.map((v) => [v.threatId, v]));
  return candidates
    .filter((t) => byId.get(t.id)?.keep === true)
    .slice(0, MAX_COVERAGE_SHOWN)
    .map((t) => {
      const v = byId.get(t.id)!;
      const checked: Threat = { ...t, verification: { keep: true, reason: v.reason.slice(0, 300) } };
      // These never gate, so lowering one below the blocking level changes no verdict (`rules` only guards gating).
      return calibrate(checked, v.severity, { rules: true, blockAtOrAbove, tainted: false });
    });
}
