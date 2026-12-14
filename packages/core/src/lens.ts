import type { ContextBundle, Review, Threat } from '@threatline/shared';
import { LENS_NAMES, lensPrompt, MAX_LENS_THREATS, type LensName } from '@threatline/prompts';
import { lensCandidates, reviewSignals } from './ingest.js';
import { agentSampleFromText, callText, type StageDeps, type Usage } from './pipeline.js';
import { buildReviewContext, renderReviewContext } from './review-context.js';
import type { Sample } from './ports.js';

/** Threats a reviewer sees on the review (what each lens is told the review already lists). */
const shown = (t: Threat) => t.state === 'accepted' || t.state === 'needs_human';

/** The three reads' answers, in LENS_NAMES order: null where the read failed. */
export type LensAnswers = ReadonlyArray<Sample | null>;

/**
 * Threatline Engine, the attacker-lens reads (beside the gap check; docs/REAL_EVAL.md fix 16): three deep-tier calls read
 * the same nonce-fenced review context the runs read and the threats the review lists, each from one adversary's angle
 * (the participants, the observer, the edges), and name what the list misses. A failed read (a call error, or an answer
 * that is still not a threat model after one repair) is null: it only means fewer candidates, so the stage never fails.
 * `lensCandidatesOf` turns the answers into hidden candidates. The caller skips it under suspected injection.
 * `sequential` (the offline eval) makes the calls one after another, so a recording replays each answer to its own lens.
 */
export async function engineLensReads(
  deps: Pick<StageDeps, 'llm' | 'policy' | 'budget'>,
  review: Review,
  bundle: ContextBundle,
  threats: readonly Threat[],
  usage: Usage,
  opts: { sequential?: boolean } = {},
): Promise<LensAnswers> {
  const context = renderReviewContext(buildReviewContext(bundle, { revision: review.revision }));
  const found = threats.filter(shown).map((t) => ({ stride: t.stride, severity: t.severity, title: t.title }));
  const read = async (lens: LensName): Promise<Sample | null> => {
    const req = { ...lensPrompt({ issueKey: bundle.issueKey, context, found, lens }), purpose: 'lens' as const, tier: 'deep' as const, maxOutputTokens: 2000 + 1500 * MAX_LENS_THREATS };
    const r = await callText(deps, usage, req);
    if (!r.ok) return null;
    const sample = agentSampleFromText(r.value, bundle.issueKey);
    if (!('failed' in sample)) return sample;
    const again = await callText(deps, usage, { ...req, user: `${req.user}\n\nYour previous answer was not a valid threat model JSON object (${sample.failed}). Return only the corrected JSON object.` });
    if (!again.ok) return null;
    const second = agentSampleFromText(again.value, bundle.issueKey);
    return 'failed' in second ? null : second;
  };
  if (!opts.sequential) return Promise.all(LENS_NAMES.map(read));
  const out: Array<Sample | null> = [];
  for (const lens of LENS_NAMES) out.push(await read(lens));
  return out;
}

/**
 * The lens reads' answers as candidate threats, exactly like the gap check's: hidden until the verifier keeps one, and a
 * kept one below Critical is listed for information (impact.ts, kind `lens`), so the reads raise what the review finds
 * without adding to what gates Done. `taken` are the candidates already made (gap check, single runs), so a lead is
 * never listed twice; each lens is also checked against the lenses before it.
 */
export function lensCandidatesOf(answers: LensAnswers, i: { review: Review; bundle: ContextBundle; threats: readonly Threat[]; samples: readonly Sample[]; taken?: readonly Threat[] }): { candidates: Threat[]; failed: LensName[] } {
  const llmFeatures = reviewSignals(i.bundle.facts, i.samples).llmFeatures;
  const candidates: Threat[] = [];
  const failed: LensName[] = [];
  answers.forEach((sample, n) => {
    const lens = LENS_NAMES[n];
    if (!lens) return;
    if (!sample) return void failed.push(lens);
    candidates.push(...lensCandidates({ review: i.review, bundle: i.bundle, threats: [...i.threats, ...(i.taken ?? []), ...candidates], sample, llmFeatures, lens }));
  });
  return { candidates, failed };
}
