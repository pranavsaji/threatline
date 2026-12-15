import { applyChangeImpact, applyCoverageCheck, applyVerification, engineAgentRun, engineCoverage, engineCoverageCheck, wantsFullModel, engineExtract, engineGapCheck, engineHouseRules, engineLensReads, engineSurfaceCheck, engineVerify, lensCandidatesOf, requirementsFor, type ChangeImpact, type SurfaceJudgement, type Extracted, type Sample, type Usage, policyForProjects, projectOfIssueKey } from '@threatline/core';
import { appError, err, ok, ThreatSchema, type ContextBundle, type Result, type Review, type SitePolicy, type Threat } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';
import { log } from '../adapters/log.js';
import type { ReviewJob } from '../jobs/types.js';
import { monthOf } from './budget.js';
import { refreshVerdict } from './verdict-service.js';
import { storeSample } from './samples.js';
import { isLicensed, licenseRefusal } from './license.js';
import { opsAlert } from './ops-alert.js';
import { isTransientCode } from '../consumers/retry.js';
import { commentOnSettle } from './verdict-comment.js';
import { HOUSE_RULES_STAGE, readHouseRules } from './house-rules.js';

type EngineJob = Extract<ReviewJob, { kind: 'engine' }>;
const voidOk = (): Result<void> => ok(undefined);

/** The stored facts as the bundle the stages read (components come from Jira, never from the model). */
async function bundleOf(deps: CoreDeps, review: Review): Promise<Result<ContextBundle>> {
  const [facts, issue] = await Promise.all([deps.reviews.facts(review.id), deps.jira.issue(review.issueId)]);
  if (!facts.ok) return facts;
  return ok({
    issueId: review.issueId, issueKey: review.issueKey, facts: facts.value, partial: review.partial, partialReasons: [], contextHash: review.contextHash,
    gatheredAt: review.createdAt, components: issue.ok ? issue.value.components : [],
  });
}

/** Records what one stage's calls used: models on the review (tokens are settled per call), tokens in the month's usage. */
async function record(deps: CoreDeps, review: Review, before: { tokensIn: number; tokensOut: number }, usage: Usage): Promise<void> {
  const tokensIn = usage.tokensIn - before.tokensIn;
  const tokensOut = usage.tokensOut - before.tokensOut;
  if (tokensIn <= 0 && tokensOut <= 0 && usage.modelIds.size === 0) return;
  const a = await deps.reviews.addUsage(review.id, { tokensIn: 0, tokensOut: 0, modelIds: [...usage.modelIds] });
  if (!a.ok) log('engine.usage_failed', { reviewId: review.id, code: a.error.code });
  const m = await deps.usage.add(monthOf(deps.clock.now()), { tokensIn, tokensOut, reviews: 0 });
  if (!m.ok) log('engine.usage_failed', { reviewId: review.id, code: m.error.code });
}

const trace = (deps: CoreDeps, reviewId: string, stage: string, status: 'done' | 'failed', error?: string) =>
  deps.reviews.saveStage(reviewId, `engine_${stage}`, status, undefined, error, deps.clock.now().toISOString()).catch(() => null);

/**
 * A stage refused a model call because the review's token budget (Budgets → tokens per review, capped by the developer's
 * THREATLINE_MAX_TOKENS_*_PER_REVIEW) would be exceeded. Logged every time; the ops work item hears once a day.
 */
async function tokenBudgetReached(deps: CoreDeps, review: Review, stage: string, cap: { tokensIn: number; tokensOut: number }): Promise<void> {
  log('engine.token_budget_reached', { reviewId: review.id, stage, capIn: cap.tokensIn, capOut: cap.tokensOut });
  await opsAlert(
    deps,
    `alert:token-cap:${deps.clock.now().toISOString().slice(0, 10)}`,
    `Threatline: the ${stage} step of ${review.issueKey}'s security review was not run because the review reached its token budget (${cap.tokensIn} input / ${cap.tokensOut} output tokens per review). Its other runs still count; a review short of runs fails closed and blocks until it is re-run. Raise the per-review token caps on the Threatline admin page (Budgets), then re-run it from the work item's panel.`,
  ).catch(() => false);
}

/**
 * Threatline Engine, one stage per queue job: a quarantined injection check, then N independent runs in parallel on the deep tier, each the Threatline agent
 * prompt over the nonce-fenced review context (each becomes a run exactly like a Rovo agent run, so consensus, quote
 * checks, injection flags and the rule-based floor apply unchanged) → assembly → the adversarial verifier. Model errors become failed runs: the review
 * then fails closed, as AI errors count as missing.
 */
/**
 * The policy a review is judged by (docs/ROLES.md): its work item's project's own blocking level. The gate reads the
 * live project; a review only knows the key saved when it began, and the item may have moved since. So: the live
 * project, or the stricter of the two when they differ, and when the lookup fails the stricter of the saved project's
 * level and the site's. Never looser than what the gate enforces.
 */
async function reviewPolicy(deps: Pick<CoreDeps, 'jira'>, policy: SitePolicy, review: Pick<Review, 'issueId' | 'issueKey'>): Promise<SitePolicy> {
  const saved = projectOfIssueKey(review.issueKey);
  const issue = await deps.jira.issue(review.issueId);
  const live = issue.ok && issue.value ? issue.value.project.key : undefined;
  return policyForProjects(policy, live ? [live, saved] : [saved, undefined]);
}

export async function engineJob(deps: CoreDeps, job: EngineJob, retriesLeft = 0): Promise<Result<void>> {
  const got = await deps.reviews.get(job.reviewId);
  if (!got.ok) return got;
  const review = got.value;
  if (!review) return err(appError('not_found', `review ${job.reviewId}`));
  // Paid via Atlassian: an inactive license makes no model call (docs/LICENSING.md). A review left waiting is timed out
  // by the sweeper, like any review whose runs never arrive.
  if (!isLicensed(await deps.license.state())) {
    licenseRefusal('consumer.engine', { reviewId: review.id, stage: job.stage });
    await trace(deps, review.id, job.stage, 'failed', 'license_inactive');
    return voidOk();
  }
  // A job of a superseded revision does nothing (it would re-point or remove the newer revision's requirement rows).
  const current = await deps.reviews.latest(review.issueId);
  if (!current.ok) return current;
  if (current.value && current.value.id !== review.id) {
    log('engine.superseded', { reviewId: review.id, stage: job.stage });
    return voidOk();
  }
  const policy = await deps.config.site();
  if (!policy.ok) return policy;
  const usage: Usage = { tokensIn: review.tokensIn, tokensOut: review.tokensOut, modelIds: new Set() };
  const before = { tokensIn: usage.tokensIn, tokensOut: usage.tokensOut };
  const cap = { tokensIn: policy.value.budget.tokensInPerReview, tokensOut: policy.value.budget.tokensOutPerReview };
  // Security: each call reserves its tokens atomically on the review row, so parallel stages cannot overshoot the cap.
  const budget = {
    reserve: async (tokensIn: number, tokensOut: number) => {
      const r = await deps.reviews.reserveUsage(review.id, { tokensIn, tokensOut }, cap);
      return r.ok && r.value;
    },
    settle: async (reserved: { tokensIn: number; tokensOut: number }, actual: { tokensIn: number; tokensOut: number }) => {
      const r = await deps.reviews.addUsage(review.id, { tokensIn: actual.tokensIn - reserved.tokensIn, tokensOut: actual.tokensOut - reserved.tokensOut, modelIds: [] });
      if (!r.ok) log('engine.usage_failed', { reviewId: review.id, code: r.error.code });
    },
  };
  // The project's own blocking level, when the site sets one: the verifier and the full model calibrate against it.
  const stageDeps = { llm: deps.llm, reviews: deps.reviews, policy: await reviewPolicy(deps, policy.value, review), budget };

  if (job.stage === 'verify') return verify(deps, review, stageDeps, usage, before, cap);
  if (job.stage === 'coverage') return coverage(deps, review, stageDeps, usage, before, cap);
  if (job.stage === 'coverage_check') return coverageCheck(deps, review, stageDeps, usage, before, cap);
  // A stale job (the review settled or timed out meanwhile) does nothing.
  if (review.status !== 'awaiting_agent') return voidOk();
  const bundle = await bundleOf(deps, review);
  if (!bundle.ok) return bundle;

  // Stage 1, the quarantined injection check: the only call that reads raw untrusted text, on the balanced tier. Its
  // model-based flag joins the scanner's (assembly and the verifier read it); then the independent runs start.
  if (job.stage === 'extract') {
    const x = await engineExtract(stageDeps, review, bundle.value, usage);
    await record(deps, review, before, usage);
    // A rate limit or brief Forge LLM outage: the queue runs this job again later (no runs are queued yet, and the
    // check's recorded failure is replaced when it runs again).
    if (!x.ok && isTransientCode(x.error.code) && retriesLeft > 0) {
      log('engine.retry_later', { reviewId: review.id, stage: 'extract', code: x.error.code, retriesLeft });
      return x;
    }
    if (!x.ok && x.error.code === 'budget') await tokenBudgetReached(deps, review, 'injection check', cap);
    await trace(deps, review.id, 'injection_check', x.ok ? 'done' : 'failed', x.ok ? (x.value.sketch.injectionSuspected ? 'injection suspected' : undefined) : x.error.code);
    if (!x.ok) log('engine.extract_failed', { reviewId: review.id, code: x.error.code });
    return deps.queue.push(Array.from({ length: review.samplesExpected }, (_, n) => ({ kind: 'engine' as const, reviewId: review.id, stage: 'propose' as const, n })));
  }

  // Run n is stored as sample n + 1 (insert-only), and marked done only after that: a redelivered job (a failed save, or
  // a failed push of the assembly) never calls the model again, never stores a second sample, and still queues assembly.
  const n = job.n ?? 0;
  const slot = n + 1;
  if (slot > review.samplesExpected) return voidOk();
  const marker = await deps.reviews.stage(review.id, `run:${n}`);
  if (!marker.ok) return marker;
  if (marker.value?.status !== 'done' && marker.value?.status !== 'failed') {
    // A delivery that got the model's answer but failed to store it resumes from the checkpoint, without paying again.
    let sample = marker.value?.status === 'running' ? (marker.value.checkpoint as { sample?: Sample } | undefined)?.sample : undefined;
    if (!sample) {
      const r = await engineAgentRun(stageDeps, review, bundle.value, usage);
      await record(deps, review, before, usage);
      // A rate limit or brief Forge LLM outage (after the adapter's own retries): rather than a failed run now, the
      // queue runs this job again later. Nothing is stored before, so the retry starts clean; the last try stores it.
      const transient = r.ok && 'failed' in r.value && isTransientCode(r.value.failed) ? r.value.failed : undefined;
      if (transient && retriesLeft > 0) {
        log('engine.retry_later', { reviewId: review.id, stage: 'propose', n, code: transient, retriesLeft });
        return err(appError(transient === 'timeout' ? 'timeout' : 'upstream', `run ${n}: Forge LLMs ${transient}`));
      }
      if (!r.ok && r.error.code === 'budget') await tokenBudgetReached(deps, review, `run ${slot}`, cap);
      sample = r.ok ? r.value : { failed: r.error.code };
      const c = await deps.reviews.saveStage(review.id, `run:${n}`, 'running', { sample });
      if (!c.ok) log('engine.checkpoint_failed', { reviewId: review.id, n, code: c.error.code });
    }
    const s = await deps.reviews.saveSample(review.id, slot, sample);
    if (!s.ok) {
      if (s.error.code !== 'conflict') return s;
      // The slot is taken: by this run from an earlier delivery (done), or by a run stored in arrival order (a review
      // started before runs had fixed slots, or an agent submission). Then this run goes into the next free slot rather
      // than being dropped, so the review still gets every run it is waiting for.
      const stored = await deps.reviews.samples(review.id);
      if (!stored.ok) return stored;
      if (JSON.stringify(stored.value[slot - 1]) !== JSON.stringify(sample)) {
        const next = await storeSample(deps, review, sample);
        if (!next.ok && next.error.message !== 'complete') return next;
      }
    }
    const failed = 'failed' in sample ? sample.failed : undefined;
    const m = await deps.reviews.saveStage(review.id, `run:${n}`, failed ? 'failed' : 'done', undefined, failed);
    if (!m.ok) return m;
    await trace(deps, review.id, `run_${slot}`, failed ? 'failed' : 'done', failed);
    log('engine.run', { reviewId: review.id, n, valid: !failed, ...(failed ? { code: failed } : {}) });
  }
  return deps.queue.push([{ kind: 'assemble', reviewId: review.id }]);
}

/** Is this review one Threatline Engine ran (its marker stage, or an extract checkpoint from before runs replaced it)? */
export async function isEngineReview(deps: Pick<CoreDeps, 'reviews'>, reviewId: string): Promise<boolean> {
  const [m, x] = await Promise.all([deps.reviews.stage(reviewId, 'engine'), deps.reviews.stage(reviewId, 'extract')]);
  return (m.ok && !!m.value) || (x.ok && !!x.value);
}

type Verdicts = Array<{ threatId: string; keep: boolean; reason: string }>;

/**
 * `rules`: whether the verifier also decides uncovered rule-based threats (core/verify.ts `isRuleCandidate`), only when
 * every expected run answered with a valid threat model. `quorum`: whether a majority did, which lists rule-based
 * threats none of them raised for information (core/impact.ts). With fewer runs, like suspected injection (the verifier
 * does not run at all then), the rule-based floor stands as it is.
 */
async function runsComplete(deps: CoreDeps, review: Review): Promise<{ rules: boolean; quorum: boolean }> {
  const s = await deps.reviews.samples(review.id);
  if (!s.ok) return { rules: false, quorum: false };
  const valid = s.value.filter((x) => !('failed' in x)).length;
  // `quorum` (core/impact.ts): a majority of the expected runs answered, so a keyword rule none of them raised is
  // listed for information rather than gating.
  return { rules: s.value.length >= review.samplesExpected && valid === s.value.length, quorum: valid * 2 > review.samplesExpected };
}

/** How long after a review settles the panel keeps waiting for the verifier (a lost job must not poll for ever). */
export const VERIFY_WAIT_MS = 10 * 60_000;

/**
 * Whether Threatline Engine's verifier is still to run on this ready review: the panel keeps polling meanwhile, so
 * the threats it shows are the verified ones without a refresh. Only for an engine review, and only for
 * VERIFY_WAIT_MS after the review settled.
 */
export async function verificationPending(deps: Pick<CoreDeps, 'reviews' | 'clock'>, review: Review): Promise<boolean> {
  if (review.status !== 'ready') return false;
  if (deps.clock.now().getTime() - new Date(review.updatedAt).getTime() > VERIFY_WAIT_MS) return false;
  const [v, engine] = await Promise.all([deps.reviews.stage(review.id, 'verify'), isEngineReview(deps, review.id)]);
  if (!engine || !v.ok) return false;
  return v.value?.status !== 'done' && v.value?.status !== 'failed';
}

/** The gap check's stored judgement of the change's security impact (gaps stage checkpoint), or null. */
async function changeImpactOf(deps: CoreDeps, review: Review): Promise<ChangeImpact | null> {
  return (await judgementsOf(deps, review)).impact;
}

/**
 * Both judgements of the change stored with the gap check (gaps stage checkpoint): its security impact line, and the
 * security surface check that runs beside it (core/surface.ts). Either is null when missing, which never relaxes.
 */
async function judgementsOf(deps: CoreDeps, review: Review): Promise<{ impact: ChangeImpact | null; surface: SurfaceJudgement | null }> {
  const g = await deps.reviews.stage(review.id, 'gaps');
  const c = g.ok && g.value?.status === 'done' ? (g.value.checkpoint as { impact?: ChangeImpact | null; surface?: SurfaceJudgement | null } | undefined) : undefined;
  return { impact: c?.impact ?? null, surface: c?.surface ?? null };
}

/** After a re-assembly, the stored verifier verdicts are applied again so a late run cannot undo them. */
export async function reapplyVerification(deps: CoreDeps, review: Review): Promise<Result<void>> {
  const s = await deps.reviews.stage(review.id, 'verify');
  const saved = s.ok && s.value?.status === 'done' ? (s.value.checkpoint as { verdicts?: Verdicts; rules?: boolean; quorum?: boolean } | undefined) : undefined;
  if (!saved?.verdicts?.length) return voidOk();
  const rules = saved.rules === true;
  return applyAndStore(deps, review, saved.verdicts, { rules, quorum: saved.quorum ?? rules });
}

/**
 * The threats of this review a person has triaged (accepted, dismissed, edited, merged from or into, split): every
 * triage decision is ledgered (`threat.triaged`) before it is saved. The verifier's verdicts never touch them.
 */
async function triagedThreatIds(deps: CoreDeps, review: Review): Promise<Result<Set<string>>> {
  const rows = await deps.ledger.forIssues(['threat.triaged'], [review.issueId]);
  if (!rows.ok) return rows;
  const ids = new Set<string>();
  for (const r of rows.value) {
    if (r.payload.reviewId !== review.id) continue;
    if (typeof r.payload.threatId === 'string') ids.add(r.payload.threatId);
    if (typeof r.payload.intoThreatId === 'string') ids.add(r.payload.intoThreatId);
  }
  return ok(ids);
}

async function applyAndStore(deps: CoreDeps, review: Review, verdicts: Verdicts, runs: { rules: boolean; quorum: boolean }): Promise<Result<void>> {
  const { rules, quorum } = runs;
  // Read after the model call: a champion may have triaged threats while the verifier ran (the review is already
  // ready, so the panel allows it). Their decisions stand; only the untouched threats take the verifier's verdicts.
  const [threats, facts, triaged] = await Promise.all([deps.reviews.threats(review.id), deps.reviews.facts(review.id), triagedThreatIds(deps, review)]);
  if (!threats.ok) return threats;
  if (!facts.ok) return facts;
  if (!triaged.ok) return triaged;
  const tainted = new Set(facts.value.filter((f) => f.injectionSuspected).map((f) => f.id));
  const policy = await deps.config.site();
  const blockAtOrAbove = policy.ok ? (await reviewPolicy(deps, policy.value, review)).blockAtOrAbove : 'Low';
  const untouched = verdicts.filter((v) => !triaged.value.has(v.threatId));
  if (untouched.length < verdicts.length) log('engine.verify_skipped_triaged', { reviewId: review.id, skipped: verdicts.length - untouched.length });
  // The gap check's judgement of the change (core/impact.ts): on a change with no security impact, the threats stay
  // listed as advisory and gate nothing, except a Critical the verifier kept. Champion decisions are never touched.
  // So are those of a change the security surface check found touches no security surface (core/surface.ts), which
  // also lists none of the attacker-lens threats (core/verify.ts).
  const { impact, surface } = await judgementsOf(deps, review);
  const verified = applyVerification(threats.value, untouched, { injectionSuspected: false, taintedFacts: tainted, blockAtOrAbove, rules, quorum, surface });
  // Keyword-rule threats no answering run raised are listed for information the same way (kind `rules`).
  const relaxed = applyChangeImpact(verified.threats, impact, { rules, quorum, injectionSuspected: false, triaged: triaged.value, taintedFacts: tainted, blockAtOrAbove, surface });
  const changedIds = new Set([...verified.changed, ...relaxed.changed].map((t) => t.id));
  const applied = { changed: relaxed.threats.filter((t) => changedIds.has(t.id)) };
  for (const t of applied.changed) {
    // dismissReason and advisory are always written, so a gap-check candidate the verifier kept loses its `unconfirmed`
    // reason, and a cleared advisory mark is removed.
    const u = await deps.reviews.updateThreat(t.id, {
      state: t.state,
      verification: t.verification,
      coveredBy: t.coveredBy,
      dismissReason: t.dismissReason,
      advisory: t.advisory,
      // Severity calibration (core/verify.ts `calibrate`): lowered by the verifier, or set back.
      severity: t.severity,
      likelihood: t.likelihood,
      impact: t.impact,
      calibration: t.calibration,
    });
    if (!u.ok) return u;
  }
  // Requirements follow: an untouched row of a dropped threat goes; a threat that is active again gets its row.
  const rows = await deps.requirements.forIssue(review.issueId);
  if (!rows.ok) return rows;
  for (const t of applied.changed) {
    const row = rows.value.find((r) => r.threatId === t.id);
    if ((t.state === 'dismissed' || t.state === 'covered' || t.advisory) && row && row.status === 'Open' && !row.subtaskKey && !row.evidence) {
      const d = await deps.requirements.remove(row.id);
      if (!d.ok) return d;
    }
    // A calibrated threat's open requirement takes its new severity, so the gate counts what the threat now is.
    if (row && row.status === 'Open' && row.severity !== t.severity && (t.state === 'accepted' || t.state === 'needs_human')) {
      const u = await deps.requirements.upsert({ ...row, severity: t.severity });
      if (!u.ok) return u;
    }
    if ((t.state === 'accepted' || t.state === 'needs_human') && !t.advisory && !row) {
      const fresh = requirementsFor([t], { issueId: review.issueId, issueKey: review.issueKey })[0];
      if (fresh) {
        const u = await deps.requirements.upsert({ ...fresh, createdAt: deps.clock.now().toISOString() });
        if (!u.ok) return u;
      }
    }
  }
  return voidOk();
}

type Cap = { tokensIn: number; tokensOut: number };

async function verify(deps: CoreDeps, review: Review, stageDeps: Parameters<typeof engineVerify>[0], usage: Usage, before: { tokensIn: number; tokensOut: number }, cap: Cap): Promise<Result<void>> {
  const done = await deps.reviews.stage(review.id, 'verify');
  if (done.ok && done.value?.status === 'done') return voidOk();
  if (review.status !== 'ready') return voidOk();
  const [threats, facts, extract] = await Promise.all([deps.reviews.threats(review.id), deps.reviews.facts(review.id), deps.reviews.stage(review.id, 'extract')]);
  if (!threats.ok) return threats;
  if (!facts.ok) return facts;
  // Fail safe: without a completed injection check (or when it or the scanner flagged anything) the verifier never runs.
  const checked = extract.ok && extract.value?.status === 'done';
  const sketchFlag = checked && (extract.value?.checkpoint as Extracted | undefined)?.sketch.injectionSuspected === true;
  if (!checked || sketchFlag || facts.value.some((f) => f.injectionSuspected)) {
    await deps.reviews.saveStage(review.id, 'verify', 'done', { skipped: 'injection' });
    await trace(deps, review.id, 'verify', 'done', checked ? 'skipped: injection suspected' : 'skipped: injection check did not complete');
    await commentOnSettle(deps, review.id);
    return voidOk();
  }
  // The gap check runs once, in its own job, before the verifier (which then runs in the next job, so each model call
  // has the function's whole time limit). Its threats are stored hidden; only the verifier's keep makes one active.
  const gaps = await deps.reviews.stage(review.id, 'gaps');
  if (!gaps.ok) return gaps;
  if (gaps.value?.status !== 'done' && gaps.value?.status !== 'failed') return gapCheck(deps, review, stageDeps, usage, before, cap);
  const nonce = globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, 12);
  const runs = await runsComplete(deps, review);
  const { rules } = runs;
  const v = await engineVerify(stageDeps, threats.value, usage, nonce, { rules });
  await record(deps, review, before, usage);
  if (!v.ok) {
    // Verification only ever removes noise; without it the review stands as assembled (stricter, never looser).
    log('engine.verify_failed', { reviewId: review.id, code: v.error.code });
    if (v.error.code === 'budget') await tokenBudgetReached(deps, review, 'verifier', cap);
    await deps.reviews.saveStage(review.id, 'verify', 'failed', undefined, v.error.code);
    await trace(deps, review.id, 'verify', 'failed', v.error.code);
    await commentOnSettle(deps, review.id);
    return voidOk();
  }
  const stored = await applyAndStore(deps, review, v.value, runs);
  if (!stored.ok) return stored;
  await deps.reviews.saveStage(review.id, 'verify', 'done', { verdicts: v.value, ...runs });
  await trace(deps, review.id, 'verify', 'done');
  log('engine.verified', { reviewId: review.id, checked: v.value.length, rejected: v.value.filter((x) => !x.keep).length });
  const r = await refreshVerdict(deps, review.issueId);
  if (!r.ok) return r;
  // The review is final now: comment the verified verdict on the work item.
  await commentOnSettle(deps, review.id);
  // The full threat model (core/coverage.ts) runs next, only on a change with security impact whose review blocks: it
  // adds threats listed for completeness and gates nothing, so the verdict above is already final.
  const [impact, now] = await Promise.all([changeImpactOf(deps, review), deps.reviews.threats(review.id)]);
  const full = now.ok && wantsFullModel(now.value, impact, stageDeps.policy.blockAtOrAbove);
  return deps.queue.push([{ kind: 'propagate', issueId: review.issueId }, ...(full ? [{ kind: 'engine' as const, reviewId: review.id, stage: 'coverage' as const }] : [])]);
}

/**
 * Threatline Engine, the full threat model (after the verifier): one call walks the design element by element and adds
 * what a complete threat model contains that the review does not, listed for completeness (advisory kind `coverage`):
 * never gating, no requirement. Runs once; skipped under suspected injection; a failure is recorded and changes nothing.
 */
async function coverage(deps: CoreDeps, review: Review, stageDeps: Parameters<typeof engineCoverage>[0], usage: Usage, before: { tokensIn: number; tokensOut: number }, cap: Cap): Promise<Result<void>> {
  const done = await deps.reviews.stage(review.id, 'coverage');
  if (done.ok && (done.value?.status === 'done' || done.value?.status === 'failed' || done.value?.status === 'running')) return voidOk();
  if (review.status !== 'ready') return voidOk();
  const [threats, samples, bundle, facts] = await Promise.all([deps.reviews.threats(review.id), deps.reviews.samples(review.id), bundleOf(deps, review), deps.reviews.facts(review.id)]);
  if (!threats.ok) return threats;
  if (!samples.ok) return samples;
  if (!bundle.ok) return bundle;
  if (!facts.ok) return facts;
  if (facts.value.some((f) => f.injectionSuspected)) {
    await deps.reviews.saveStage(review.id, 'coverage', 'done', { skipped: 'injection' });
    return voidOk();
  }
  await deps.reviews.saveStage(review.id, 'coverage', 'running');
  const c = await engineCoverage(stageDeps, review, bundle.value, threats.value, samples.value, usage);
  await record(deps, review, before, usage);
  if (!c.ok) {
    log('engine.coverage_failed', { reviewId: review.id, code: c.error.code });
    if (c.error.code === 'budget') await tokenBudgetReached(deps, review, 'full threat model', cap);
    await deps.reviews.saveStage(review.id, 'coverage', 'failed', undefined, c.error.code);
    await trace(deps, review.id, 'coverage', 'failed', c.error.code);
    return voidOk();
  }
  // The candidates wait in the stage's checkpoint, not on the review: the check (its own job, so each stays well inside
  // the function time limit) decides which are shown.
  await deps.reviews.saveStage(review.id, 'coverage', 'done', { candidates: c.value });
  await trace(deps, review.id, 'coverage', 'done', `${c.value.length} candidate(s) for the full threat model`);
  log('engine.coverage', { reviewId: review.id, candidates: c.value.length });
  if (c.value.length === 0) return voidOk();
  return deps.queue.push([{ kind: 'engine', reviewId: review.id, stage: 'coverage_check' }]);
}

const Candidates = ThreatSchema.array().max(20);

/** Saves threats the full threat model shows: only new ids, read again so nothing a champion decided meanwhile changes. */
async function addThreats(deps: CoreDeps, review: Review, add: readonly Threat[]): Promise<Result<void>> {
  if (add.length === 0) return voidOk();
  const [current, discarded] = await Promise.all([deps.reviews.threats(review.id), deps.reviews.discarded(review.id)]);
  if (!current.ok) return current;
  if (!discarded.ok) return discarded;
  const ids = new Set(current.value.map((t) => t.id));
  return deps.reviews.saveThreats(review.id, [...current.value, ...add.filter((t) => !ids.has(t.id))], discarded.value);
}

/**
 * Threatline Engine, the full threat model's check (after the full threat model): one call reads each candidate with its
 * quotes and drops filler (core/coverage.ts `engineCoverageCheck`); the first six it keeps are added to the review,
 * advisory. If the check fails, the first six candidates are added unchecked, as before the check existed: none of
 * them gates anything either way.
 */
async function coverageCheck(deps: CoreDeps, review: Review, stageDeps: Parameters<typeof engineCoverageCheck>[0], usage: Usage, before: { tokensIn: number; tokensOut: number }, cap: Cap): Promise<Result<void>> {
  const done = await deps.reviews.stage(review.id, 'coverage_check');
  if (done.ok && (done.value?.status === 'done' || done.value?.status === 'failed' || done.value?.status === 'running')) return voidOk();
  if (review.status !== 'ready') return voidOk();
  const [proposed, threats] = await Promise.all([deps.reviews.stage(review.id, 'coverage'), deps.reviews.threats(review.id)]);
  if (!proposed.ok) return proposed;
  if (!threats.ok) return threats;
  const candidates = Candidates.safeParse((proposed.value?.checkpoint as { candidates?: unknown } | undefined)?.candidates);
  if (!candidates.success || candidates.data.length === 0) {
    await deps.reviews.saveStage(review.id, 'coverage_check', 'done', { skipped: 'no candidates' });
    return voidOk();
  }
  await deps.reviews.saveStage(review.id, 'coverage_check', 'running');
  const nonce = globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, 12);
  const v = await engineCoverageCheck(stageDeps, threats.value, candidates.data, usage, nonce);
  await record(deps, review, before, usage);
  if (!v.ok) {
    log('engine.coverage_check_failed', { reviewId: review.id, code: v.error.code });
    if (v.error.code === 'budget') await tokenBudgetReached(deps, review, 'full threat model check', cap);
  }
  const shown = applyCoverageCheck(candidates.data, v.ok ? v.value : null, stageDeps.policy.blockAtOrAbove);
  const s = await addThreats(deps, review, shown);
  if (!s.ok) return s;
  const verdicts = v.ok ? v.value.map(({ threatId, keep, reason }) => ({ threatId, keep, reason })) : undefined;
  await deps.reviews.saveStage(review.id, 'coverage_check', v.ok ? 'done' : 'failed', { threats: shown.map((t) => t.id), ...(verdicts ? { verdicts } : {}) }, v.ok ? undefined : v.error.code);
  await trace(deps, review.id, 'coverage_check', v.ok ? 'done' : 'failed', v.ok ? `${shown.length} of ${candidates.data.length} kept` : v.error.code);
  log('engine.coverage_check', { reviewId: review.id, candidates: candidates.data.length, shown: shown.length, checked: v.ok });
  return voidOk();
}

/**
 * Threatline Engine, the gap check (stage 5a): one call names what the agreed threats miss. Its candidates are added to
 * the review hidden (dismissed, `unconfirmed`); then the verifier's job is queued. A failed check is recorded and the
 * verifier runs anyway: without the gap check the review stands as the runs agreed, as before it existed.
 */
async function gapCheck(deps: CoreDeps, review: Review, stageDeps: Parameters<typeof engineGapCheck>[0], usage: Usage, before: { tokensIn: number; tokensOut: number }, cap: Cap): Promise<Result<void>> {
  await deps.reviews.saveStage(review.id, 'gaps', 'running');
  const [threats, samples, bundle] = await Promise.all([deps.reviews.threats(review.id), deps.reviews.samples(review.id), bundleOf(deps, review)]);
  if (!threats.ok) return threats;
  if (!samples.ok) return samples;
  if (!bundle.ok) return bundle;
  // The security surface check reads only the design, and the attacker-lens reads only the design and the threats the
  // runs agreed on, so both run beside the gap check in the same job (no extra wait).
  // The site's house rules (docs/HOUSE_RULES.md) read only the design too, so their check runs here as well, once per
  // review and only when the site has rules. It is listed for information and changes no threat and no gate.
  const [rules, rulesDone] = await Promise.all([readHouseRules(deps), deps.reviews.stage(review.id, HOUSE_RULES_STAGE)]);
  const checkRules = rules.length > 0 && !(rulesDone.ok && (rulesDone.value?.status === 'done' || rulesDone.value?.status === 'failed'));
  const [g, sc, lensAnswers, hr] = await Promise.all([
    engineGapCheck(stageDeps, review, bundle.value, threats.value, samples.value, usage),
    engineSurfaceCheck(stageDeps, review, bundle.value, usage),
    engineLensReads(stageDeps, review, bundle.value, threats.value, usage),
    checkRules ? engineHouseRules(stageDeps, review, bundle.value, rules, usage) : Promise.resolve(null),
  ]);
  await record(deps, review, before, usage);
  if (hr) {
    if (!hr.ok && hr.error.code === 'budget') await tokenBudgetReached(deps, review, 'house-rules check', cap);
    await deps.reviews.saveStage(review.id, HOUSE_RULES_STAGE, hr.ok ? 'done' : 'failed', hr.ok ? hr.value : undefined, hr.ok ? undefined : hr.error.code);
    await trace(deps, review.id, 'house_rules', hr.ok ? 'done' : 'failed', hr.ok ? `${hr.value.results.filter((r) => r.status === 'not_met').length} of ${rules.length} house rule(s) not met` : hr.error.code);
    log('engine.house_rules', { reviewId: review.id, rules: rules.length, ok: hr.ok, ...(hr.ok ? { notMet: hr.value.results.filter((r) => r.status === 'not_met').length, unclear: hr.value.results.filter((r) => r.status === 'unclear').length } : { code: hr.error.code }) });
  }
  // The lens reads' leads are candidates like the gap check's (hidden until the verifier keeps one), minus any the gap
  // check or a single run already proposed. A failed read only means fewer candidates.
  const lens = lensCandidatesOf(lensAnswers, { review, bundle: bundle.value, threats: threats.value, samples: samples.value, taken: g.ok ? g.value.candidates : [] });
  log('engine.lens', { reviewId: review.id, candidates: lens.candidates.length, failed: lens.failed.join(',') });
  const candidates = [...(g.ok ? g.value.candidates : []), ...lens.candidates];
  if (!sc.ok) log('engine.surface_failed', { reviewId: review.id, code: sc.error.code });
  else log('engine.surface', { reviewId: review.id, surface: sc.value.surface, calls: sc.value.calls });
  const surface = sc.ok ? sc.value : null;
  if (candidates.length > 0) {
    // Read again after the model call: a champion may have triaged meanwhile. Only new ids are added.
    const [current, discarded] = await Promise.all([deps.reviews.threats(review.id), deps.reviews.discarded(review.id)]);
    if (!current.ok) return current;
    if (!discarded.ok) return discarded;
    const ids = new Set(current.value.map((t) => t.id));
    const s = await deps.reviews.saveThreats(review.id, [...current.value, ...candidates.filter((t) => !ids.has(t.id))], discarded.value);
    if (!s.ok) return s;
  }
  if (!g.ok) {
    log('engine.gaps_failed', { reviewId: review.id, code: g.error.code });
    if (g.error.code === 'budget') await tokenBudgetReached(deps, review, 'gap check', cap);
  } else log('engine.gaps', { reviewId: review.id, candidates: g.value.candidates.length, impact: g.value.impact?.impact ?? 'unknown' });
  // A failed gap check stores no judgement at all, so the surface check alone never relaxes a review whose gap check failed.
  await deps.reviews.saveStage(review.id, 'gaps', g.ok ? 'done' : 'failed', g.ok ? { candidates: candidates.map((t) => t.id), impact: g.value.impact, surface } : undefined, g.ok ? undefined : g.error.code);
  await trace(deps, review.id, 'gap_check', g.ok ? 'done' : 'failed', g.ok ? `${g.value.candidates.length} candidate(s)${lens.candidates.length ? `, ${lens.candidates.length} from the attacker-lens reads` : ''}${g.value.impact?.impact === 'none' ? ', no security impact' : ''}${surface?.surface === 'none' ? ', no security surface' : ''}` : g.error.code);
  return deps.queue.push([{ kind: 'engine', reviewId: review.id, stage: 'verify' }]);
}
