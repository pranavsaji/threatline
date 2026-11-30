import { appendLedger, earlierFixes, fixBrief, fixCheckCovers, fixHold, MAX_FIX_DIFF, runFixCheck, type FixBrief, type Usage } from '@threatline/core';
import { FIX_CHECK_PROMPT_VERSION } from '@threatline/prompts';
import { appError, err, ok, type AppError, type FixCheckRecord, type Requirement, type Result } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';
import { log } from '../adapters/log.js';
import { isTransientCode } from '../consumers/retry.js';
import type { ReviewJob } from '../jobs/types.js';
import { isBudgetPaused, monthOf } from './budget.js';
import { isLicensed } from './license.js';
import { refreshVerdict } from './verdict-service.js';
import { addFixCovered, readFixCheck, readFixChecks, saveFixCheck } from './fix-check-store.js';
import { citesOnlyTheWorkItem } from './viewer-scope.js';
import { postComment } from './notify.js';
import type { AdfDoc, AdfNode } from '../adapters/jira.js';

/**
 * Fix check (docs/FIX_CHECK.md), the Jira side: CI sends a pull request's diff with its report; the change is stored in
 * chunks, a queue job runs Threatline Engine on it, and the result is one record per work item and repository (that
 * repository's latest change). The verdict reads them all through fixHoldAll: they can only hold verified requirements
 * for a champion, never release one.
 */

const diffKey = (issueId: string, repo: string, n: number) => `fixcheck-diff:${issueId}:${repo.trim().toLowerCase().replace('/', '#')}:${n}`;
/** A pending check whose job has not settled it by now is started again when CI reports the same commit. */
export const FIX_RESTART_AFTER_MS = 5 * 60 * 1000;
/** Forge KVS holds at most 240 KiB per value: the change is stored in parts well under it, even JSON-escaped. */
const CHUNK = 50_000;
const MAX_CHUNKS = Math.ceil(MAX_FIX_DIFF / CHUNK);
/** The developer's ceiling on fix checks a month across the site (each is one deep-tier model call). */
export const DEFAULT_FIX_CHECKS_PER_MONTH = 200;

type FixJob = Extract<ReviewJob, { kind: 'fix_check' }>;
const voidOk = (): Result<void> => ok(undefined);
const save = saveFixCheck;

async function dropDiff(deps: Pick<CoreDeps, 'state'>, issueId: string, repo: string, legacy = false): Promise<void> {
  for (let n = 0; n < MAX_CHUNKS; n++) await deps.state.delete(legacy ? `fixcheck-diff:${issueId}:${n}` : diffKey(issueId, repo, n)).catch(() => undefined);
}

/** Recomputes the work item's descendants (requirement sub-tasks) after a fix check changed. Best effort. */
async function propagate(deps: CoreDeps, issueId: string): Promise<void> {
  const q = await deps.queue.push([{ kind: 'propagate', issueId }]).catch(() => null);
  if (!q?.ok) log('fix_check.propagate_failed', { issueId });
}

/** Requirements this repository's check speaks for now, by their evidence. */
const coveredNow = (record: FixCheckRecord, reqs: readonly Requirement[]): string[] => reqs.filter((r) => fixCheckCovers(record, r)).map((r) => r.id);

const fixChecksPerMonth = (): number => {
  const raw = process.env.THREATLINE_MAX_FIX_CHECKS_PER_MONTH?.trim() ?? '';
  return /^[1-9]\d{0,6}$/.test(raw) ? Number(raw) : DEFAULT_FIX_CHECKS_PER_MONTH;
};

export interface FixCheckRequest {
  issueId: string;
  issueKey: string;
  repo: string;
  commitSha: string;
  prUrl?: string;
  runUrl: string;
  /** The CI token id. */
  by: string;
  diff: string;
}

/**
 * Starts a fix check for a change: stores it and queues the job, with a pending record that holds verified requirements
 * meanwhile. The same commit already checked is not checked again. When it cannot run (license, the AI budget, the
 * month's fix-check ceiling) the record says why and counts as not shown, so a champion decides.
 */
export async function startFixCheck(deps: CoreDeps, req: FixCheckRequest): Promise<Result<FixCheckRecord>> {
  const prior = await readFixCheck(deps, req.issueId, req.repo);
  if (!prior.ok) return prior;
  const now = deps.clock.now();
  const p = prior.value;
  // The same commit is checked once: reuse a settled check, or one still running that started recently. A pending check
  // whose job never settled it (a failed queue push, a job that died) is started again.
  if (p && p.commitSha === req.commitSha && (p.status === 'done' || (p.status === 'pending' && now.getTime() - Date.parse(p.requestedAt) < FIX_RESTART_AFTER_MS))) return ok(p);
  const reqs = await deps.requirements.forIssue(req.issueId);
  if (!reqs.ok) return reqs;
  const base: FixCheckRecord = {
    issueId: req.issueId, issueKey: req.issueKey, repo: req.repo, commitSha: req.commitSha, ...(req.prUrl ? { prUrl: req.prUrl } : {}), runUrl: req.runUrl,
    status: 'pending', requestedAt: now.toISOString(), by: req.by, files: 0, omittedFiles: 0, findings: [], confirmations: [],
  };
  // What this repository's previous change showed fixed carries forward while the new change leaves those files alone.
  const earlier = earlierFixes(p && p.commitSha !== req.commitSha ? p : null);
  if (earlier.length > 0) base.earlier = earlier;
  // What this change's evidence covers now is recorded at once (what earlier checks covered stays in the list): a new
  // commit can show a fix, not shed a hold.
  const covered = await addFixCovered(deps, req.issueId, req.repo, coveredNow(base, reqs.value));
  if (!covered.ok) return covered;
  const fail = async (failure: string) => {
    const r: FixCheckRecord = { ...base, status: 'failed', failure, finishedAt: now.toISOString() };
    const s = await save(deps, r);
    log('fix_check.not_run', { issueKey: req.issueKey, failure });
    if (s.ok) await propagate(deps, req.issueId);
    return s.ok ? ok(r) : s;
  };
  if (!isLicensed(await deps.license.state())) return fail('Threatline has no active license on this site, so the change was not checked.');
  const policy = await deps.config.site();
  if (!policy.ok) return policy;
  const paused = await isBudgetPaused(deps, policy.value, now);
  if (!paused.ok) return paused;
  if (paused.value) return fail('AI reviews are paused at the monthly budget, so the change was not checked.');
  const slot = await deps.usage.takeSlot('fix_check', monthOf(now), fixChecksPerMonth());
  if (!slot.ok) return slot;
  if (slot.value === null) return fail("This site reached this month's fix-check limit, so the change was not checked.");
  try {
    await dropDiff(deps, req.issueId, req.repo);
    for (let n = 0; n * CHUNK < req.diff.length; n++) await deps.state.set(diffKey(req.issueId, req.repo, n), req.diff.slice(n * CHUNK, (n + 1) * CHUNK));
  } catch {
    return err(appError('upstream', 'could not store the change'));
  }
  const s = await save(deps, base);
  if (!s.ok) return s;
  // The pending record holds what it covers: requirement sub-tasks follow (their stored verdicts are recomputed).
  const q = await deps.queue.push([
    { kind: 'fix_check', issueId: req.issueId, commitSha: req.commitSha, repo: req.repo },
    { kind: 'propagate', issueId: req.issueId },
  ]);
  if (!q.ok) {
    // Nothing will settle this record: mark it failed (it holds), so CI's retry of the same commit starts it again.
    await save(deps, { ...base, status: 'failed', failure: 'The check could not be queued. Retry the report or push again.', finishedAt: now.toISOString() });
    // The queue is down, so the propagate above was not queued either: recompute the work item's own verdict here.
    await refreshVerdict(deps, req.issueId).catch(() => undefined);
    return q;
  }
  log('fix_check.requested', { issueKey: req.issueKey, bytes: req.diff.length });
  return ok(base);
}

/**
 * A requirement was just marked Verified (by a person or an agent): every repository's check its evidence points to
 * covers it from now on, so swapping the evidence later cannot shed that check's hold. Best effort, logged.
 */
export async function noteFixCoverage(deps: CoreDeps, issueId: string, req: Requirement): Promise<void> {
  const all = await readFixChecks(deps, issueId);
  if (!all.ok) return log('fix_check.cover_failed', { issueId, code: all.error.code });
  for (const r of all.value) {
    if (r.covered?.includes(req.id) || !fixCheckCovers(r, req)) continue;
    const c = await addFixCovered(deps, issueId, r.repo, [req.id]);
    if (!c.ok) log('fix_check.cover_failed', { issueId, code: c.error.code });
  }
}

/**
 * CI just verified these requirements: the repository's checks cover them from now on, whatever their evidence becomes
 * later. Kept apart from the record (a grow-only list), so it never rewrites a record the job may be settling.
 */
export async function markFixCovered(deps: CoreDeps, issueId: string, repo: string, requirementIds: readonly string[]): Promise<void> {
  const c = await addFixCovered(deps, issueId, repo, requirementIds);
  if (!c.ok) log('fix_check.cover_failed', { issueId, code: c.error.code });
}

async function readDiff(deps: Pick<CoreDeps, 'state'>, issueId: string, repo: string, legacy = false): Promise<string | null> {
  let out = '';
  for (let n = 0; n < MAX_CHUNKS; n++) {
    // A 5.18 job (no repository) stored its change under the old keys.
    const key = legacy ? `fixcheck-diff:${issueId}:${n}` : diffKey(issueId, repo, n);
    const part = await deps.state.get<unknown>(key).catch(() => undefined);
    if (typeof part !== 'string') break;
    out += part;
  }
  return out.length > 0 ? out : null;
}

/** The queue job: one deep-tier call over the stored change, settled by code, then the verdict is recomputed. */
export async function fixCheckJob(deps: CoreDeps, job: FixJob, retriesLeft = 0): Promise<Result<void>> {
  // Jobs queued by 5.18 carry no repository: they settle the single record 5.18 kept.
  const repo = job.repo ?? (await legacyRepo(deps, job.issueId));
  if (!repo) return voidOk();
  const rec = await readFixCheck(deps, job.issueId, repo);
  if (!rec.ok) return rec;
  const record = rec.value;
  if (!record || record.commitSha !== job.commitSha) return voidOk(); // superseded by a newer change
  if (record.status !== 'pending') {
    // Settled already (a redelivered or retried job): make sure what follows a settlement happened, without the model.
    const v = await refreshVerdict(deps, job.issueId);
    if (!v.ok) return v;
    if (record.status === 'done') await postFixBriefs(deps, job.issueId, repo, job.commitSha).catch(() => 0);
    return deps.queue.push([{ kind: 'propagate', issueId: job.issueId }]);
  }
  const finish = async (patch: Partial<FixCheckRecord>, reqs: readonly Requirement[] = []): Promise<Result<void>> => {
    // Read again: a newer change (or a coverage mark) may have arrived while the model ran. Never overwrite a newer
    // change, and keep what was written meanwhile; a failed read saves nothing (the job retries).
    const latest = await readFixCheck(deps, job.issueId, repo);
    if (!latest.ok) return latest;
    if (!latest.value || latest.value.commitSha !== job.commitSha || latest.value.status !== 'pending') return voidOk();
    const merged: FixCheckRecord = { ...latest.value, ...patch, finishedAt: deps.clock.now().toISOString() };
    const covered = await addFixCovered(deps, job.issueId, repo, coveredNow(merged, reqs));
    if (!covered.ok) return covered;
    const done: FixCheckRecord = merged;
    // Ledger first: the settled check changes what the gates say, so it is recorded before it takes effect. A failed
    // entry is an error; the record stays pending (it holds) and the job retries.
    const l = await appendLedger(deps.ledger, deps.clock, 'fix_check.completed', {
      issueId: done.issueId, issueKey: done.issueKey, repo: done.repo, commitSha: done.commitSha, status: done.status,
      findings: done.findings.map((f) => ({ requirementId: f.requirementId, verdict: f.verdict })), injectionSuspected: done.injectionSuspected === true,
    }, `ci:${done.by}`);
    if (!l.ok) {
      log('fix_check.ledger_failed', { issueKey: done.issueKey, code: l.error.code });
      return l;
    }
    const s = await save(deps, done);
    if (!s.ok) return s;
    await dropDiff(deps, job.issueId, repo, job.repo === undefined);
    const v = await refreshVerdict(deps, job.issueId);
    if (!v.ok) return v;
    return deps.queue.push([{ kind: 'propagate', issueId: job.issueId }]);
  };
  if (!isLicensed(await deps.license.state())) return finish({ status: 'failed', failure: 'Threatline has no active license on this site, so the change was not checked.' });
  const diff = await readDiff(deps, job.issueId, repo, job.repo === undefined);
  if (!diff) return finish({ status: 'failed', failure: 'The change was not stored, so it could not be checked. Push again to re-run the check.' });
  const [reqs, latest, policy] = await Promise.all([deps.requirements.forIssue(job.issueId), deps.reviews.latest(job.issueId), deps.config.site()]);
  if (!reqs.ok) return retriesLeft > 0 ? reqs : finish({ status: 'failed', failure: 'Threatline could not read the requirements, so the change was not checked. Push again to re-run it.' });
  const gave = (r: { ok: false; error: AppError }): Promise<Result<void>> | Result<void> => (retriesLeft > 0 ? r : finish({ status: 'failed', failure: 'Threatline could not read the review, so the change was not checked. Push again to re-run it.' }, reqs.value));
  if (!latest.ok) return gave(latest);
  if (!policy.ok) return gave(policy);
  const threats = latest.value ? await deps.reviews.threats(latest.value.id) : ok([]);
  if (!threats.ok) return gave(threats);
  const usage: Usage = { tokensIn: 0, tokensOut: 0, modelIds: new Set() };
  const nonce = globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, 12);
  const r = await runFixCheck({ llm: deps.llm, policy: policy.value }, { requirements: reqs.value, threats: threats.value, diff, ...(record.earlier ? { earlier: record.earlier } : {}) }, usage, nonce);
  if (usage.tokensIn > 0 || usage.tokensOut > 0) {
    const m = await deps.usage.add(monthOf(deps.clock.now()), { tokensIn: usage.tokensIn, tokensOut: usage.tokensOut, reviews: 0 });
    if (!m.ok) log('fix_check.usage_failed', { code: m.error.code });
  }
  if (!r.ok) {
    if (isTransientCode(r.error.code) && retriesLeft > 0) {
      log('fix_check.retry_later', { issueKey: record.issueKey, code: r.error.code, retriesLeft });
      return r;
    }
    log('fix_check.failed', { issueKey: record.issueKey, code: r.error.code });
    return finish({ status: 'failed', failure: r.error.code === 'budget' ? 'The check reached its token budget.' : 'Threatline Engine could not complete the check. Push again to re-run it.' }, reqs.value);
  }
  log('fix_check.done', { issueKey: record.issueKey, checked: r.value.findings.length, fixed: r.value.findings.filter((f) => f.verdict === 'fixed').length, injection: r.value.injectionSuspected });
  const fin = await finish(
    {
      status: 'done', findings: r.value.findings, files: r.value.files, omittedFiles: r.value.omittedFiles, model: [...usage.modelIds].join(', ') || undefined, promptVersion: FIX_CHECK_PROMPT_VERSION,
      ...(r.value.injectionSuspected ? { injectionSuspected: true } : {}),
    },
    reqs.value,
  );
  if (!fin.ok) return fin;
  // Best effort, after the verdict is settled: a failed comment never fails the check (and never re-runs the model).
  await postFixBriefs(deps, job.issueId, repo, job.commitSha).catch((e: unknown) => log('fix_check.brief_failed', { issueKey: record.issueKey, error: e instanceof Error ? e.name : 'error' }));
  return fin;
}

/** At most this many sub-task comments per commit, so a change that misses everything does not flood the project. */
export const MAX_BRIEFS_PER_CHECK = 10;

const text = (t: string, marks?: AdfNode['marks']): AdfNode => ({ type: 'text', text: t, ...(marks ? { marks } : {}) });
const para = (...content: AdfNode[]): AdfNode => ({ type: 'paragraph', content });
const bullets = (items: AdfNode[][]): AdfNode => ({ type: 'bulletList', content: items.map((c) => ({ type: 'listItem', content: [para(...c)] })) });

/** The brief as a Jira comment: text and code only (no links, no mentions), so model-written text cannot ping or redirect anyone. */
export function fixBriefAdf(b: FixBrief): AdfDoc {
  const content: AdfNode[] = [
    { type: 'heading', attrs: { level: 3 }, content: [text(`Threatline: ${b.headline.toLowerCase()}`)] },
    bullets(b.lines.map((l) => [text(l)])),
  ];
  if (b.evidence.length > 0) content.push(para(text('Lines the check found in the change:')), bullets(b.evidence.map((e) => [text(e.at, [{ type: 'code' }]), text(` ${e.text}`)])));
  if (b.suggestion) {
    content.push(para(text(`Suggested change${b.suggestion.summary ? `: ${b.suggestion.summary}` : ''} `), text('(written by Threatline Engine from the pull request; review it before applying)', [{ type: 'em' }])));
    content.push({ type: 'codeBlock', content: [text(b.suggestion.code)] });
  }
  content.push(para(text('Done when: ', [{ type: 'strong' }]), text(b.doneWhen)));
  return { type: 'doc', version: 1, content };
}

/**
 * Posts a fix brief on the sub-task of every requirement this commit's check holds as not (or partly) fixed, once per
 * requirement per commit, as the app. Rovo Dev or any coding agent can open the pull request from there. A sub-task is
 * seen by everyone who can browse the project, so a requirement whose threat cites a source not everyone can open gets
 * no brief there (its sub-task is redacted for the same reason); the panel still offers it to those who may see it.
 * Returns how many were posted.
 */
export async function postFixBriefs(deps: CoreDeps, issueId: string, repo: string, commitSha: string): Promise<number> {
  const rec = await readFixCheck(deps, issueId, repo);
  if (!rec.ok || !rec.value || rec.value.commitSha !== commitSha || rec.value.status !== 'done') return 0;
  const record = rec.value;
  const [reqs, latest] = await Promise.all([deps.requirements.forIssue(issueId), deps.reviews.latest(issueId)]);
  if (!reqs.ok || !latest.ok || !latest.value) return 0;
  const [threats, facts] = await Promise.all([deps.reviews.threats(latest.value.id), deps.reviews.facts(latest.value.id)]);
  if (!threats.ok || !facts.ok) return 0; // fail closed: nothing is posted when visibility cannot be checked
  const already = new Set((record.briefs ?? []).map((b) => b.requirementId));
  const now = deps.clock.now();
  const posted: NonNullable<FixCheckRecord['briefs']> = [];
  for (const req of reqs.value) {
    if (posted.length + already.size >= MAX_BRIEFS_PER_CHECK) break;
    if (!req.subtaskKey || already.has(req.id)) continue;
    const t = threats.value.find((x) => x.id === req.threatId);
    if (!t || !citesOnlyTheWorkItem(t, facts.value, issueId)) continue;
    const b = fixBrief(record, req, now);
    if (!b) continue;
    // Claimed before posting (a get-and-set), so two deliveries of the same job running at once post it once.
    const claim = await deps.state.swap<unknown>(`fixbrief:${issueId}:${repo.trim().toLowerCase().replace('/', '#')}:${commitSha}:${req.id}`, now.toISOString()).catch(() => 'unknown');
    if (claim !== undefined) continue;
    if (await postComment(deps, req.subtaskKey, fixBriefAdf(b))) posted.push({ requirementId: req.id, subtaskKey: req.subtaskKey, at: now.toISOString() });
  }
  if (posted.length === 0) return 0;
  // Read again so a newer commit's record is never overwritten with this one's briefs.
  const again = await readFixCheck(deps, issueId, repo);
  if (again.ok && again.value && again.value.commitSha === commitSha) {
    const s = await save(deps, { ...again.value, briefs: [...(again.value.briefs ?? []), ...posted].slice(0, 40) });
    if (!s.ok) log('fix_check.brief_save_failed', { issueId, code: s.error.code });
  }
  log('fix_check.briefs_posted', { issueKey: record.issueKey, count: posted.length });
  return posted.length;
}

/** The repository of the single record 5.18 kept, for jobs it queued without one. */
async function legacyRepo(deps: CoreDeps, issueId: string): Promise<string | null> {
  const all = await readFixChecks(deps, issueId);
  return all.ok ? (all.value.find((r) => r.status === 'pending')?.repo ?? null) : null;
}

/**
 * A security champion confirms a verified requirement is fixed although the check could not show it (ledgered first).
 * Only a requirement the check holds can be confirmed; the confirmation is for this commit only.
 */
export async function confirmFix(deps: CoreDeps, actor: string, issueId: string, requirementId: string): Promise<Result<FixCheckRecord>> {
  const all = await readFixChecks(deps, issueId);
  if (!all.ok) return all;
  if (all.value.length === 0) return err(appError('not_found', 'no fix check for this work item'));
  const req = await deps.requirements.get(requirementId);
  if (!req.ok) return req;
  if (!req.value || req.value.issueId !== issueId) return err(appError('not_found', 'requirement'));
  const now = deps.clock.now();
  // Every repository whose check holds it: the champion's confirmation clears the requirement, not one of its holds.
  const holding = all.value.map((r) => ({ r, hold: fixHold(r, req.value!, now) })).filter((x) => x.hold?.kind === 'unconfirmed');
  if (holding.length === 0) return err(appError('validation', 'the fix check does not hold this requirement'));
  for (const { r, hold } of holding) {
    const l = await appendLedger(deps.ledger, deps.clock, 'fix_check.confirmed', { issueId, issueKey: r.issueKey, requirementId, repo: r.repo, commitSha: r.commitSha, why: hold!.kind === 'unconfirmed' ? hold!.why : 'pending' }, actor);
    if (!l.ok) return l;
  }
  let last: FixCheckRecord = holding[0]!.r;
  for (const { r } of holding) {
    // Re-read just before writing so a newer commit that arrived meanwhile is never overwritten with this one.
    const fresh = await readFixCheck(deps, issueId, r.repo);
    if (!fresh.ok) return fresh;
    if (!fresh.value || fresh.value.commitSha !== r.commitSha) continue;
    last = { ...fresh.value, confirmations: [...fresh.value.confirmations, { requirementId, by: actor, at: now.toISOString() }] };
    const s = await save(deps, last);
    if (!s.ok) return s;
  }
  const v = await refreshVerdict(deps, issueId);
  if (!v.ok) log('fix_check.verdict_refresh_failed', { issueId, code: v.error.code });
  // The requirement's sub-task follows the confirmation.
  await propagate(deps, issueId);
  return ok(last);
}
