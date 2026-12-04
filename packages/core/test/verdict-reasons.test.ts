import { describe, expect, it } from 'vitest';
import type { FixCheckRecord, Requirement } from '@threatline/shared';
import { combineVerdicts, computeVerdict } from '../src/index.js';
import { acceptance, input, NOW, requirement, review, threat } from './fixtures/verdict.js';

/**
 * Every block reason exactly as people read it: wording, singular and plural, the action, the ids it names, and what it
 * adds to blockingCount and maxOpenSeverity. Written to pin behaviour mutation testing found unasserted (docs/TESTING.md).
 */

const RERUN = { label: 'Re-run review', href: 'https://demo.atlassian.net/browse/PROJ-1?rerun=1' };
const unconfirmed = (o: Partial<Requirement> = {}) =>
  requirement({ status: 'Verified', confirmedBy: undefined, verifiedBy: 'dev', verifiedAt: '2026-12-05T00:00:00.000Z', evidence: { kind: 'pr', ref: 'https://x/pr/1', attester: 'dev' }, ...o });
const check = (o: Partial<FixCheckRecord> = {}): FixCheckRecord => ({
  issueId: '10001', issueKey: 'PROJ-1', repo: 'acme/payments', commitSha: 'a'.repeat(40), runUrl: 'https://ci/run/1', status: 'done', requestedAt: NOW.toISOString(),
  by: 'tok', files: 1, omittedFiles: 0, findings: [], confirmations: [], covered: ['req_1', 'req_2'], ...o,
});
const finding = (requirementId: string, verdict: 'fixed' | 'not_addressed') => ({ requirementId, verdict, reason: 'r', quotes: [], testsNamed: 0, touchesHints: null });

describe('computeVerdict reasons, exactly', () => {
  it('no review, a failed one (with and without a reason), a timed-out one, one in progress', () => {
    expect(computeVerdict(input({ review: null })).reasons).toEqual([{ code: 'no_review', message: 'Threatline has not reviewed this work item yet.', action: { label: 'Run review', href: RERUN.href } }]);
    const at = (o: Parameters<typeof review>[0]) => computeVerdict(input({ review: review(o), threats: [], requirements: [] })).reasons;
    expect(at({ status: 'failed', failureReason: 'schema' })).toEqual([{ code: 'review_failed', message: 'The security review failed (schema).', action: RERUN }]);
    expect(at({ status: 'failed' })).toEqual([{ code: 'review_failed', message: 'The security review failed.', action: RERUN }]);
    expect(at({ status: 'agent_timeout' })).toEqual([{ code: 'agent_missing', message: 'The AI review did not arrive in time, so the review is incomplete.', action: RERUN }]);
    expect(at({ status: 'modeling', samplesReceived: 2, samplesExpected: 5 })).toEqual([{ code: 'agent_missing', message: 'Review in progress (2 of 5 agent runs received).' }]);
    expect(at({ status: 'ready' })).toEqual([]);
  });

  it('a stale or unconfirmable context, and a review paused at the budget', () => {
    expect(computeVerdict(input({ currentContextHash: null, threats: [], requirements: [] })).reasons).toEqual([
      { code: 'review_stale', message: 'Threatline could not confirm the current design and linked work, so the review may be out of date.', action: RERUN },
    ]);
    expect(computeVerdict(input({ currentContextHash: 'hash-2', threats: [], requirements: [] })).reasons).toEqual([
      { code: 'review_stale', message: 'The design or linked work changed since the last review.', action: RERUN },
    ]);
    const paused = review({ status: 'failed', failureReason: 'budget' });
    expect(computeVerdict(input({ review: paused, budgetPaused: true, threats: [], requirements: [] })).reasons).toEqual([
      { code: 'budget_paused', message: 'Reviews are paused at the AI budget. A security champion can confirm this work item.' },
    ]);
  });

  it("a champion's confirmation counts only for this review and only of its kind", () => {
    const paused = review({ status: 'failed', failureReason: 'budget' });
    const base = { review: paused, budgetPaused: true, threats: [], requirements: [] };
    expect(computeVerdict(input({ ...base, championConfirmations: [{ reviewId: 'rev_0', kind: 'budget' }] })).state).toBe('block');
    expect(computeVerdict(input({ ...base, championConfirmations: [{ reviewId: 'rev_1', kind: 'review' }] })).state).toBe('block');
    expect(computeVerdict(input({ ...base, championConfirmations: [{ reviewId: 'rev_1', kind: 'budget' }] })).state).toBe('pass');
    // A review confirmation for another review leaves needs_human threats waiting.
    expect(computeVerdict(input({ threats: [threat({ state: 'needs_human' })], championConfirmations: [{ reviewId: 'rev_0', kind: 'review' }] })).reasons[0]!.code).toBe('needs_human');
  });

  it('threats waiting for a champion: ids, counts, severity, injection wording (only when an AI threat waits)', () => {
    const two = [threat({ state: 'needs_human', severity: 'High' }), threat({ id: 'thr_2', state: 'needs_human', severity: 'Critical' })];
    const v = computeVerdict(input({ threats: two, requirements: [] }));
    expect(v.reasons).toEqual([{ code: 'needs_human', message: '2 threats need a security champion to confirm them.', requirementIds: ['thr_1', 'thr_2'] }]);
    expect(v.blockingCount).toBe(2);
    expect(v.maxOpenSeverity).toBe('Critical');
    expect(computeVerdict(input({ threats: two, requirements: [], injectionSuspected: true })).reasons).toEqual([
      { code: 'injection_unconfirmed', message: '2 threats came from content that looked like instructions to the AI. A security champion must confirm them.', requirementIds: ['thr_1', 'thr_2'] },
    ]);
    // A rule-based threat waiting under suspected injection did not come from that content.
    const rule = computeVerdict(input({ threats: [threat({ state: 'needs_human', origin: 'baseline' })], requirements: [], injectionSuspected: true }));
    expect(rule.reasons[0]!.code).toBe('needs_human');
    // One AI threat among rule-based ones is enough to call it injection.
    const mixed = computeVerdict(input({ threats: [threat({ state: 'needs_human', origin: 'baseline' }), threat({ id: 'thr_2', state: 'needs_human' })], requirements: [], injectionSuspected: true }));
    expect(mixed.reasons[0]!.code).toBe('injection_unconfirmed');
  });

  it('repeats are counted only for a threat that is not its own cover, whose cover is in force', () => {
    const rep = (id: string, of: string) => threat({ id, state: 'needs_human', verification: { keep: false, reason: 'r', duplicateOf: of } });
    const msg = (threats: ReturnType<typeof threat>[]) => computeVerdict(input({ threats, requirements: [] })).reasons.find((r) => r.code === 'needs_human')!.message;
    expect(msg([rep('thr_2', 'thr_2')])).toBe('1 threat needs a security champion to confirm it.');
    // A cover waiting for a champion is in force too.
    expect(msg([threat({ id: 'thr_c', state: 'needs_human' }), rep('thr_2', 'thr_c')])).toBe('2 threats need a security champion to confirm them; 1 of them looks like a repeat of other threats.');
    expect(msg([threat({ id: 'thr_c', state: 'covered' }), rep('thr_2', 'thr_c')])).toBe('1 threat needs a security champion to confirm it.');
    const three = [threat({ id: 'thr_c' }), rep('thr_2', 'thr_c'), rep('thr_3', 'thr_c'), threat({ id: 'thr_4', state: 'needs_human' })];
    expect(msg(three)).toBe('3 threats need a security champion to confirm them; 2 of them look like repeats of other threats.');
  });

  it('a needs_human threat a champion confirmed must still be resolved like an accepted one', () => {
    const v = computeVerdict(input({ threats: [threat({ state: 'needs_human' })], requirements: [requirement()], championConfirmations: [{ reviewId: 'rev_1', kind: 'review' }] }));
    expect(v.reasons).toEqual([{ code: 'open_requirement', message: '1 open security requirement at High or above.', requirementIds: ['req_1'] }]);
    // Below the threshold it never counts, confirmed or not.
    expect(computeVerdict(input({ threats: [threat({ state: 'needs_human', severity: 'Medium' })], requirements: [requirement()], championConfirmations: [{ reviewId: 'rev_1', kind: 'review' }] })).state).toBe('pass');
    // A proposed threat is neither waiting nor in force.
    expect(computeVerdict(input({ threats: [threat({ state: 'proposed' })], requirements: [] })).state).toBe('pass');
  });

  it('open requirements: counts, severity from the requirement, an outgrown acceptance named by sub-task or severity', () => {
    const v = computeVerdict(input({ threats: [threat(), threat({ id: 'thr_2', severity: 'Critical' })], requirements: [requirement(), requirement({ id: 'req_2', threatId: 'thr_2', severity: 'Critical', subtaskKey: undefined })], acceptances: [acceptance({ requirementId: 'req_2', severity: 'High' })] }));
    expect(v.reasons).toEqual([
      { code: 'open_requirement', message: '2 open security requirements at High or above.', requirementIds: ['req_1', 'req_2'] },
      { code: 'open_requirement', message: 'The risk acceptance for a Critical requirement was accepted at High, but the requirement is now Critical, so it no longer counts. Revoke it and request a new risk acceptance in the Threatline panel.' },
    ]);
    expect(v.blockingCount).toBe(2);
    expect(v.maxOpenSeverity).toBe('Critical');
    // An acceptance of another requirement, or one not yet active, covers nothing.
    expect(computeVerdict(input({ acceptances: [acceptance({ requirementId: 'req_9' })] })).state).toBe('block');
    expect(computeVerdict(input({ acceptances: [acceptance({ state: 'pending' })] })).state).toBe('block');
    // An acceptance ends at its expiry instant.
    expect(computeVerdict(input({ acceptances: [acceptance({ expiresAt: NOW.toISOString() })] })).state).toBe('block');
    expect(computeVerdict(input({ acceptances: [acceptance({ expiresAt: new Date(NOW.getTime() + 1).toISOString() })] })).state).toBe('pass');
  });

  it('fix checks running, holding, and verifications nobody independent stands behind', () => {
    const two = { threats: [threat(), threat({ id: 'thr_2', severity: 'Critical' })] };
    const reqs = [unconfirmed(), unconfirmed({ id: 'req_2', threatId: 'thr_2', severity: 'Critical' })];
    const pending = computeVerdict(input({ ...two, requirements: reqs, fixChecks: [check({ status: 'pending' })] }));
    expect(pending.reasons).toEqual([{ code: 'fix_check_pending', message: 'Threatline is checking whether the pull request fixes 2 verified requirements.', requirementIds: ['req_1', 'req_2'] }]);
    expect([pending.blockingCount, pending.maxOpenSeverity]).toEqual([2, 'Critical']);
    const held = computeVerdict(input({ ...two, requirements: reqs, fixChecks: [check({ findings: [finding('req_1', 'not_addressed'), finding('req_2', 'not_addressed')] })] }));
    expect(held.reasons).toEqual([
      { code: 'fix_unconfirmed', message: 'The pull request does not show it fixes 2 verified requirements. A security champion must confirm them, or the developer fixes and pushes again.', requirementIds: ['req_1', 'req_2'] },
    ]);
    expect([held.blockingCount, held.maxOpenSeverity]).toEqual([2, 'Critical']);
    const one = computeVerdict(input({ requirements: [unconfirmed()], fixChecks: [check({ findings: [finding('req_1', 'not_addressed')] })] }));
    expect(one.reasons[0]!.message).toBe('The pull request does not show it fixes 1 verified requirement. A security champion must confirm it, or the developer fixes and pushes again.');
    const none = computeVerdict(input({ ...two, requirements: reqs }));
    expect(none.reasons).toEqual([
      {
        code: 'verification_unconfirmed',
        message: "2 verified requirements at High or above need a security champion to confirm them, or CI to send the pull request's change so the fix check can show they are fixed.",
        requirementIds: ['req_1', 'req_2'],
      },
    ]);
    expect([none.blockingCount, none.maxOpenSeverity]).toEqual([2, 'Critical']);
    expect(computeVerdict(input({ requirements: [unconfirmed()] })).reasons[0]!.message).toBe(
      "1 verified requirement at High or above needs a security champion to confirm it, or CI to send the pull request's change so the fix check can show it is fixed.",
    );
  });

  it('maxOpenSeverity is the highest across every reason, in any order', () => {
    const t = [threat({ id: 'a', severity: 'Critical', state: 'needs_human' }), threat({ id: 'b', severity: 'High' })];
    expect(computeVerdict(input({ threats: t, requirements: [] })).maxOpenSeverity).toBe('Critical');
    expect(computeVerdict(input({ threats: [...t].reverse(), requirements: [] })).maxOpenSeverity).toBe('Critical');
    expect(computeVerdict(input({ threats: [threat({ id: 'a', severity: 'High' }), threat({ id: 'b', severity: 'High' })], requirements: [] })).maxOpenSeverity).toBe('High');
  });

  it('a suppressed threat whose rule is no longer active is in force again (a suppression alone can only hide what never blocks)', () => {
    // Suppressions hold only below the threshold, so what the active rules change is whether a hidden cover is in force,
    // which the wording of a repeat waiting for a champion shows.
    const cover = threat({ id: 'thr_c', severity: 'Medium', state: 'suppressed', suppression: { ruleId: 'rule_1', reason: 'r', expiresAt: '2027-01-01T00:00:00Z', outcome: 'hidden', restoreTo: 'accepted' } });
    const rep = threat({ id: 'thr_2', state: 'needs_human', verification: { keep: false, reason: 'r', duplicateOf: 'thr_c' } });
    const msg = (active?: Set<string>) => computeVerdict(input({ threats: [cover, rep], requirements: [], ...(active ? { activeSuppressions: active } : {}) })).reasons[0]!.message;
    expect(msg(new Set(['rule_1']))).toBe('1 threat needs a security champion to confirm it.');
    expect(msg()).toBe('1 threat needs a security champion to confirm it.');
    expect(msg(new Set())).toBe('1 threat needs a security champion to confirm it; it looks like a repeat of another threat.');
  });

  it('break-glass ends at its instant and lasts until the latest active override', () => {
    const later = new Date(NOW.getTime() + 2 * 86_400_000).toISOString();
    expect(computeVerdict(input({ breakGlass: [{ issueId: '10001', until: NOW.toISOString() }] })).state).toBe('block');
    const v = computeVerdict(input({ breakGlass: [{ issueId: '10001', until: new Date(NOW.getTime() + 86_400_000).toISOString() }, { issueId: '10001', until: later }] }));
    expect(v).toMatchObject({ state: 'pass', overridden: true, validUntil: later });
  });
});

describe('combineVerdicts, exactly', () => {
  const v = (o: Partial<ReturnType<typeof computeVerdict>>) => ({ state: 'pass' as const, blockingCount: 0, maxOpenSeverity: null, reasons: [], inheritedFrom: [], updatedAt: 't', ...o });
  const why = (code: 'open_requirement' | 'needs_human', message: string) => ({ code, message });

  it('a warn-only child of a break-glass parent keeps the shorter window, and its own end counts', () => {
    const own = v({ state: 'warn', validUntil: '2026-11-16T00:00:00.000Z' });
    const parent = v({ overridden: true, validUntil: '2026-11-20T00:00:00.000Z', reasons: [why('open_requirement', 'x')], blockingCount: 1, maxOpenSeverity: 'High' });
    expect(combineVerdicts(own, [{ issueKey: 'P-1', verdict: parent }])).toEqual({
      ...own,
      state: 'warn',
      validUntil: '2026-11-16T00:00:00.000Z',
      reasons: [why('open_requirement', 'P-1: x')],
      inheritedFrom: ['P-1'],
      blockingCount: 1,
      maxOpenSeverity: 'High',
    });
    // A lenient child with no end of its own cannot be trusted.
    expect(combineVerdicts(v({ state: 'warn' }), [{ issueKey: 'P-1', verdict: parent }]).state).toBe('block');
  });

  it('a blocking result lists only the ancestors that do not pass, and the highest severity among them', () => {
    const own = v({ state: 'block', maxOpenSeverity: 'Medium', blockingCount: 1, reasons: [why('open_requirement', 'own')] });
    const glass = v({ overridden: true, validUntil: '2026-11-20T00:00:00.000Z', reasons: [why('needs_human', 'g')], maxOpenSeverity: 'Critical', blockingCount: 3 });
    const warn = v({ state: 'warn', validUntil: '2026-11-20T00:00:00.000Z', reasons: [why('needs_human', 'w')], maxOpenSeverity: 'High', blockingCount: 2 });
    const r = combineVerdicts(own, [{ issueKey: 'G-1', verdict: glass }, { issueKey: 'W-1', verdict: warn }]);
    expect(r).toEqual({ ...own, state: 'block', reasons: [why('open_requirement', 'own'), why('needs_human', 'W-1: w')], inheritedFrom: ['W-1'], blockingCount: 3, maxOpenSeverity: 'High' });
    // An ancestor with nothing open adds no severity.
    expect(combineVerdicts(v({ state: 'block', maxOpenSeverity: 'High' }), [{ issueKey: 'W-1', verdict: v({ state: 'warn', validUntil: 'x', maxOpenSeverity: null }) }]).maxOpenSeverity).toBe('High');
    expect(combineVerdicts(v({ state: 'block', maxOpenSeverity: 'Critical' }), [{ issueKey: 'W-1', verdict: warn }]).maxOpenSeverity).toBe('Critical');
  });

  it('passing on an ancestor override stays flagged and keeps every ancestor reason on show', () => {
    const glass = v({ overridden: true, validUntil: '2026-11-20T00:00:00.000Z', reasons: [why('needs_human', 'g')] });
    const r = combineVerdicts(v({}), [{ issueKey: 'G-1', verdict: glass }]);
    expect(r).toMatchObject({ state: 'pass', overridden: true, validUntil: '2026-11-20T00:00:00.000Z', reasons: [why('needs_human', 'G-1: g')], inheritedFrom: ['G-1'] });
    // Two warn-only ancestors: still warn (not block, not pass).
    const w = v({ state: 'warn', validUntil: '2026-11-20T00:00:00.000Z' });
    expect(combineVerdicts(v({}), [{ issueKey: 'A-1', verdict: w }, { issueKey: 'B-1', verdict: w }]).state).toBe('warn');
  });
});
