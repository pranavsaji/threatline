import { describe, expect, it } from 'vitest';
import { DEFAULT_SITE_POLICY, combineVerdicts, computeVerdict, verdictLapsed } from '../src/index.js';
import { acceptance, input, NOW, requirement, review, threat } from './fixtures/verdict.js';

const codes = (v: ReturnType<typeof computeVerdict>) => v.reasons.map((r) => r.code);

describe('computeVerdict', () => {
  it('1. no review blocks with no_review and a Run review action', () => {
    const v = computeVerdict(input({ review: null, threats: [], requirements: [] }));
    expect(v.state).toBe('block');
    expect(codes(v)).toEqual(['no_review']);
    expect(v.reasons[0]!.action?.label).toBe('Run review');
  });
  it('2. failed review blocks with review_failed; agent timeout counts as a missing review', () => {
    expect(codes(computeVerdict(input({ review: review({ status: 'failed' }) })))).toContain('review_failed');
    expect(codes(computeVerdict(input({ review: review({ status: 'agent_timeout' }) })))).toContain('agent_missing');
  });
  it('3. an in-progress review blocks with agent_missing showing run counts', () => {
    const v = computeVerdict(input({ review: review({ status: 'awaiting_agent', samplesReceived: 1 }) }));
    expect(codes(v)).toContain('agent_missing');
    expect(v.reasons.find((r) => r.code === 'agent_missing')!.message).toContain('1 of 3');
  });
  it('4. a stale review blocks with a one-click re-run link', () => {
    const v = computeVerdict(input({ currentContextHash: 'hash-2' }));
    const r = v.reasons.find((x) => x.code === 'review_stale')!;
    expect(r.action).toEqual({ label: 'Re-run review', href: 'https://demo.atlassian.net/browse/PROJ-1?rerun=1' });
  });
  it('4b. security: an unknown current context (gather failed) blocks instead of passing', () => {
    const v = computeVerdict(input({ currentContextHash: null, threats: [], requirements: [] }));
    expect(v.state).toBe('block');
    expect(codes(v)).toContain('review_stale');
  });
  it('5. a review that could not run because reviews were paused blocks as budget_paused until a champion confirms (final review C3)', () => {
    const paused = review({ status: 'failed', failureReason: 'budget', samplesExpected: 0 });
    expect(codes(computeVerdict(input({ review: paused, budgetPaused: true, threats: [], requirements: [] })))).toEqual(['budget_paused']);
    const confirmed = computeVerdict(input({ review: paused, budgetPaused: true, threats: [], requirements: [], championConfirmations: [{ reviewId: 'rev_1', kind: 'budget' }] }));
    expect(confirmed.state).toBe('pass');
  });
  it('5a. once reviews resume, a review that could not run is a failed review with the one-click re-run (a champion can no longer confirm it)', () => {
    const paused = review({ status: 'failed', failureReason: 'budget', samplesExpected: 0 });
    const v = computeVerdict(input({ review: paused, budgetPaused: false, threats: [], requirements: [] }));
    expect(v.state).toBe('block');
    expect(v.reasons).toEqual([
      { code: 'review_failed', message: 'The security review did not run because reviews were paused at the AI budget. Reviews have resumed, so run it again.', action: { label: 'Re-run review', href: 'https://demo.atlassian.net/browse/PROJ-1?rerun=1' } },
    ]);
    // A champion's confirmation made while reviews were paused still stands.
    expect(computeVerdict(input({ review: paused, budgetPaused: false, threats: [], requirements: [], championConfirmations: [{ reviewId: 'rev_1', kind: 'budget' }] })).state).toBe('pass');
  });
  it('5b. a later budget pause does not block work whose review already ran (final review C3)', () => {
    expect(computeVerdict(input({ budgetPaused: true, threats: [], requirements: [] })).state).toBe('pass');
  });
  it('6. needs_human threats at or above threshold block until champion confirmation; injection is called out', () => {
    expect(codes(computeVerdict(input({ threats: [threat({ state: 'needs_human' })] })))).toContain('needs_human');
    expect(codes(computeVerdict(input({ threats: [threat({ state: 'needs_human' })], injectionSuspected: true })))).toContain('injection_unconfirmed');
    const confirmed = computeVerdict(input({ threats: [threat({ state: 'needs_human' })], championConfirmations: [{ reviewId: 'rev_1', kind: 'review' }], requirements: [requirement({ status: 'Verified' })] }));
    expect(confirmed.state).toBe('pass');
  });
  it('6b. needs_human below threshold does not block', () => {
    expect(computeVerdict(input({ threats: [threat({ state: 'needs_human', severity: 'Medium' })], requirements: [] })).state).toBe('pass');
  });
  it('7. an accepted High threat blocks until its requirement is verified, not applicable, or accepted', () => {
    const open = computeVerdict(input());
    expect(open.state).toBe('block');
    expect(open.reasons.find((r) => r.code === 'open_requirement')!.requirementIds).toEqual(['req_1']);
    expect(open.blockingCount).toBe(1);
    expect(open.maxOpenSeverity).toBe('High');
    expect(computeVerdict(input({ requirements: [requirement({ status: 'Verified' })] })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [requirement({ status: 'NotApplicable' })] })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [requirement({ status: 'AcceptedRisk' })], acceptances: [acceptance()] })).state).toBe('pass');
  });
  it('7b. an accepted threat with no requirement yet still blocks', () => {
    const v = computeVerdict(input({ requirements: [] }));
    expect(v.state).toBe('block');
    expect(v.reasons.find((r) => r.code === 'open_requirement')!.requirementIds).toEqual(['thr_1']);
  });
  it('7c. an expired acceptance no longer clears the block', () => {
    const v = computeVerdict(input({ requirements: [requirement({ status: 'AcceptedRisk' })], acceptances: [acceptance({ expiresAt: '2026-11-15T00:00:00Z' })] }));
    expect(v.state).toBe('block');
  });
  it('7e. security: an acceptance stops counting once its requirement rises above the severity it was accepted at', () => {
    const critical = { threats: [threat({ severity: 'Critical' })], requirements: [requirement({ status: 'AcceptedRisk', severity: 'Critical' })] };
    const v = computeVerdict(input({ ...critical, acceptances: [acceptance({ severity: 'Medium' })] }));
    expect(v.state).toBe('block');
    expect(v.reasons.find((x) => x.code === 'open_requirement')!.requirementIds).toEqual(['req_1']);
    expect(v.reasons.map((x) => x.message)).toContain(
      'The risk acceptance for PROJ-150 was accepted at Medium, but the requirement is now Critical, so it no longer counts. Revoke it and request a new risk acceptance in the Threatline panel.',
    );
    // Accepted at the current severity (or higher) still counts.
    expect(computeVerdict(input({ ...critical, acceptances: [acceptance({ severity: 'Critical' })] })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [requirement({ status: 'AcceptedRisk' })], acceptances: [acceptance({ severity: 'Critical' })] })).state).toBe('pass');
  });
  it('7d. dismissed and low-severity threats never block', () => {
    expect(computeVerdict(input({ threats: [threat({ state: 'dismissed' }), threat({ id: 'thr_2', severity: 'Medium' })], requirements: [] })).state).toBe('pass');
  });
  it('8. an active break-glass override passes but keeps the reasons for display', () => {
    const v = computeVerdict(input({ breakGlass: [{ issueId: '10001', until: '2026-11-16T00:00:00Z' }] }));
    expect(v.state).toBe('pass');
    expect(v.overridden).toBe(true);
    expect(codes(v)).toContain('open_requirement');
    expect(computeVerdict(input({ breakGlass: [{ issueId: '10001', until: '2026-11-15T00:00:00Z' }] })).state).toBe('block');
    expect(v.validUntil).toBe('2026-11-16T00:00:00.000Z');
  });
  it('8b. break-glass also overrides a work item with no review, matched by the input issueId', () => {
    const glass = [{ issueId: '10001', until: '2026-11-16T00:00:00Z' }];
    expect(computeVerdict(input({ review: null, issueId: '10001', breakGlass: glass }))).toMatchObject({ state: 'pass', overridden: true });
    expect(computeVerdict(input({ review: null, issueId: '10002', breakGlass: glass })).state).toBe('block');
  });
  it('warn-only turns a block into warn and expires after 14 days', () => {
    const since = new Date(NOW.getTime() - 86_400_000).toISOString();
    const policy = { ...DEFAULT_SITE_POLICY, warnOnly: [{ projectKey: 'PROJ', since, until: '2027-01-01T00:00:00Z' }] };
    const v = computeVerdict(input({ policy }));
    expect(v.state).toBe('warn');
    expect(v.validUntil).toBe(new Date(new Date(since).getTime() + 14 * 86_400_000).toISOString());
    expect(codes(v)).toContain('open_requirement');
    const later = computeVerdict(input({ policy, now: new Date(NOW.getTime() + 20 * 86_400_000) }));
    expect(later.state).toBe('block');
  });
  it('a ready review with nothing open passes with no reasons', () => {
    const v = computeVerdict(input({ threats: [], requirements: [] }));
    expect(v).toMatchObject({ state: 'pass', reasons: [], blockingCount: 0, maxOpenSeverity: null, reviewId: 'rev_1', revision: 2 });
  });
});

describe('combineVerdicts', () => {
  it('a blocking epic makes its story block, with prefixed reasons', () => {
    const epic = computeVerdict(input());
    const story = computeVerdict(input({ threats: [], requirements: [] }));
    const v = combineVerdicts(story, [{ issueKey: 'PROJ-1', verdict: epic }]);
    expect(v.state).toBe('block');
    expect(v.inheritedFrom).toEqual(['PROJ-1']);
    expect(v.reasons[0]!.message.startsWith('PROJ-1: ')).toBe(true);
    expect(v.blockingCount).toBe(1);
    expect(v.maxOpenSeverity).toBe('High');
  });
  it('passing ancestors leave the own verdict unchanged', () => {
    const own = computeVerdict(input({ threats: [], requirements: [] }));
    expect(combineVerdicts(own, [{ issueKey: 'PROJ-1', verdict: own }])).toEqual(own);
  });
  it('a warning ancestor downgrades a passing child to warn', () => {
    const since = new Date(NOW.getTime() - 86_400_000).toISOString();
    const warn = computeVerdict(input({ policy: { ...DEFAULT_SITE_POLICY, warnOnly: [{ projectKey: 'PROJ', since, until: '2027-01-01T00:00:00Z' }] } }));
    const own = computeVerdict(input({ threats: [], requirements: [] }));
    expect(combineVerdicts(own, [{ issueKey: 'PROJ-1', verdict: warn }]).state).toBe('warn');
  });

  it('security: a warn result takes the earliest leniency window among child and ancestors', () => {
    const since = new Date(NOW.getTime() - 86_400_000).toISOString();
    const warnPolicy = { ...DEFAULT_SITE_POLICY, warnOnly: [{ projectKey: 'PROJ', since, until: '2027-01-01T00:00:00Z' }] };
    const ancestor = computeVerdict(input({ policy: warnPolicy }));
    const child = computeVerdict(input({ breakGlass: [{ issueId: '10001', until: '2026-12-30T00:00:00Z' }] }));
    const v = combineVerdicts(child, [{ issueKey: 'PROJ-1', verdict: ancestor }]);
    expect(v.state).toBe('warn');
    expect(v.validUntil).toBe(ancestor.validUntil);
    expect(v.overridden).toBeUndefined();
  });

  it('security: a child that passes only because its ancestor is overridden carries the override window', () => {
    const parent = computeVerdict(input({ breakGlass: [{ issueId: '10001', until: '2026-11-16T00:00:00Z' }] }));
    const own = computeVerdict(input({ threats: [], requirements: [] }));
    const v = combineVerdicts(own, [{ issueKey: 'PROJ-1', verdict: parent }]);
    expect(v).toMatchObject({ state: 'pass', overridden: true, validUntil: '2026-11-16T00:00:00.000Z', inheritedFrom: ['PROJ-1'] });
    expect(verdictLapsed(v, new Date('2026-11-16T00:00:00Z'))).toBe(true);
    // A child that blocks on its own still blocks.
    expect(combineVerdicts(computeVerdict(input()), [{ issueKey: 'PROJ-1', verdict: parent }]).state).toBe('block');
  });

  it('security: a lenient ancestor without an end time makes the child block', () => {
    const own = computeVerdict(input({ threats: [], requirements: [] }));
    const ancestor = { ...computeVerdict(input()), state: 'warn' as const };
    expect(combineVerdicts(own, [{ issueKey: 'PROJ-1', verdict: ancestor }]).state).toBe('block');
  });
});

describe('verdictLapsed: a lenient verdict stops counting once its window ends', () => {
  const at = new Date('2026-11-15T12:00:00Z');
  const base = { blockingCount: 1, maxOpenSeverity: 'High' as const, reasons: [], inheritedFrom: [], updatedAt: '2026-11-15T00:00:00Z' };
  it('plain pass and block never lapse', () => {
    expect(verdictLapsed({ state: 'pass', ...base }, at)).toBe(false);
    expect(verdictLapsed({ state: 'block', ...base }, at)).toBe(false);
  });
  it('warn-only and break-glass hold until validUntil, then lapse', () => {
    expect(verdictLapsed({ state: 'warn', validUntil: '2026-11-15T12:00:01Z', ...base }, at)).toBe(false);
    expect(verdictLapsed({ state: 'warn', validUntil: '2026-11-15T12:00:00Z', ...base }, at)).toBe(true);
    expect(verdictLapsed({ state: 'pass', overridden: true, validUntil: '2026-11-15T11:00:00Z', ...base }, at)).toBe(true);
    expect(verdictLapsed({ state: 'pass', overridden: true, validUntil: '2026-11-16T00:00:00Z', ...base }, at)).toBe(false);
  });
  it('fails closed: a lenient verdict with no readable end time counts as lapsed', () => {
    expect(verdictLapsed({ state: 'warn', ...base }, at)).toBe(true);
    expect(verdictLapsed({ state: 'pass', overridden: true, validUntil: 'soon', ...base }, at)).toBe(true);
  });
});

describe('verdict copy is plain language (Task 32)', () => {
  const msg = (v: ReturnType<typeof computeVerdict>, code: string) => v.reasons.find((r) => r.code === code)!.message;
  it('counts read as words, not "requirement(s)"', () => {
    expect(msg(computeVerdict(input()), 'open_requirement')).toBe('1 open security requirement at High or above.');
    const two = computeVerdict(input({ threats: [threat(), threat({ id: 'thr_2' })], requirements: [] }));
    expect(msg(two, 'open_requirement')).toBe('2 open security requirements at High or above.');
    expect(msg(computeVerdict(input({ threats: [threat({ state: 'needs_human' })] })), 'needs_human')).toBe('1 threat needs a security champion to confirm it.');
    const twoHuman = computeVerdict(input({ threats: [threat({ state: 'needs_human' }), threat({ id: 'thr_2', state: 'needs_human' })] }));
    expect(msg(twoHuman, 'needs_human')).toBe('2 threats need a security champion to confirm them.');
    // Threats the verifier called repeats of a threat in force are counted in the wording (the panel folds them).
    const rep = (id: string, of: string) => threat({ id, state: 'needs_human', verification: { keep: false, reason: 'repeats it', duplicateOf: of } });
    const cover = threat({ id: 'thr_c' });
    expect(msg(computeVerdict(input({ threats: [cover, rep('thr_2', 'thr_c'), threat({ id: 'thr_3', state: 'needs_human' })] })), 'needs_human')).toBe(
      '2 threats need a security champion to confirm them; 1 of them looks like a repeat of other threats.',
    );
    expect(msg(computeVerdict(input({ threats: [cover, rep('thr_2', 'thr_c'), rep('thr_3', 'thr_c')] })), 'needs_human')).toBe(
      '2 threats need a security champion to confirm them; all 2 look like repeats of other threats.',
    );
    expect(msg(computeVerdict(input({ threats: [cover, rep('thr_2', 'thr_c')] })), 'needs_human')).toBe('1 threat needs a security champion to confirm it; it looks like a repeat of another threat.');
    // A repeat of a dismissed threat is not counted as one.
    expect(msg(computeVerdict(input({ threats: [threat({ id: 'thr_c', state: 'dismissed' }), rep('thr_2', 'thr_c')] })), 'needs_human')).toBe('1 threat needs a security champion to confirm it.');
    expect(msg(computeVerdict(input({ threats: [threat({ state: 'needs_human' })], injectionSuspected: true })), 'injection_unconfirmed')).toBe(
      '1 threat came from content that looked like instructions to the AI. A security champion must confirm it.',
    );
  });
});

describe('computeVerdict: separation of duties (docs/VERIFICATION.md)', () => {
  const unconfirmed = (o = {}) => requirement({ status: 'Verified', confirmedBy: undefined, verifiedBy: 'dev', verifiedAt: '2026-12-05T00:00:00.000Z', evidence: { kind: 'pr', ref: 'https://x/pr/1', attester: 'dev' }, ...o });
  const doneCheck = (verdict: 'fixed' | 'not_addressed') => ({
    issueId: '10001', issueKey: 'PROJ-1', repo: 'acme/payments', commitSha: 'a'.repeat(40), runUrl: 'https://ci/run/1', prUrl: 'https://x/pr/1', status: 'done' as const,
    requestedAt: NOW.toISOString(), completedAt: NOW.toISOString(), by: 'tok', promptVersion: 'fix-v1.0.0', injectionSuspected: false, covered: ['req_1'], confirmations: [],
    findings: [{ requirementId: 'req_1', verdict, reason: 'r', quotes: [], testsNamed: 0, touchesHints: null }],
  });

  it('a Verified requirement at the blocking level with no champion and no fix check behind it holds Done', () => {
    const v = computeVerdict(input({ requirements: [unconfirmed()] }));
    expect(v.state).toBe('block');
    expect(codes(v)).toEqual(['verification_unconfirmed']);
    expect(v.reasons[0]!.requirementIds).toEqual(['req_1']);
    expect(v.maxOpenSeverity).toBe('High');
  });

  it("a champion's confirmation, or a fix check that shows it fixed, releases it; a check that does not, holds it as before", () => {
    expect(computeVerdict(input({ requirements: [unconfirmed({ confirmedBy: { accountId: 'champ', at: NOW.toISOString() } })] })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [unconfirmed()], fixChecks: [doneCheck('fixed')] as never })).state).toBe('pass');
    expect(codes(computeVerdict(input({ requirements: [unconfirmed()], fixChecks: [doneCheck('not_addressed')] as never })))).toEqual(['fix_unconfirmed']);
  });

  it('security: a fix check only stands behind the verification it speaks for, never an earlier one', () => {
    // A check of the PR found it fixed; then the requirement was reopened and verified again with only a note.
    const old = { ...doneCheck('fixed'), finishedAt: '2026-12-04T10:00:00.000Z' };
    const renoted = unconfirmed({ verifiedAt: '2026-12-05T00:00:00.000Z', evidence: { kind: 'manual', ref: 'fixed it again', attester: 'dev' } });
    expect(codes(computeVerdict(input({ requirements: [renoted], fixChecks: [old] as never })))).toEqual(['verification_unconfirmed']);
    // The same note with a check that finished after it, or a champion's confirmation after it, does count.
    expect(computeVerdict(input({ requirements: [renoted], fixChecks: [{ ...old, finishedAt: '2026-12-05T01:00:00.000Z' }] as never })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [renoted], fixChecks: [{ ...doneCheck('not_addressed'), finishedAt: '2026-12-04T10:00:00.000Z', confirmations: [{ requirementId: 'req_1', by: 'champ', at: '2026-12-05T02:00:00.000Z' }] }] as never })).state).toBe('pass');
    // CI evidence for the very commit the check read counts whenever it was verified.
    const ci = unconfirmed({ verifiedAt: '2026-12-06T00:00:00.000Z', evidence: { kind: 'ci', ref: 'https://ci/run/1', commitSha: 'a'.repeat(40), repo: 'acme/payments', attester: 'ci:tok' } });
    expect(computeVerdict(input({ requirements: [ci], fixChecks: [old] as never })).state).toBe('pass');
  });

  it('a site can make the fix check hold-only: then only a champion releases a verification', () => {
    const hold = { ...DEFAULT_SITE_POLICY, fixCheckReleases: false };
    expect(codes(computeVerdict(input({ requirements: [unconfirmed()], fixChecks: [doneCheck('fixed')] as never, policy: hold })))).toEqual(['verification_unconfirmed']);
    expect(computeVerdict(input({ requirements: [unconfirmed({ confirmedBy: { accountId: 'champ', at: NOW.toISOString() } })], fixChecks: [doneCheck('fixed')] as never, policy: hold })).state).toBe('pass');
  });

  it("a champion's self-confirmation counts unless the site needs a second champion (requireSecondChampion)", () => {
    const at = NOW.toISOString();
    const self = unconfirmed({ verifiedBy: 'champ', confirmedBy: { accountId: 'champ', at } });
    const strict = { ...DEFAULT_SITE_POLICY, requireSecondChampion: true };
    expect(computeVerdict(input({ requirements: [self] })).state).toBe('pass');
    expect(codes(computeVerdict(input({ requirements: [self], policy: strict })))).toEqual(['verification_unconfirmed']);
    expect(computeVerdict(input({ requirements: [{ ...self, confirmedBy: { accountId: 'champ-2', at } }], policy: strict })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [{ ...self, verifiedBy: 'dev' }], policy: strict })).state).toBe('pass');
    // The fix check still releases it, unless the site made the fix check hold-only too.
    expect(computeVerdict(input({ requirements: [self], fixChecks: [doneCheck('fixed')] as never, policy: strict })).state).toBe('pass');
  });

  it('a verification made before the rule existed keeps counting, so a release does not reopen finished work', () => {
    expect(computeVerdict(input({ requirements: [unconfirmed({ verifiedAt: '2026-12-02T23:59:59.000Z' })] })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [unconfirmed({ verifiedAt: undefined })] })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [unconfirmed({ verifiedAt: '2026-12-03T00:00:00.000Z' })] })).state).toBe('block');
  });

  it('never applies to Not applicable (a champion decision already), to a requirement below the blocking level, or with the site switch off', () => {
    expect(computeVerdict(input({ requirements: [unconfirmed({ status: 'NotApplicable' })] })).state).toBe('pass');
    expect(computeVerdict(input({ threats: [threat({ severity: 'Medium', likelihood: 3, impact: 3 })], requirements: [unconfirmed({ severity: 'Medium' })] })).state).toBe('pass');
    expect(computeVerdict(input({ requirements: [unconfirmed()], policy: { ...DEFAULT_SITE_POLICY, independentVerification: false } })).state).toBe('pass');
  });
});
