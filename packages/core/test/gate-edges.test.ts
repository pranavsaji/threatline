import { describe, expect, it } from 'vitest';
import { generateKeyPair } from '@threatline/crypto';
import type { Threat, Verdict } from '@threatline/shared';
import { applyVerification, calibrate, combineVerdicts, DEFAULT_SITE_POLICY, engineVerify, parseChangeImpact, parseTrustedKeys, suggestSuppressions, unhidden, type DismissalRow } from '../src/index.js';
import { FakeLlm } from './fakes/fake-llm.js';

/** Edges of calibration, verification, leniency, suppressions and key parsing that mutation testing found unasserted (docs/TESTING.md). */

const threat = (o: Partial<Threat>): Threat => ({
  id: 'thr_x', reviewId: 'rev_1', stride: 'Tampering', title: 'T', scenario: 's', component: 'c', likelihood: 4, impact: 4, severity: 'High',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [{ factId: 'f1', quote: 'q' }], mappings: [], plainLanguage: 'p', ...o,
});
const v4 = (threatId: string, keep: boolean, o: object = {}) => ({ threatId, keep, reason: 'r', ...o });

describe('calibrate, exactly', () => {
  const opts = { rules: true, blockAtOrAbove: 'High' as const, tainted: false };
  it('lowers impact before likelihood, can reach Low, and records the verifier reason (empty when it gave none)', () => {
    expect(calibrate(threat({ verification: { keep: true, reason: 'only staff can reach it' } }), 'Medium', opts)).toMatchObject({
      severity: 'Medium', likelihood: 4, impact: 2, calibration: { from: 'High', likelihood: 4, impact: 4, reason: 'only staff can reach it' },
    });
    expect(calibrate(threat({ severity: 'Medium', likelihood: 3, impact: 3 }), 'Low', opts)).toMatchObject({ severity: 'Low', likelihood: 3, impact: 1, calibration: { from: 'Medium', reason: '' } });
    expect(calibrate(threat({ severity: 'Critical', likelihood: 5, impact: 5 }), 'High', opts)).toMatchObject({ severity: 'High', likelihood: 5, impact: 3 });
  });
});

describe('applyVerification, exactly', () => {
  it('keeps at most 300 characters of the verifier reason', () => {
    const r = applyVerification([threat({})], [{ ...v4('thr_x', true), reason: 'x'.repeat(350) }], { injectionSuspected: false });
    expect(r.threats[0]!.verification!.reason).toHaveLength(300);
  });

  it('a duplicate stands back only under a kept cover that is in force (accepted), never under itself', () => {
    const rule = threat({ id: 'rule', origin: 'baseline', severity: 'High' });
    const cover = (state: Threat['state']) => threat({ id: 'cov', state });
    const run = (c: Threat, t: Threat, rules = true) => applyVerification([c, t], [v4('cov', true), v4(t.id, false, { duplicateOf: 'cov' })], { injectionSuspected: false, rules, blockAtOrAbove: 'High' }).threats[1]!;
    expect(run(cover('accepted'), rule)).toMatchObject({ state: 'covered', coveredBy: 'cov' });
    expect(run(cover('needs_human'), rule).state).toBe('dismissed');
    const low = threat({ id: 'low', severity: 'Medium' });
    expect(run(cover('accepted'), low)).toMatchObject({ state: 'covered', coveredBy: 'cov' });
    expect(run(cover('needs_human'), low).state).toBe('dismissed');
    // A rule-based threat that says it repeats itself is dismissed, not covered by itself.
    expect(applyVerification([rule], [v4('rule', false, { duplicateOf: 'rule' })], { injectionSuspected: false, rules: true }).threats[0]!.state).toBe('dismissed');
    // A blocking AI threat sent to a champion names the threat it repeats, never itself.
    const big = threat({ id: 'big' });
    expect(applyVerification([big], [v4('big', false, { duplicateOf: 'big' })], { injectionSuspected: false }).threats[0]!.verification).toEqual({ keep: false, reason: 'r' });
  });

  it('a below-threshold duplicate never stands back under a cover resting on a flagged source', () => {
    const cov = threat({ id: 'cov', citations: [{ factId: 'f1', quote: 'q' }, { factId: 'bad', quote: 'q' }] });
    const low = threat({ id: 'low', severity: 'Medium', citations: [{ factId: 'f2', quote: 'q' }] });
    const r = applyVerification([cov, low], [v4('cov', true), v4('low', false, { duplicateOf: 'cov' })], { injectionSuspected: false, taintedFacts: new Set(['bad']) });
    expect(r.threats[1]!.state).toBe('dismissed');
  });

  it('only a kept threat in force is calibrated: not one sent to a champion, not a hidden candidate, not one with any flagged source; the default threshold is High', () => {
    const t = threat({});
    expect(applyVerification([t], [v4('thr_x', false, { severity: 'Medium' })], { injectionSuspected: false }).threats[0]).toMatchObject({ state: 'needs_human', severity: 'High' });
    const gap = threat({ foundBy: 'gap_check', state: 'dismissed', dismissReason: 'unconfirmed', citations: [{ factId: 'bad', quote: 'q' }] });
    expect(applyVerification([gap], [v4('thr_x', true, { severity: 'Medium' })], { injectionSuspected: false, taintedFacts: new Set(['bad']), rules: true }).threats[0]).toMatchObject({ state: 'dismissed', severity: 'High' });
    const two = threat({ citations: [{ factId: 'f1', quote: 'q' }, { factId: 'bad', quote: 'q' }] });
    expect(applyVerification([two], [v4('thr_x', true, { severity: 'Medium' })], { injectionSuspected: false, taintedFacts: new Set(['bad']), rules: true }).threats[0]!.severity).toBe('High');
    // Without a threshold given, High is the blocking level: without rules a High threat is not lowered below it.
    expect(applyVerification([t], [v4('thr_x', true, { severity: 'Medium' })], { injectionSuspected: false }).threats[0]!.severity).toBe('High');
    expect(applyVerification([t], [v4('thr_x', true, { severity: 'Medium' })], { injectionSuspected: false, rules: true }).threats[0]!.severity).toBe('Medium');
  });
});

describe('engineVerify repair note, exactly', () => {
  it('lists every missing id and at most ten stray ones', async () => {
    const ts = [threat({ id: 'a' }), threat({ id: 'b' }), threat({ id: 'c' })];
    const strays = Array.from({ length: 11 }, (_, n) => ({ id: `T${n + 10}`, keep: true, reason: 'ok' }));
    const llm = new FakeLlm({ verify: [JSON.stringify({ verdicts: [{ id: 'T1', keep: true, reason: 'ok' }, ...strays] }), JSON.stringify({ verdicts: ['T1', 'T2', 'T3'].map((id) => ({ id, keep: true, reason: 'ok' })) })] });
    await engineVerify({ llm, policy: DEFAULT_SITE_POLICY }, ts, { tokensIn: 0, tokensOut: 0, modelIds: new Set() }, 'n');
    expect(llm.calls[1]!.user).toContain('Missing: T2, T3. Not in the list: T10, T11, T12, T13, T14, T15, T16, T17, T18, T19. Return');
  });
});

describe('leniency, suppressions, parsing', () => {
  const v = (o: Partial<Verdict>): Verdict => ({ state: 'pass', blockingCount: 0, maxOpenSeverity: null, reasons: [], inheritedFrom: [], updatedAt: 't', ...o });
  it('one warn-only ancestor beside a break-glass one makes the child warn', () => {
    const r = combineVerdicts(v({}), [{ issueKey: 'W-1', verdict: v({ state: 'warn', validUntil: '2026-12-20T00:00:00.000Z' }) }, { issueKey: 'G-1', verdict: v({ overridden: true, validUntil: '2026-12-21T00:00:00.000Z' }) }]);
    expect(r.state).toBe('warn');
  });

  it('unhiding leaves a threat a rule matched but could not hide exactly as it was', () => {
    const t = threat({ suppression: { ruleId: 'r', reason: 'r', expiresAt: 'x', outcome: 'blocking' } });
    expect(unhidden(t)).toBe(t);
  });

  it('a suggested reason is at most 300 characters', () => {
    const d = (n: number): DismissalRow => ({
      threatId: `t${n}`, component: 'c', title: 'Reset endpoint can be flooded', stride: 'DenialOfService', actor: 'a', reason: 'already_mitigated',
      issueId: `i${n}`, issueKey: `${'VERYLONGPROJECTKEY'.repeat(4)}-${n}`, projectKey: 'P', at: `2026-11-0${n}T00:00:00.000Z`,
    });
    expect(suggestSuppressions([1, 2, 3, 4, 5, 6].map(d), [])[0]!.suggestedReason).toHaveLength(300);
  });

  it('a retire date needs two digits of day; a gap check verdict must follow its label directly', () => {
    const k = generateKeyPair();
    expect(parseTrustedKeys([`${k.publicKey} until=2026-12-1`])).toMatchObject({ ok: false, reason: 'until' });
    expect(parseChangeImpact('Change impact: unnone — x')).toBeNull();
  });
});
