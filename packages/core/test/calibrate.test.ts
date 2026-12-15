import { describe, expect, it } from 'vitest';
import type { Threat } from '@threatline/shared';
import { FittedVerifySchema, verifyPrompt } from '@threatline/prompts';
import { applyVerification, calibrate, DEFAULT_SITE_POLICY, engineVerify, severityOf } from '../src/index.js';
import { FakeLlm } from './fakes/fake-llm.js';

const threat = (o: Partial<Threat>): Threat => ({
  id: 'thr_x', reviewId: 'rev_1', stride: 'Tampering', title: 'T', scenario: 's', component: 'c', likelihood: 4, impact: 4, severity: 'High',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [{ factId: 'f1', quote: 'q' }],
  mappings: [], plainLanguage: 'p', verification: { keep: true, reason: 'Needs root on the node first.' }, ...o,
});
const opts = { rules: true, blockAtOrAbove: 'High' as const, tainted: false };

describe('severity calibration: the verifier may lower a severity by one level, never raise it', () => {
  it('lowers by at most one level, keeps likelihood and impact consistent, and records what it was', () => {
    const t = calibrate(threat({}), 'Low', opts);
    expect(t.severity).toBe('Medium');
    expect(severityOf(t.likelihood, t.impact)).toBe('Medium');
    expect(t.calibration).toEqual({ from: 'High', likelihood: 4, impact: 4, reason: 'Needs root on the node first.' });
  });

  it('never raises, and leaves a threat alone when the verifier agrees or says nothing', () => {
    const t = threat({ severity: 'Medium', likelihood: 3, impact: 3 });
    expect(calibrate(t, 'Critical', opts)).toBe(t);
    expect(calibrate(t, 'Medium', opts)).toBe(t);
    expect(calibrate(t, undefined, opts)).toBe(t);
  });

  it('Critical comes down to High only, so it still blocks', () => {
    const t = calibrate(threat({ severity: 'Critical', likelihood: 5, impact: 5 }), 'Low', opts);
    expect(t.severity).toBe('High');
    expect(severityOf(t.likelihood, t.impact)).toBe('High');
  });

  it('crossing below the blocking level needs a majority of the runs and a clean review (quorum, or rules); otherwise it stays at the blocking level', () => {
    expect(calibrate(threat({}), 'Medium', opts).severity).toBe('Medium');
    expect(calibrate(threat({}), 'Medium', { ...opts, rules: false }).severity).toBe('High');
    expect(calibrate(threat({}), 'Medium', { ...opts, rules: false }).calibration).toBeUndefined();
    expect(calibrate(threat({}), 'Medium', { ...opts, rules: false, quorum: false }).severity).toBe('High');
    // Fix 18: one of three runs failed, two answered. The verifier read the same quotes, so its severity counts.
    expect(calibrate(threat({ votes: 2, samples: 2 }), 'Medium', { ...opts, rules: false, quorum: true })).toMatchObject({ severity: 'Medium', calibration: { from: 'High' } });
    // Still one level at most, and Critical still stops at High.
    expect(calibrate(threat({}), 'Low', { ...opts, rules: false, quorum: true }).severity).toBe('Medium');
    expect(calibrate(threat({ severity: 'Critical', likelihood: 5, impact: 5 }), 'Low', { ...opts, rules: false, quorum: true }).severity).toBe('High');
    // A site that blocks at Medium: High to Medium stays blocking, so no guard is needed.
    expect(calibrate(threat({}), 'Medium', { ...opts, rules: false, blockAtOrAbove: 'Medium' }).severity).toBe('Medium');
  });

  it('nothing resting on a source flagged for injection is lowered', () => {
    expect(calibrate(threat({}), 'Medium', { ...opts, tainted: true }).severity).toBe('High');
  });

  it('is idempotent and reversible: it starts from the recorded severity, scores included', () => {
    const once = calibrate(threat({}), 'Medium', opts);
    expect(calibrate(once, 'Medium', opts)).toEqual(once);
    const back = calibrate(once, undefined, opts);
    expect([back.severity, back.likelihood, back.impact, back.calibration]).toEqual(['High', 4, 4, undefined]);
  });
});

describe('the verifier carries the severity through, and applyVerification uses it only on kept threats', () => {
  const kept = threat({ id: 'a', verification: undefined });
  const dropped = threat({ id: 'b', severity: 'Medium', likelihood: 3, impact: 3, verification: undefined });

  it('reads a severity in any case, drops an unknown one, and asks for it in the prompt', async () => {
    const parsed = FittedVerifySchema.safeParse({ verdicts: [{ id: 'T1', keep: true, reason: 'r', severity: 'medium' }, { id: 'T2', keep: true, reason: 'r', severity: 'extreme' }] });
    expect(parsed.success && parsed.data.verdicts.map((v) => v.severity)).toEqual(['Medium', undefined]);
    expect(verifyPrompt([], 'n').system).toContain('Never give a higher one');
    const llm = new FakeLlm({ verify: [JSON.stringify({ verdicts: [{ id: 'T1', keep: true, reason: 'Needs an admin account.', severity: 'Medium' }, { id: 'T2', keep: false, reason: 'generic', severity: 'Low' }] })] });
    const r = await engineVerify({ llm, policy: DEFAULT_SITE_POLICY }, [kept, dropped], { tokensIn: 0, tokensOut: 0, modelIds: new Set<string>() }, 'n', { rules: true });
    expect(r.ok && r.value).toEqual([
      { threatId: 'a', keep: true, reason: 'Needs an admin account.', severity: 'Medium' },
      { threatId: 'b', keep: false, reason: 'generic' },
    ]);
    if (!r.ok) return;
    const applied = applyVerification([kept, dropped], r.value, { injectionSuspected: false, blockAtOrAbove: 'High', rules: true });
    expect(applied.threats.map((t) => [t.id, t.state, t.severity, t.calibration?.from])).toEqual([
      ['a', 'accepted', 'Medium', 'High'],
      ['b', 'dismissed', 'Medium', undefined],
    ]);
  });

  it('without rules a blocking threat is not lowered below the blocking level', () => {
    const applied = applyVerification([kept], [{ threatId: 'a', keep: true, reason: 'r', severity: 'Low' }], { injectionSuspected: false, blockAtOrAbove: 'High', rules: false });
    expect(applied.threats[0]!.severity).toBe('High');
  });

  it('with a majority of the runs (quorum) a blocking threat may come below the blocking level (fix 18)', () => {
    const verdict = [{ threatId: 'a', keep: true, reason: 'Needs a cluster admin first.', severity: 'Medium' as const }];
    const applied = applyVerification([kept], verdict, { injectionSuspected: false, blockAtOrAbove: 'High', rules: false, quorum: true });
    expect([applied.threats[0]!.severity, applied.threats[0]!.calibration?.from]).toEqual(['Medium', 'High']);
    // A threat resting on a flagged source is never lowered, whatever the runs.
    const tainted = applyVerification([kept], verdict, { injectionSuspected: false, taintedFacts: new Set(['f1']), blockAtOrAbove: 'High', rules: false, quorum: true });
    expect(tainted.threats[0]!.severity).toBe('High');
  });

  it('under suspected injection nothing changes at all', () => {
    const applied = applyVerification([kept], [{ threatId: 'a', keep: true, reason: 'r', severity: 'Low' }], { injectionSuspected: true, blockAtOrAbove: 'High', rules: true });
    expect(applied.threats[0]!.severity).toBe('High');
  });
});
