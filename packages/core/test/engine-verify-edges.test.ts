import { describe, expect, it } from 'vitest';
import type { Threat } from '@threatline/shared';
import { DEFAULT_SITE_POLICY, engineVerify } from '../src/index.js';
import { FakeLlm } from './fakes/fake-llm.js';

/** engineVerify's edges that mutation testing found unasserted (docs/TESTING.md). */

const threat = (o: Partial<Threat>): Threat => ({
  id: 'thr_x', reviewId: 'rev_1', stride: 'Tampering', title: 'T', scenario: 's', component: 'c', likelihood: 3, impact: 3, severity: 'Medium',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [{ factId: 'f1', quote: 'q' }],
  mappings: [], plainLanguage: 'p', ...o,
});
const usage = () => ({ tokensIn: 0, tokensOut: 0, modelIds: new Set<string>() });
const reply = (verdicts: object[]) => JSON.stringify({ verdicts });
const deps = (llm: FakeLlm) => ({ llm, policy: DEFAULT_SITE_POLICY });

describe('engineVerify edges', () => {
  it('makes no call when there is nothing to verify', async () => {
    const llm = new FakeLlm({});
    const r = await engineVerify(deps(llm), [threat({ state: 'needs_human' }), threat({ id: 'b', origin: 'baseline' })], usage(), 'n');
    expect(r).toEqual({ ok: true, value: [] });
    expect(llm.calls).toHaveLength(0);
  });

  it('lists gap-check candidates after the threats in force, and maps a duplicate back to its threat, never to itself', async () => {
    const gap = threat({ id: 'gap', foundBy: 'gap_check', state: 'dismissed', dismissReason: 'unconfirmed', title: 'Gap' });
    const a = threat({ id: 'a', title: 'Alpha' });
    const llm = new FakeLlm({
      verify: [
        reply([
          { id: 'T1', keep: true, reason: 'ok', severity: 'Low' },
          { id: 'T2', keep: false, reason: 'repeats T1', duplicateOf: 'T1' },
        ]),
      ],
    });
    const r = await engineVerify(deps(llm), [gap, a], usage(), 'n');
    expect(r.ok && r.value).toEqual([
      { threatId: 'a', keep: true, reason: 'ok', severity: 'Low' },
      { threatId: 'gap', keep: false, reason: 'repeats “Alpha”', duplicateOf: 'a' },
    ]);
    expect(llm.calls[0]!.user.indexOf('Alpha')).toBeLessThan(llm.calls[0]!.user.indexOf('Gap'));
    const self = new FakeLlm({ verify: [reply([{ id: 'T1', keep: false, reason: 'r', duplicateOf: 'T1', severity: 'Low' }])] });
    // A threat cannot repeat itself, and a rejected one gets no severity.
    expect(await engineVerify(deps(self), [a], usage(), 'n')).toEqual({ ok: true, value: [{ threatId: 'a', keep: false, reason: 'r' }] });
  });

  it('names threats by title for up to three-digit ids, leaving unknown ones', async () => {
    const many = Array.from({ length: 12 }, (_, n) => threat({ id: `t${n}`, title: `Title ${n + 1}` }));
    const llm = new FakeLlm({ verify: [reply(many.map((_, n) => ({ id: `T${n + 1}`, keep: true, reason: n === 0 ? 'see T12 and T99' : 'ok' })))] });
    const r = await engineVerify(deps(llm), many, usage(), 'n');
    expect(r.ok && r.value[0]!.reason).toBe('see “Title 12” and T99');
  });

  it('checks at most 80 threats in one call', async () => {
    const many = Array.from({ length: 85 }, (_, n) => threat({ id: `t${n}` }));
    const llm = new FakeLlm({ verify: [reply(Array.from({ length: 80 }, (_, n) => ({ id: `T${n + 1}`, keep: true, reason: 'ok' })))] });
    const r = await engineVerify(deps(llm), many, usage(), 'n');
    expect(r.ok && r.value.map((v) => v.threatId)).toEqual(many.slice(0, 80).map((t) => t.id));
  });

  it('fails when the model call fails, first time or on the repair', async () => {
    const a = threat({ id: 'a' });
    expect((await engineVerify(deps(new FakeLlm({})), [a], usage(), 'n')).ok).toBe(false);
    const short = new FakeLlm({ verify: [reply([])] });
    const r = await engineVerify(deps(short), [a, threat({ id: 'b' })], usage(), 'n');
    expect(r.ok).toBe(false);
    expect(short.calls).toHaveLength(2);
  });

  it('repairs an answer with an extra id even when the count matches, and one naming only strays', async () => {
    const a = threat({ id: 'a' });
    const b = threat({ id: 'b' });
    const stray = new FakeLlm({ verify: [reply([{ id: 'T1', keep: true, reason: 'ok' }, { id: 'T3', keep: true, reason: 'ok' }]), reply([{ id: 'T1', keep: true, reason: 'ok' }, { id: 'T2', keep: true, reason: 'ok' }])] });
    expect((await engineVerify(deps(stray), [a, b], usage(), 'n')).ok).toBe(true);
    expect(stray.calls[1]!.user).toContain('Your previous answer did not give exactly one verdict per threat. Missing: T2. Not in the list: T3. Return the full JSON again with exactly one verdict for each of T1, T2.');
    const extraOnly = new FakeLlm({ verify: [reply([{ id: 'T1', keep: true, reason: 'ok' }, { id: 'T9', keep: true, reason: 'ok' }]), reply([{ id: 'T1', keep: true, reason: 'ok' }])] });
    expect((await engineVerify(deps(extraOnly), [a], usage(), 'n')).ok).toBe(true);
    expect(extraOnly.calls[1]!.user).toContain('verdict per threat. Not in the list: T9. Return');
    const missingOnly = new FakeLlm({ verify: [reply([{ id: 'T1', keep: true, reason: 'ok' }]), reply([{ id: 'T1', keep: true, reason: 'ok' }, { id: 'T2', keep: true, reason: 'ok' }])] });
    await engineVerify(deps(missingOnly), [a, b], usage(), 'n');
    expect(missingOnly.calls[1]!.user).toContain('verdict per threat. Missing: T2. Return');
    const twice = new FakeLlm({ verify: [reply([{ id: 'T1', keep: true, reason: 'ok' }, { id: 'T9', keep: true, reason: 'ok' }]), reply([{ id: 'T1', keep: true, reason: 'ok' }, { id: 'T9', keep: true, reason: 'ok' }])] });
    const failed = await engineVerify(deps(twice), [a], usage(), 'n');
    expect(failed.ok).toBe(false);
    expect(!failed.ok && failed.error).toMatchObject({ code: 'schema', message: 'verifier must give one verdict per threat' });
  });
});
