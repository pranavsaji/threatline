import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { RequirementStatus } from '@threatline/shared';
import type { fixedClock } from '../../../../packages/core/test/fakes/fixed-clock.js';
import { handleJob } from '../../src/consumers/review-consumer.js';
import { confirmVerification, setRequirementStatus } from '../../src/services/requirements-service.js';
import { readVerdict } from '../../src/services/verdict-service.js';
import { POLICY } from '../support/core-deps.js';
import { CHAMP, DEV, ISSUE, reviewed } from '../support/reviewed.js';

/**
 * Separation of duties (docs/VERIFICATION.md), as a property over any sequence of status changes and confirmations by
 * the gated developer (a tech lead here) and a champion, in the panel or through an agent: a confirmation exists only
 * while the requirement is Verified and stands for the last verification; any status change clears it; and the gate
 * passes on this requirement only with a champion behind it (or Not applicable, a champion's call).
 */

type Op =
  | { kind: 'status'; who: typeof DEV | typeof CHAMP; status: RequirementStatus; viaAgent: boolean }
  | { kind: 'confirm'; who: typeof DEV | typeof CHAMP };

const opArb: fc.Arbitrary<Op> = fc.oneof(
  {
    weight: 3,
    arbitrary: fc.record({
      kind: fc.constant<'status'>('status'),
      who: fc.constantFrom(DEV, CHAMP),
      status: fc.constantFrom<RequirementStatus>('Open', 'InProgress', 'Verified', 'Verified', 'NotApplicable', 'AcceptedRisk'),
      viaAgent: fc.boolean(),
    }),
  },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant<'confirm'>('confirm'), who: fc.constantFrom(DEV, CHAMP) }) },
);

async function setup() {
  const r = await reviewed();
  (r.t.deps.clock as ReturnType<typeof fixedClock>).set('2026-12-05T12:00:00Z');
  const { independentVerification: _off, ...defaults } = POLICY;
  await r.t.deps.config.setSite(defaults);
  for (const q of await r.reqs()) if (q.id !== r.req.id) await r.t.deps.requirements.upsert({ ...q, confirmedBy: { accountId: CHAMP, at: '2026-11-14T00:00:00.000Z' } });
  await handleJob(r.t.deps, { kind: 'verdict', issueId: ISSUE });
  const current = async () => (await r.reqs()).find((q) => q.id === r.req.id)!;
  const state = async () => ((await readVerdict(r.t.deps, ISSUE)) as { ok: true; value: { state: string } }).value.state;
  return { ...r, current, state };
}

describe('setRequirementStatus / confirmVerification properties', () => {
  it('any status change clears a confirmation; only a champion (in the panel) stands behind a verification; the gate follows', async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(opArb, { minLength: 1, maxLength: 6 }), async (ops) => {
        const s = await setup();
        for (const op of ops) {
          const before = await s.current();
          const viewer = { accountId: op.who, issueId: ISSUE };
          const r =
            op.kind === 'status'
              ? await setRequirementStatus(s.t.deps, viewer, { requirementId: s.req.id, status: op.status, ...(op.status === 'Verified' ? { evidence: { kind: 'pr' as const, ref: 'https://git.example/acme/pay/pull/7' } } : {}) }, { viaAgent: op.viaAgent })
              : await confirmVerification(s.t.deps, viewer, s.req.id);
          const after = await s.current();
          if (!r.ok) {
            expect(after, `${JSON.stringify(op)} failed (${r.error.code}) but changed the requirement`).toEqual(before);
            continue;
          }
          if (op.kind === 'status') {
            expect(after.status).toBe(op.status);
            if (op.status === 'Verified') {
              expect(after.verifiedBy).toBe(op.who);
              expect(after.verifiedAt).toBe('2026-12-05T12:00:00.000Z');
              // The change clears any earlier confirmation; only a champion's own verification in the panel is one.
              expect(!!after.confirmedBy).toBe(op.who === CHAMP && !op.viaAgent);
            } else {
              expect(after.confirmedBy).toBeUndefined();
              expect(after.evidence).toBeUndefined();
              expect(after.verifiedAt).toBeUndefined();
            }
          } else {
            expect(op.who).toBe(CHAMP);
            expect(after.status).toBe('Verified');
            expect(after.confirmedBy?.accountId).toBeDefined();
          }
          const passes = (after.status === 'Verified' && !!after.confirmedBy) || after.status === 'NotApplicable';
          expect(await s.state()).toBe(passes ? 'pass' : 'block');
        }
      }),
      { numRuns: 100 },
    );
  }, 120_000);
});
