import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { severityRank, type Requirement, type Severity, type Threat, type Verdict } from '@threatline/shared';
import {
  combineVerdicts,
  computeVerdict,
  INDEPENDENT_VERIFICATION_SINCE,
  verdictLapsed,
  type VerdictInput,
} from '../../src/verdict.js';
import { fixHoldAll, fixShows } from '../../src/fix-check.js';
import { gateThreats } from '../../src/suppressions.js';
import { warnOnlyUntil } from '../../src/policy.js';
import {
  atLeast,
  FUTURE,
  NOW,
  PAST,
  POST_CUTOFF,
  requirementArb,
  runs,
  severity,
  threatArb,
  verdictInputArb,
} from './arbitraries.js';

/**
 * The gate's contract (docs/VERIFICATION.md, docs/FIX_CHECK.md, docs/ENGINE.md), written as a checklist independent of
 * computeVerdict's structure: everything that must be settled before Done or merge may pass. Each entry is one thing
 * still open. computeVerdict must pass (without leniency) exactly when this list is empty.
 */
function stillOpen(i: VerdictInput): string[] {
  const r = i.review;
  if (!r) return ['no review'];
  const out: string[] = [];
  const confirmed = (kind: 'review' | 'budget') =>
    i.championConfirmations.some((c) => c.reviewId === r.id && c.kind === kind);
  const budgetFailure = r.status === 'failed' && r.failureReason === 'budget';
  if (r.status !== 'ready' && !(budgetFailure && confirmed('budget'))) out.push(`review ${r.status}`);
  if (i.currentContextHash !== r.contextHash) out.push('stale');
  const threshold = severityRank(i.policy.blockAtOrAbove);
  const independent = i.policy.independentVerification !== false;
  const gated = gateThreats(i.threats, {
    blockAtOrAbove: i.policy.blockAtOrAbove,
    now: i.now,
    ...(i.activeSuppressions ? { activeRuleIds: i.activeSuppressions } : {}),
  });
  for (const t of gated) {
    if (severityRank(t.severity) < threshold) continue;
    if (t.state === 'needs_human' && !confirmed('review')) {
      out.push(`${t.id} needs a champion`);
      continue;
    }
    if (t.state !== 'accepted' && t.state !== 'needs_human') continue;
    const req = i.requirements.find((q) => q.threatId === t.id);
    if (!req) {
      out.push(`${t.id} has no requirement`);
      continue;
    }
    if (req.status === 'Verified' || req.status === 'NotApplicable') {
      if (fixHoldAll(i.fixChecks, req, i.now)) out.push(`${req.id} held by a fix check`);
      else if (
        req.status === 'Verified' &&
        independent &&
        // A champion's confirmation of their own verification counts only when the site does not need a second one.
        !(
          req.confirmedBy && !(i.policy.requireSecondChampion === true && req.confirmedBy.accountId === req.verifiedBy)
        ) &&
        req.verifiedAt &&
        req.verifiedAt >= INDEPENDENT_VERIFICATION_SINCE &&
        !fixShows(i.fixChecks, req, i.now)
      )
        out.push(`${req.id} verified by nobody independent`);
      continue;
    }
    const covered = i.acceptances.some(
      (a) =>
        a.requirementId === req.id &&
        a.state === 'active' &&
        i.now.getTime() < Date.parse(a.expiresAt) &&
        severityRank(req.severity) <= severityRank(a.severity),
    );
    if (!covered) out.push(`${req.id} is ${req.status}`);
  }
  return out;
}

const plainPass = (v: Verdict) => v.state === 'pass' && !v.overridden;
const glassUntil = (i: VerdictInput): number | null => {
  const target = i.issueId ?? i.review?.issueId;
  const live = i.breakGlass
    .filter((b) => b.issueId === target && i.now.getTime() < Date.parse(b.until))
    .map((b) => Date.parse(b.until));
  return target && live.length > 0 ? Math.max(...live) : null;
};

const RUNS = runs(1000);

describe('computeVerdict properties', () => {
  it('passes without leniency exactly when nothing is left open (safety and liveness)', () => {
    fc.assert(
      fc.property(verdictInputArb(), (i) => {
        const v = computeVerdict(i);
        const open = stillOpen(i);
        expect(plainPass(v), `open: ${open.join('; ')} reasons: ${v.reasons.map((x) => x.code).join(',')}`).toBe(
          open.length === 0,
        );
        expect(v.reasons.length === 0).toBe(plainPass(v));
      }),
      RUNS,
    );
  });

  it('with something open, only break-glass (flagged overridden) or warn-only (state warn) is lenient, and both carry an end time', () => {
    fc.assert(
      fc.property(verdictInputArb(), (i) => {
        if (stillOpen(i).length === 0) return;
        const v = computeVerdict(i);
        const glass = glassUntil(i);
        const warn = warnOnlyUntil(i.policy, i.projectKey, i.now);
        if (glass !== null) {
          expect(v).toMatchObject({ state: 'pass', overridden: true, validUntil: new Date(glass).toISOString() });
        } else if (warn) {
          expect(v.state).toBe('warn');
          expect(v.overridden).toBeUndefined();
          expect(v.validUntil).toBe(warn.toISOString());
        } else {
          expect(v.state).toBe('block');
          expect(v.overridden).toBeUndefined();
          expect(v.validUntil).toBeUndefined();
        }
        expect(v.reasons.length).toBeGreaterThan(0);
      }),
      RUNS,
    );
  });

  it('is deterministic and never mutates its input', () => {
    fc.assert(
      fc.property(verdictInputArb(), (i) => {
        const before = structuredClone({ ...i, activeSuppressions: undefined });
        const a = computeVerdict(i);
        expect(computeVerdict(i)).toEqual(a);
        expect({ ...i, activeSuppressions: undefined }).toEqual(before);
      }),
      runs(300),
    );
  });

  describe('monotonicity: more risk never turns a held verdict into a pass', () => {
    const held = (i: VerdictInput) => !plainPass(computeVerdict(i));

    it('adding an accepted threat at or above the threshold with no requirement, or an Open one', () => {
      fc.assert(
        fc.property(
          verdictInputArb(),
          threatArb('t_new'),
          requirementArb('t_new'),
          fc.boolean(),
          (i, t0, r0, withReq) => {
            const t: Threat = {
              ...t0,
              state: 'accepted',
              advisory: undefined,
              suppression: undefined,
              foundBy: undefined,
              severity: i.policy.blockAtOrAbove,
            };
            const req: Requirement = { ...r0, status: 'Open', severity: t.severity };
            const after: VerdictInput = {
              ...i,
              threats: [...i.threats, t],
              requirements: withReq ? [...i.requirements, req] : i.requirements,
            };
            if (held(i)) expect(held(after)).toBe(true);
            // An open blocking requirement holds the gate on its own.
            expect(held(after)).toBe(true);
          },
        ),
        RUNS,
      );
    });

    it('adding a needs_human threat at or above the threshold', () => {
      fc.assert(
        fc.property(verdictInputArb(), threatArb('t_new'), (i, t0) => {
          const t: Threat = {
            ...t0,
            state: 'needs_human',
            advisory: undefined,
            suppression: undefined,
            foundBy: undefined,
            severity: i.policy.blockAtOrAbove,
          };
          const after = { ...i, threats: [...i.threats, t] };
          // Confirmed by a champion it must still be resolved, and it has no requirement yet: held either way.
          expect(held(after)).toBe(true);
        }),
        RUNS,
      );
    });

    it('a stricter blocking threshold', () => {
      fc.assert(
        fc.property(verdictInputArb(), severity, (i, s) => {
          if (severityRank(s) > severityRank(i.policy.blockAtOrAbove)) return;
          const stricter = { ...i, policy: { ...i.policy, blockAtOrAbove: s } };
          if (held(i)) expect(held(stricter)).toBe(true);
        }),
        RUNS,
      );
    });

    it('withdrawing acceptances, champion confirmations, or an active suppression rule', () => {
      fc.assert(
        fc.property(
          verdictInputArb(),
          fc.constantFrom('acceptances', 'confirmations', 'rules', 'verification', 'second champion'),
          (i, what) => {
            const less: VerdictInput =
              what === 'acceptances'
                ? { ...i, acceptances: [] }
                : what === 'confirmations'
                  ? { ...i, championConfirmations: [] }
                  : what === 'rules'
                    ? { ...i, activeSuppressions: new Set() }
                    : what === 'verification'
                      ? { ...i, policy: { ...i.policy, independentVerification: true } }
                      : { ...i, policy: { ...i.policy, requireSecondChampion: true } };
            if (held(i)) expect(held(less)).toBe(true);
          },
        ),
        RUNS,
      );
    });

    it('suspected injection never relaxes the gate', () => {
      fc.assert(
        fc.property(verdictInputArb(), (i) => {
          if (held({ ...i, injectionSuspected: false })) expect(held({ ...i, injectionSuspected: true })).toBe(true);
        }),
        runs(300),
      );
    });
  });

  describe('separation of duties (docs/VERIFICATION.md)', () => {
    const gateInput = (i: VerdictInput, req: Requirement, t: Threat): VerdictInput => ({
      ...i,
      review: { ...i.review!, status: 'ready', failureReason: undefined },
      currentContextHash: 'h1',
      threats: [t],
      requirements: [req],
      acceptances: [],
      breakGlass: [],
      policy: { ...i.policy, warnOnly: [] },
    });

    it('a Verified blocking requirement nobody independent stands behind never passes; with the rule off it does', () => {
      fc.assert(
        fc.property(
          verdictInputArb({ fixChecks: false }),
          threatArb('t_sod'),
          requirementArb('t_sod'),
          atLeast('Low'),
          (i0, t0, r0, s) => {
            if (!i0.review) return;
            const t: Threat = {
              ...t0,
              state: 'accepted',
              advisory: undefined,
              suppression: undefined,
              foundBy: undefined,
              severity: s,
            };
            const req: Requirement = { ...r0, status: 'Verified', confirmedBy: undefined, verifiedAt: POST_CUTOFF };
            const base = gateInput(i0, req, t);
            const blocking = severityRank(s) >= severityRank(i0.policy.blockAtOrAbove);
            const on = computeVerdict({ ...base, policy: { ...base.policy, independentVerification: true } });
            const off = computeVerdict({ ...base, policy: { ...base.policy, independentVerification: false } });
            expect(on.reasons.some((x) => x.code === 'verification_unconfirmed')).toBe(blocking);
            expect(off.reasons.some((x) => x.code === 'verification_unconfirmed')).toBe(false);
            expect(plainPass(off)).toBe(true);
            expect(plainPass(on)).toBe(!blocking);
            // A champion's confirmation of someone else's verification, or a verification from before the rule
            // existed, counts.
            expect(
              plainPass(
                computeVerdict({
                  ...base,
                  requirements: [{ ...req, verifiedBy: 'dev', confirmedBy: { accountId: 'champ', at: POST_CUTOFF } }],
                }),
              ),
            ).toBe(true);
            expect(
              plainPass(
                computeVerdict({ ...base, requirements: [{ ...req, verifiedAt: '2026-12-02T23:59:59.999Z' }] }),
              ),
            ).toBe(true);
            expect(plainPass(computeVerdict({ ...base, requirements: [{ ...req, verifiedAt: undefined }] }))).toBe(
              true,
            );
            expect(
              plainPass(
                computeVerdict({ ...base, requirements: [{ ...req, verifiedAt: INDEPENDENT_VERIFICATION_SINCE }] }),
              ),
            ).toBe(!blocking || base.policy.independentVerification === false);
          },
        ),
        RUNS,
      );
    });

    it("a champion's self-confirmation counts unless the site needs a second champion; another champion's always does", () => {
      fc.assert(
        fc.property(
          verdictInputArb({ fixChecks: false }),
          threatArb('t_sod'),
          requirementArb('t_sod'),
          atLeast('Low'),
          (i0, t0, r0, s) => {
            if (!i0.review) return;
            const t: Threat = {
              ...t0,
              state: 'accepted',
              advisory: undefined,
              suppression: undefined,
              foundBy: undefined,
              severity: s,
            };
            const self: Requirement = {
              ...r0,
              status: 'Verified',
              verifiedBy: 'champ',
              confirmedBy: { accountId: 'champ', at: POST_CUTOFF },
              verifiedAt: POST_CUTOFF,
            };
            const base = {
              ...gateInput(i0, self, t),
              policy: { ...i0.policy, warnOnly: [], independentVerification: true },
            };
            const blocking = severityRank(s) >= severityRank(i0.policy.blockAtOrAbove);
            expect(
              plainPass(computeVerdict({ ...base, policy: { ...base.policy, requireSecondChampion: false } })),
            ).toBe(true);
            const strict = { ...base, policy: { ...base.policy, requireSecondChampion: true } };
            expect(plainPass(computeVerdict(strict))).toBe(!blocking);
            expect(computeVerdict(strict).reasons.some((x) => x.code === 'verification_unconfirmed')).toBe(blocking);
            // A second champion's confirmation, or a developer's verification a champion confirmed, counts either way.
            for (const req of [
              { ...self, confirmedBy: { accountId: 'champ2', at: POST_CUTOFF } },
              { ...self, verifiedBy: 'dev' },
            ])
              expect(plainPass(computeVerdict({ ...strict, requirements: [req] }))).toBe(true);
            // With separation of duties off, the strict rule has nothing to add.
            expect(
              plainPass(computeVerdict({ ...strict, policy: { ...strict.policy, independentVerification: false } })),
            ).toBe(true);
          },
        ),
        RUNS,
      );
    });

    it('with the rule off, a fix check can only hold a verified requirement, never release one', () => {
      fc.assert(
        fc.property(verdictInputArb(), (i0) => {
          const i = { ...i0, policy: { ...i0.policy, independentVerification: false } };
          if (plainPass(computeVerdict(i)))
            expect(plainPass(computeVerdict({ ...i, fixChecks: undefined }))).toBe(true);
        }),
        RUNS,
      );
    });

    it('with the rule on, a fix check releases nothing but an unconfirmed verification', () => {
      fc.assert(
        fc.property(verdictInputArb(), (i) => {
          if (!plainPass(computeVerdict(i))) return;
          const without = computeVerdict({ ...i, fixChecks: undefined });
          expect(without.reasons.every((x) => x.code === 'verification_unconfirmed')).toBe(true);
        }),
        RUNS,
      );
    });
  });
});

/**
 * Stored verdicts. combineVerdicts only ever combines verdicts computeVerdict just made (verdict-service), whose
 * validUntil is always an ISO time; an unreadable one makes it throw (RangeError) rather than pass, so its property
 * draws readable times only. verdictLapsed is also given an unreadable one.
 */
const verdictArbWith = (ends: readonly string[]): fc.Arbitrary<Verdict> =>
  fc
    .record({
      state: fc.constantFrom<Verdict['state']>('pass', 'warn', 'block'),
      overridden: fc.option(fc.constant(true as const), { nil: undefined }),
      validUntil: fc.option(fc.constantFrom(...ends), { nil: undefined }),
      blockingCount: fc.integer({ min: 0, max: 3 }),
      maxOpenSeverity: fc.option(severity, { nil: null }),
      reasons: fc.array(fc.constantFrom({ code: 'open_requirement' as const, message: 'm' }), { maxLength: 2 }),
    })
    .map((v) => ({ ...v, inheritedFrom: [], updatedAt: PAST }));
const verdictArb = verdictArbWith([PAST, FUTURE, '2026-12-20T00:00:00.000Z']);

describe('combineVerdicts / verdictLapsed properties', () => {
  it('a child never passes where it or a lenient ancestor blocks, and passes plainly only when every party does', () => {
    fc.assert(
      fc.property(
        verdictArb,
        fc.array(fc.record({ issueKey: fc.constantFrom('PAY-1', 'PAY-2'), verdict: verdictArb }), { maxLength: 3 }),
        (own, ancestors) => {
          const c = combineVerdicts(own, ancestors);
          if (own.state === 'block' || ancestors.some((a) => a.verdict.state === 'block'))
            expect(c.state).toBe('block');
          if (ancestors.every((a) => plainPass(a.verdict))) expect(c).toBe(own);
          if (plainPass(c)) expect(plainPass(own) && ancestors.every((a) => plainPass(a.verdict))).toBe(true);
          // Leniency carries the shortest end time of everyone lenient, and never outlives any of them.
          if (c.state !== 'block' && c !== own) {
            const ends = [own, ...ancestors.map((a) => a.verdict)]
              .filter((v) => v.state === 'warn' || v.overridden)
              .map((v) => Date.parse(v.validUntil!));
            expect(Date.parse(c.validUntil!)).toBe(Math.min(...ends));
          }
          expect(c.blockingCount).toBeGreaterThanOrEqual(own.blockingCount);
          const rank = (s: Severity | null) => (s === null ? -1 : severityRank(s));
          expect(rank(c.maxOpenSeverity)).toBeGreaterThanOrEqual(rank(own.maxOpenSeverity));
        },
      ),
      RUNS,
    );
  });

  it('only a lenient verdict lapses, and it lapses exactly at (or without a readable) validUntil', () => {
    fc.assert(
      fc.property(
        verdictArbWith([PAST, FUTURE, '2026-12-20T00:00:00.000Z', 'not a date']),
        fc.integer({ min: -5, max: 5 }),
        (v, days) => {
          const now = new Date(NOW.getTime() + days * 86_400_000);
          const lenient = v.state === 'warn' || v.overridden === true;
          const end = v.validUntil ? Date.parse(v.validUntil) : Number.NaN;
          expect(verdictLapsed(v, now)).toBe(lenient && (Number.isNaN(end) || now.getTime() >= end));
          if (lenient && v.validUntil && !Number.isNaN(end)) {
            expect(verdictLapsed(v, new Date(end))).toBe(true);
            expect(verdictLapsed(v, new Date(end - 1))).toBe(false);
          }
        },
      ),
      RUNS,
    );
  });
});
