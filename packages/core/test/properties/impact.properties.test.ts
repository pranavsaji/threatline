import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { severityRank, type Threat } from '@threatline/shared';
import { applyChangeImpact, type ChangeImpact } from '../../src/impact.js';
import { applySuppressions, gateThreats, unhidden } from '../../src/suppressions.js';
import { FACTS, NOW, RULES, runs, severity, threatsArb } from './arbitraries.js';

const RUNS = runs(1000);

const impactArb: fc.Arbitrary<ChangeImpact | null> = fc.option(
  fc.record({
    impact: fc.constantFrom<ChangeImpact['impact']>('none', 'security'),
    reason: fc.constantFrom('', 'only renames a label'),
  }),
  { nil: null },
);
const impactCase = threatsArb().chain((threats) =>
  fc.record({
    threats: fc.constant(threats),
    impact: impactArb,
    rules: fc.boolean(),
    quorum: fc.option(fc.boolean(), { nil: undefined }),
    injectionSuspected: fc.boolean(),
    triaged: fc.option(
      fc.subarray(threats.map((t) => t.id)).map((x) => new Set(x)),
      { nil: undefined },
    ),
    taintedFacts: fc.option(
      fc.subarray([...FACTS]).map((x) => new Set<string>(x)),
      { nil: undefined },
    ),
  }),
);

describe('applyChangeImpact properties (docs/REAL_EVAL.md, advisory threats)', () => {
  it('under suspected injection marks nothing advisory', () => {
    fc.assert(
      fc.property(impactCase, ({ threats, impact, ...o }) => {
        const r = applyChangeImpact(threats, impact, { ...o, injectionSuspected: true });
        r.threats.forEach((u, n) => {
          const t = threats[n]!;
          // Only a mark an earlier judgement set may be cleared; triaged and full-model threats are left exactly alone.
          if (o.triaged?.has(t.id) || t.foundBy === 'coverage') expect(u).toBe(t);
          else expect(u.advisory).toBeUndefined();
          expect({ ...u, advisory: undefined }).toEqual({ ...t, advisory: undefined });
        });
      }),
      RUNS,
    );
  });

  it('never relaxes a Critical threat, a triaged one, one not in force, or one waiting for a champion for any reason but doubt', () => {
    fc.assert(
      fc.property(impactCase, ({ threats, impact, ...o }) => {
        const r = applyChangeImpact(threats, impact, o);
        r.threats.forEach((u, n) => {
          const t = threats[n]!;
          if (o.triaged?.has(t.id) || t.foundBy === 'coverage') {
            expect(u).toBe(t);
            return;
          }
          if (!u.advisory) return;
          // An attacker-lens threat the verifier kept is listed for information at any severity, like the full model.
          if (u.advisory.kind === 'lens') {
            expect(t.foundBy).toBe('lens');
            expect(t.state).toBe('accepted');
            expect(t.origin).not.toBe('baseline');
            expect(o.injectionSuspected).toBe(false);
            return;
          }
          expect(u.severity).not.toBe('Critical');
          if (u.advisory.kind === 'single_run') {
            expect(t.foundBy).toBe('single_run');
            expect(t.state).toBe('accepted');
            expect(t.origin).not.toBe('baseline');
            expect(o.injectionSuspected).toBe(false);
            return;
          }
          const doubted =
            t.state === 'needs_human' &&
            t.verification?.keep === false &&
            t.grounding === 'supported' &&
            !t.citations.some((c) => o.taintedFacts?.has(c.factId));
          expect(t.state === 'accepted' || doubted).toBe(true);
          // The kind matches the origin: keyword rules are relaxed only as `rules`, AI threats only by the gap check.
          if (t.origin === 'baseline') {
            expect(u.advisory.kind).toBe('rules');
            expect(t.state).toBe('accepted');
            expect(t.verification?.keep).not.toBe(true);
            expect((o.quorum ?? o.rules) && !o.injectionSuspected).toBe(true);
          } else {
            expect(u.advisory.kind).toBeUndefined();
            expect(impact?.impact === 'none' && o.rules && !o.injectionSuspected).toBe(true);
          }
        });
      }),
      RUNS,
    );
  });

  it('is idempotent, and `changed` is exactly the threats it changed', () => {
    fc.assert(
      fc.property(impactCase, ({ threats, impact, ...o }) => {
        const once = applyChangeImpact(threats, impact, o);
        const twice = applyChangeImpact(once.threats, impact, o);
        expect(twice.threats).toEqual(once.threats);
        expect(twice.changed).toEqual([]);
        const differ = once.threats.filter((t, n) => t !== threats[n]);
        expect(once.changed).toEqual(differ);
        expect(once.threats.map((t) => t.id)).toEqual(threats.map((t) => t.id));
      }),
      RUNS,
    );
  });

  it('end to end: whatever it marks, gateThreats never stops counting a Critical, triaged or mismatched threat', () => {
    fc.assert(
      fc.property(impactCase, severity, ({ threats, impact, ...o }, blockAtOrAbove) => {
        const marked = applyChangeImpact(threats, impact, o).threats;
        const gated = gateThreats(marked, { blockAtOrAbove, now: NOW });
        gated.forEach((g, n) => {
          const t = threats[n]!;
          const relaxed = g.state === 'covered' && marked[n]!.state !== 'covered';
          if (!relaxed) return;
          if (t.foundBy === 'coverage') return; // listed for completeness, never gating, at any severity
          if (t.foundBy === 'lens' && marked[n]!.advisory?.kind === 'lens') return; // likewise, kept attacker-lens reads
          expect(t.severity).not.toBe('Critical');
          // A triaged threat keeps only a mark it already had; it never gains one here.
          if (o.triaged?.has(t.id)) expect(marked[n]).toBe(t);
        });
      }),
      RUNS,
    );
  });
});

const gateCase = threatsArb().chain((threats) =>
  fc.record({
    threats: fc.constant(threats),
    blockAtOrAbove: severity,
    activeRuleIds: fc.option(
      fc.subarray([...RULES]).map((x) => new Set<string>(x)),
      { nil: undefined },
    ),
    now: fc.constantFrom(NOW, new Date('2027-02-01T00:00:00.000Z')),
  }),
);

describe('gateThreats properties (suppressions and advisory marks at the gate)', () => {
  it('only ever moves a threat to `covered` (relaxed) or back to the state it had (restored), never mutating input', () => {
    fc.assert(
      fc.property(gateCase, ({ threats, ...o }) => {
        const before = structuredClone(threats);
        const g = gateThreats(threats, o);
        expect(threats).toEqual(before);
        g.forEach((u, n) => {
          const t = threats[n]!;
          expect({ ...u, state: t.state }).toEqual(t);
          if (u.state === t.state) return;
          if (t.state === 'suppressed') expect(u.state).toBe(t.suppression?.restoreTo ?? 'accepted');
          else expect(u.state).toBe('covered');
        });
      }),
      RUNS,
    );
  });

  it('never relaxes a Critical (except a full-model listing), nor an advisory mark of the wrong kind for its origin', () => {
    fc.assert(
      fc.property(gateCase, ({ threats, ...o }) => {
        gateThreats(threats, o).forEach((u, n) => {
          const t = threats[n]!;
          if (u.state !== 'covered' || t.state === 'covered') return;
          const a = t.advisory;
          expect(a).toBeDefined();
          if (a!.kind === 'coverage') {
            expect(t.foundBy).toBe('coverage');
            expect(t.state).toBe('accepted');
            return;
          }
          if (a!.kind === 'lens' && t.severity === 'Critical') {
            expect(t.foundBy).toBe('lens');
            expect(t.origin).not.toBe('baseline');
            expect(t.state).toBe('accepted');
            return;
          }
          expect(t.severity).not.toBe('Critical');
          expect(t.origin === 'baseline').toBe(a!.kind === 'rules');
          // A one-run or attacker-lens mark relaxes only a threat that stage raised (a forged mark relaxes nothing).
          if (a!.kind === 'single_run' || a!.kind === 'lens') expect(t.foundBy).toBe(a!.kind);
          if (t.state === 'needs_human') {
            expect(a!.kind).toBeUndefined();
            expect(t.verification?.keep).toBe(false);
            expect(t.grounding).toBe('supported');
          } else expect(t.state).toBe('accepted');
        });
      }),
      RUNS,
    );
  });

  it('a suppression is trusted only while it holds: hidden, below the threshold, unexpired, its rule active', () => {
    fc.assert(
      fc.property(gateCase, ({ threats, ...o }) => {
        gateThreats(threats, o).forEach((u, n) => {
          const t = threats[n]!;
          if (u.state !== 'suppressed') return;
          const s = t.suppression!;
          expect(s.outcome).toBe('hidden');
          expect(severityRank(t.severity)).toBeLessThan(severityRank(o.blockAtOrAbove));
          expect(Date.parse(s.expiresAt)).toBeGreaterThan(o.now.getTime());
          if (o.activeRuleIds) expect(o.activeRuleIds.has(s.ruleId)).toBe(true);
        });
      }),
      RUNS,
    );
  });

  it('a stricter threshold never hides more', () => {
    fc.assert(
      fc.property(gateCase, severity, ({ threats, ...o }, s) => {
        if (severityRank(s) > severityRank(o.blockAtOrAbove)) return;
        const loose = gateThreats(threats, o);
        const strict = gateThreats(threats, { ...o, blockAtOrAbove: s });
        strict.forEach((u, n) => {
          if (u.state === 'suppressed') expect(loose[n]!.state).toBe('suppressed');
        });
      }),
      RUNS,
    );
  });
});

describe('applySuppressions properties', () => {
  const ruleArb = fc.record({
    id: fc.constantFrom(...RULES),
    stride: fc.constant<Threat['stride']>('Tampering'),
    title: fc.constantFrom('Threat t0', 'Threat t1', 'Something else entirely'),
    component: fc.option(fc.constantFrom('payments', 'web'), { nil: undefined }),
    reason: fc.constant('team rule'),
    expiresAt: fc.constantFrom('2026-12-01T00:00:00.000Z', '2027-01-01T00:00:00.000Z'),
  });
  const case_ = fc.record({
    threats: threatsArb(),
    rules: fc.array(ruleArb, { maxLength: 3 }),
    blockAtOrAbove: severity,
    injectionSuspected: fc.boolean(),
    unhidden: fc.option(
      fc.subarray([...RULES]).map((x) => new Set<string>(x)),
      { nil: undefined },
    ),
  });

  it('hides only below the threshold, never under injection, and what it hides the gate keeps hidden', () => {
    fc.assert(
      fc.property(case_, ({ threats, rules, ...o }) => {
        const before = structuredClone(threats);
        const ts = structuredClone(threats);
        const hidden = applySuppressions(ts, rules, { ...o, now: NOW });
        if (o.injectionSuspected) expect(hidden.size).toBe(0);
        ts.forEach((u, n) => {
          const t = before[n]!;
          if (hidden.has(u.id)) {
            expect(severityRank(u.severity)).toBeLessThan(severityRank(o.blockAtOrAbove));
            expect(u.state).toBe('suppressed');
            expect(u.suppression?.restoreTo).toBe(t.state);
            expect(['accepted', 'needs_human', 'proposed']).toContain(t.state);
          } else expect(u.state).toBe(t.state);
        });
        const gated = gateThreats(ts, {
          blockAtOrAbove: o.blockAtOrAbove,
          now: NOW,
          activeRuleIds: new Set(rules.map((r) => r.id)),
        });
        gated.forEach((g) => {
          if (hidden.has(g.id)) expect(g.state).toBe('suppressed');
        });
        // A champion unhiding a threat gives back exactly the state it had.
        ts.forEach((u, n) => {
          if (hidden.has(u.id)) expect(unhidden(u).state).toBe(before[n]!.state);
        });
      }),
      RUNS,
    );
  });
});
