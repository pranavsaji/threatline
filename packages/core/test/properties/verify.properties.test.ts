import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { severityRank, type Severity, type Threat } from '@threatline/shared';
import { applyVerification, calibrate, type Verdict4 } from '../../src/verify.js';
import { severityOf } from '../../src/threats/severity.js';
import { FACTS, runs, severity, threatArb, threatsArb } from './arbitraries.js';

const RUNS = runs(1000);
/** The severity the runs gave: calibrate always starts from it. */
const original = (t: Threat): Severity => t.calibration?.from ?? t.severity;
const rank = severityRank;

const calOpts = fc.record({ rules: fc.boolean(), quorum: fc.option(fc.boolean(), { nil: undefined }), blockAtOrAbove: severity, tainted: fc.boolean() });
const proposed = fc.option(severity, { nil: undefined });

describe('calibrate properties (docs/REAL_EVAL.md severity calibration)', () => {
  it('never raises severity above what the runs gave, and lowers it by at most one level', () => {
    fc.assert(
      fc.property(threatArb('t'), proposed, calOpts, (t, p, o) => {
        const c = calibrate(t, p, o);
        expect(rank(c.severity)).toBeLessThanOrEqual(rank(original(t)));
        expect(rank(c.severity)).toBeGreaterThanOrEqual(rank(original(t)) - 1);
        // Never below what the verifier proposed.
        if (p) expect(rank(c.severity)).toBeGreaterThanOrEqual(Math.min(rank(p), rank(original(t))));
      }),
      RUNS,
    );
  });

  it('is idempotent: calibrating again with the same answer changes nothing', () => {
    fc.assert(
      fc.property(threatArb('t'), proposed, calOpts, (t, p, o) => {
        const once = calibrate(t, p, o);
        expect(calibrate(once, p, o)).toEqual(once);
      }),
      RUNS,
    );
  });

  it('never lowers a threat resting on a flagged source, and with no (or no lower) proposal restores the original', () => {
    fc.assert(
      fc.property(threatArb('t'), proposed, calOpts, (t, p, o) => {
        const c = calibrate(t, p, { ...o, tainted: true });
        expect(c.severity).toBe(original(t));
        expect(c.calibration).toBeUndefined();
        const none = calibrate(t, undefined, o);
        expect(none.severity).toBe(original(t));
        expect(none.calibration).toBeUndefined();
        // Restored scores are the ones the runs gave.
        expect(none.likelihood).toBe(t.calibration?.likelihood ?? t.likelihood);
        expect(none.impact).toBe(t.calibration?.impact ?? t.impact);
      }),
      RUNS,
    );
  });

  it('without a majority of the runs (rules and quorum off) never takes a blocking threat below the blocking level', () => {
    fc.assert(
      fc.property(threatArb('t'), proposed, calOpts, (t, p, o) => {
        const c = calibrate(t, p, { ...o, rules: false, quorum: false });
        if (rank(original(t)) >= rank(o.blockAtOrAbove))
          expect(rank(c.severity)).toBeGreaterThanOrEqual(rank(o.blockAtOrAbove));
      }),
      RUNS,
    );
  });

  it('with a majority of the runs (quorum), the guard is the same as with every run (rules): fix 18', () => {
    fc.assert(
      fc.property(threatArb('t'), proposed, calOpts, (t, p, o) => {
        expect(calibrate(t, p, { ...o, rules: false, quorum: true })).toEqual(calibrate(t, p, { ...o, rules: true }));
      }),
      RUNS,
    );
  });

  it('a lowered threat records where it came from, and its likelihood and impact no longer score above it', () => {
    fc.assert(
      fc.property(threatArb('t'), proposed, calOpts, (t, p, o) => {
        const c = calibrate(t, p, o);
        if (c.severity === original(t)) {
          expect(c.calibration).toBeUndefined();
          return;
        }
        expect(c.calibration).toMatchObject({
          from: original(t),
          likelihood: t.calibration?.likelihood ?? t.likelihood,
          impact: t.calibration?.impact ?? t.impact,
        });
        expect(rank(severityOf(c.likelihood, c.impact))).toBeLessThanOrEqual(rank(c.severity));
        expect(c.likelihood).toBeLessThanOrEqual(c.calibration!.likelihood);
        expect(c.impact).toBeLessThanOrEqual(c.calibration!.impact);
        expect(c.likelihood).toBeGreaterThanOrEqual(1);
        expect(c.impact).toBeGreaterThanOrEqual(1);
      }),
      RUNS,
    );
  });
});

/** Verdicts for a random subset of the threats (and, sometimes, for ids that do not exist). */
const verdictsFor = (threats: readonly Threat[]): fc.Arbitrary<Verdict4[]> =>
  fc.subarray([...threats.map((t) => t.id), 'ghost']).chain((ids) =>
    ids.length === 0
      ? fc.constant([])
      : fc.tuple(
          ...ids.map((threatId) =>
            fc
              .record({
                keep: fc.boolean(),
                reason: fc.constantFrom('quotes support it', 'not in the design'),
                duplicateOf: fc.option(fc.constantFrom(...threats.map((t) => t.id), 'ghost'), { nil: undefined }),
                severity: fc.option(severity, { nil: undefined }),
              })
              .map((v) => ({ threatId, ...v })),
          ),
        ),
  );

const verifyCase = threatsArb().chain((threats) =>
  fc.record({
    threats: fc.constant(threats),
    verdicts: verdictsFor(threats),
    taintedFacts: fc.option(
      fc.subarray([...FACTS]).map((x) => new Set<string>(x)),
      { nil: undefined },
    ),
    blockAtOrAbove: fc.option(severity, { nil: undefined }),
    rules: fc.option(fc.boolean(), { nil: undefined }),
  }),
);

describe('applyVerification properties (Threatline Engine stage 4)', () => {
  it('under suspected injection changes nothing', () => {
    fc.assert(
      fc.property(verifyCase, ({ threats, verdicts, ...o }) => {
        const before = structuredClone(threats);
        const r = applyVerification(threats, verdicts, { ...o, injectionSuspected: true });
        expect(r.threats).toEqual(before);
        expect(r.changed).toEqual([]);
      }),
      RUNS,
    );
  });

  it('keeps every threat, in order, and never mutates its input', () => {
    fc.assert(
      fc.property(verifyCase, ({ threats, verdicts, ...o }) => {
        const before = structuredClone(threats);
        const r = applyVerification(threats, verdicts, { ...o, injectionSuspected: false });
        expect(r.threats.map((t) => t.id)).toEqual(threats.map((t) => t.id));
        expect(threats).toEqual(before);
        // `changed` is exactly the threats that differ.
        const differ = r.threats.filter((t, n) => JSON.stringify(t) !== JSON.stringify(threats[n])).map((t) => t.id);
        expect(new Set(r.changed.map((t) => t.id))).toEqual(new Set(differ));
        for (const c of r.changed) expect(r.threats.find((t) => t.id === c.id)).toEqual(c);
      }),
      RUNS,
    );
  });

  it('never removes an AI threat at or above the blocking level: it stays in force or goes to a champion', () => {
    fc.assert(
      fc.property(verifyCase, ({ threats, verdicts, ...o }) => {
        const r = applyVerification(threats, verdicts, { ...o, injectionSuspected: false });
        const block = rank(o.blockAtOrAbove ?? 'High');
        threats.forEach((t, n) => {
          const u = r.threats[n]!;
          if (t.origin === 'agent' && t.state === 'accepted' && rank(t.severity) >= block)
            expect(['accepted', 'needs_human']).toContain(u.state);
          // And never takes it below the blocking level without a complete, clean set of runs.
          if (t.state === 'accepted' && rank(original(t)) >= block && o.rules !== true)
            expect(rank(u.severity)).toBeGreaterThanOrEqual(Math.min(block, rank(t.severity)));
        });
      }),
      RUNS,
    );
  });

  it('never raises a severity, never lowers one resting on a flagged source, and never demotes such a threat', () => {
    fc.assert(
      fc.property(verifyCase, ({ threats, verdicts, ...o }) => {
        const r = applyVerification(threats, verdicts, { ...o, injectionSuspected: false });
        threats.forEach((t, n) => {
          const u = r.threats[n]!;
          expect(rank(u.severity)).toBeLessThanOrEqual(rank(original(t)));
          const tainted = t.citations.some((c) => o.taintedFacts?.has(c.factId));
          if (tainted && t.state === 'accepted') {
            expect(u.state).toBe('accepted');
            expect(rank(u.severity)).toBeGreaterThanOrEqual(rank(t.severity));
          }
          // A hidden gap-check candidate citing a flagged source never becomes active.
          if (tainted && t.foundBy === 'gap_check' && t.state === 'dismissed') expect(u.state).toBe('dismissed');
        });
      }),
      RUNS,
    );
  });

  it('touches only threats it judged (and covered threats whose cover is no longer in force)', () => {
    fc.assert(
      fc.property(verifyCase, ({ threats, verdicts, ...o }) => {
        const r = applyVerification(threats, verdicts, { ...o, injectionSuspected: false });
        const judged = new Set(verdicts.map((v) => v.threatId));
        threats.forEach((t, n) => {
          const u = r.threats[n]!;
          if (judged.has(t.id) || t.state === 'covered') return;
          expect(u).toEqual(t);
        });
        // Whatever is left covered is covered by a threat in force.
        const live = new Set(
          r.threats.filter((t) => t.state === 'accepted' || t.state === 'needs_human').map((t) => t.id),
        );
        for (const t of r.threats) if (t.state === 'covered') expect(t.coveredBy && live.has(t.coveredBy)).toBe(true);
      }),
      RUNS,
    );
  });

  it('without rules, the verifier never dismisses or hides a rule-based threat in force', () => {
    fc.assert(
      fc.property(verifyCase, ({ threats, verdicts, ...o }) => {
        const r = applyVerification(threats, verdicts, { ...o, rules: false, injectionSuspected: false });
        threats.forEach((t, n) => {
          // (A hidden gap-check candidate may still be activated: that only adds to what gates.)
          if (t.origin === 'baseline' && t.state === 'accepted') expect(r.threats[n]!.state).toBe('accepted');
        });
      }),
      RUNS,
    );
  });

  it('is idempotent on states: applying the same verdicts twice settles where once did', () => {
    fc.assert(
      fc.property(verifyCase, ({ threats, verdicts, ...o }) => {
        // A covered threat whose cover is gone comes back as accepted, and only then do its verdicts apply.
        if (threats.some((t) => t.state === 'covered')) return;
        const opts = { ...o, injectionSuspected: false };
        const once = applyVerification(threats, verdicts, opts).threats;
        const twice = applyVerification(once, verdicts, opts).threats;
        expect(twice.map((t) => [t.state, t.severity])).toEqual(once.map((t) => [t.state, t.severity]));
      }),
      RUNS,
    );
  });
});
