import fc from 'fast-check';
import {
  SEVERITIES,
  severityRank,
  type Acceptance,
  type FixCheckRecord,
  type FixFinding,
  type Requirement,
  type Review,
  type Severity,
  type SitePolicy,
  type Threat,
} from '@threatline/shared';
import { DEFAULT_SITE_POLICY } from '../../src/policy.js';
import type { VerdictInput } from '../../src/verdict.js';

/**
 * Generators for the gate's property tests (docs/TESTING.md). Every generator draws from the whole of its schema's
 * space where the code under test can tell the values apart (all states, origins, severities, statuses), and from a
 * few fixed values where only equality matters (ids, fact ids, rule ids), so collisions that matter actually happen.
 */

/**
 * Settings for one property. `FC_SEED` (set by vitest.mutation.config.ts) fixes the seed, so a mutation run tests every
 * mutant against the same cases and its score is reproducible; `pnpm test` draws a fresh seed each run.
 */
const SEED = process.env.FC_SEED ? Number(process.env.FC_SEED) : undefined;
export const runs = (numRuns: number): { numRuns: number; seed?: number } => (SEED === undefined ? { numRuns } : { numRuns, seed: SEED });

export const NOW = new Date('2026-12-10T12:00:00.000Z');
export const PAST = '2026-12-01T00:00:00.000Z';
export const FUTURE = '2027-01-01T00:00:00.000Z';
/** Before INDEPENDENT_VERIFICATION_SINCE (2026-12-03) and after it. */
export const PRE_CUTOFF = '2026-11-20T00:00:00.000Z';
export const POST_CUTOFF = '2026-12-05T00:00:00.000Z';

export const severity = fc.constantFrom<Severity>(...SEVERITIES);
export const atLeast = (s: Severity) =>
  fc.constantFrom<Severity>(...SEVERITIES.filter((x) => severityRank(x) >= severityRank(s)));

const threatState = fc.constantFrom<Threat['state']>(
  'proposed',
  'accepted',
  'dismissed',
  'needs_human',
  'covered',
  'suppressed',
);
const origin = fc.constantFrom<Threat['origin']>('agent', 'baseline', 'pipeline');
export const FACTS = ['f1', 'f2', 'f3'] as const;
export const RULES = ['rule_1', 'rule_2'] as const;

const opt = <T>(a: fc.Arbitrary<T>) => fc.option(a, { nil: undefined });

/** Drops keys whose value is undefined, so `'k' in o` and spread behave as for a stored record. */
export const clean = <T extends object>(o: T): T =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;

export const threatArb = (id: string): fc.Arbitrary<Threat> =>
  fc
    .record({
      severity,
      state: threatState,
      origin,
      likelihood: fc.integer({ min: 1, max: 5 }),
      impact: fc.integer({ min: 1, max: 5 }),
      grounding: fc.constantFrom<Threat['grounding']>('supported', 'weak', 'unsupported'),
      verification: opt(fc.record({ keep: fc.boolean(), reason: fc.constantFrom('looks right', 'repeats T1') })),
      advisory: opt(
        fc
          .record({
            reason: fc.constant('advisory'),
            kind: opt(fc.constantFrom<'rules' | 'coverage' | 'single_run' | 'lens'>('rules', 'coverage', 'single_run', 'lens')),
          })
          .map(clean),
      ),
      foundBy: opt(fc.constantFrom<'gap_check' | 'coverage' | 'single_run' | 'lens'>('gap_check', 'coverage', 'single_run', 'lens')),
      dismissReason: opt(
        fc.constantFrom<NonNullable<Threat['dismissReason']>>('false_positive', 'unconfirmed', 'duplicate'),
      ),
      suppression: opt(
        fc
          .record({
            ruleId: fc.constantFrom(...RULES),
            reason: fc.constant('team rule'),
            expiresAt: fc.constantFrom(PAST, FUTURE),
            outcome: fc.constantFrom<'hidden' | 'blocking' | 'unhidden'>('hidden', 'blocking', 'unhidden'),
            restoreTo: opt(
              fc.constantFrom<'accepted' | 'needs_human' | 'proposed'>('accepted', 'needs_human', 'proposed'),
            ),
          })
          .map(clean),
      ),
      calibrated: fc.boolean(),
      calLikelihood: fc.integer({ min: 1, max: 5 }),
      calImpact: fc.integer({ min: 1, max: 5 }),
      facts: fc.uniqueArray(fc.constantFrom(...FACTS), { minLength: 1, maxLength: 2 }),
    })
    .map(({ facts, calibrated, calLikelihood, calImpact, ...o }) =>
      clean({
        // A calibrated threat was lowered by exactly one level from what the runs gave (verify.ts calibrate).
        ...(calibrated && o.severity !== 'Critical'
          ? {
              calibration: {
                from: SEVERITIES[severityRank(o.severity) + 1]!,
                likelihood: calLikelihood,
                impact: calImpact,
                reason: 'calibrated',
              },
            }
          : {}),
        id,
        reviewId: 'rev_1',
        stride: 'Tampering' as const,
        title: `Threat ${id}`,
        scenario: 'an attacker does something',
        component: 'payments',
        votes: 3,
        samples: 3,
        confidence: 1,
        citations: facts.map((factId) => ({ factId, quote: `quote ${factId}` })),
        mappings: [],
        plainLanguage: 'p',
        ...o,
      }),
    );

/** 0-6 threats with ids t0..tn. */
export const threatsArb = (max = 6): fc.Arbitrary<Threat[]> =>
  fc
    .integer({ min: 0, max })
    .chain((n) => (n === 0 ? fc.constant([]) : fc.tuple(...Array.from({ length: n }, (_, k) => threatArb(`t${k}`)))));

const evidenceArb = opt(
  fc.oneof(
    fc.record({
      kind: fc.constant<'ci'>('ci'),
      ref: fc.constant('https://ci/run/1'),
      commitSha: fc.constantFrom('a'.repeat(40), 'b'.repeat(40)),
      repo: fc.constantFrom('acme/pay', 'acme/web'),
      attester: fc.constant('dev'),
    }),
    fc.record({
      kind: fc.constant<'pr'>('pr'),
      ref: fc.constantFrom('https://git/acme/pay/pull/1', 'https://git/acme/pay/pull/2/files'),
      attester: fc.constant('dev'),
    }),
    fc.record({
      kind: fc.constantFrom<'manual' | 'test' | 'confluence'>('manual', 'test', 'confluence'),
      ref: fc.constant('note'),
      attester: fc.constant('dev'),
    }),
  ),
);

export const requirementArb = (threatId: string): fc.Arbitrary<Requirement> =>
  fc
    .record({
      severity,
      status: fc.constantFrom<Requirement['status']>(
        'Open',
        'InProgress',
        'Verified',
        'Verified',
        'Verified',
        'AcceptedRisk',
        'NotApplicable',
      ),
      confirmedBy: fc.option(fc.constant({ accountId: 'champ', at: POST_CUTOFF }), { nil: undefined, freq: 1 }),
      // 'champ' too: a champion's own verification, which confirms itself unless the site needs a second champion.
      verifiedBy: opt(fc.constantFrom('dev', 'champ')),
      verifiedAt: opt(fc.constantFrom(PRE_CUTOFF, POST_CUTOFF, POST_CUTOFF)),
      evidence: evidenceArb,
    })
    .map((o) =>
      clean({
        id: `req_${threatId}`,
        threatId,
        issueId: '10001',
        issueKey: 'PAY-1',
        title: 'Enforce it',
        criteria: [{ given: 'g', when: 'w', then: 't' }],
        asvsIds: [],
        ...o,
      }),
    );

export const acceptanceArb = (requirementId: string): fc.Arbitrary<Acceptance> =>
  fc
    .record({
      severity,
      state: fc.constantFrom<Acceptance['state']>('active', 'pending', 'expired', 'revoked', 'rejected'),
      expiresAt: fc.constantFrom(PAST, FUTURE),
    })
    .map((o) => ({
      id: `acc_${requirementId}`,
      requirementId,
      issueId: '10001',
      reason: 'r',
      controls: 'compensating controls',
      acceptedBy: 'lead',
      createdAt: PAST,
      ...o,
    }));

const findingArb = (requirementId: string): fc.Arbitrary<FixFinding> =>
  fc
    .constantFrom<FixFinding['verdict']>('fixed', 'partial', 'not_addressed', 'unclear')
    .map((verdict) => ({ requirementId, verdict, reason: 'r', quotes: [], testsNamed: 0, touchesHints: null }));

export const fixCheckArb = (requirementIds: readonly string[]): fc.Arbitrary<FixCheckRecord> =>
  fc
    .record({
      repo: fc.constantFrom('acme/pay', 'ACME/pay', 'acme/web'),
      commitSha: fc.constantFrom('a'.repeat(40), 'b'.repeat(40)),
      prUrl: opt(fc.constantFrom('https://git/acme/pay/pull/1', 'https://git/acme/pay/pull/2')),
      status: fc.constantFrom<FixCheckRecord['status']>('pending', 'done', 'failed'),
      requestedAt: fc.constantFrom('2026-12-10T11:50:00.000Z', '2026-12-10T10:00:00.000Z'),
      finishedAt: opt(fc.constantFrom(PRE_CUTOFF, POST_CUTOFF, '2026-12-08T00:00:00.000Z')),
      injectionSuspected: opt(fc.boolean()),
      findings: fc
        .subarray([...requirementIds])
        .chain((ids): fc.Arbitrary<FixFinding[]> => (ids.length === 0 ? fc.constant([]) : fc.tuple(...ids.map(findingArb)))),
      confirmations: fc
        .subarray([...requirementIds], { maxLength: Math.min(1, requirementIds.length) })
        .map((ids): FixCheckRecord['confirmations'] => ids.map((requirementId) => ({ requirementId, by: 'champ', at: POST_CUTOFF }))),
      covered: opt(fc.subarray([...requirementIds])),
    })
    .map((o) =>
      clean({
        issueId: '10001',
        issueKey: 'PAY-1',
        runUrl: 'https://ci/run',
        by: 'ci:tok',
        files: 1,
        omittedFiles: 0,
        ...o,
      }),
    );

export const reviewArb: fc.Arbitrary<Review> = fc
  .record({
    status: fc.oneof(
      { arbitrary: fc.constant<Review['status']>('ready'), weight: 12 },
      {
        arbitrary: fc.constantFrom<Review['status']>(
          'failed',
          'agent_timeout',
          'queued',
          'gathering',
          'awaiting_agent',
          'modeling',
        ),
        weight: 3,
      },
    ),
    failureReason: opt(fc.constantFrom('budget', 'schema')),
  })
  .map((o) =>
    clean({
      id: 'rev_1',
      issueId: '10001',
      issueKey: 'PAY-1',
      revision: 1,
      contextHash: 'h1',
      riskScore: 50,
      partial: false,
      promptVersion: 'v',
      modelIds: [],
      samplesExpected: 3,
      samplesReceived: 3,
      tokensIn: 0,
      tokensOut: 0,
      createdAt: PAST,
      updatedAt: PAST,
      ...o,
    }),
  );

export const policyArb: fc.Arbitrary<SitePolicy> = fc
  .record({
    blockAtOrAbove: severity,
    independentVerification: opt(fc.boolean()),
    requireSecondChampion: opt(fc.boolean()),
    warnOnly: fc.constantFrom<SitePolicy['warnOnly']>(
      [],
      [],
      [],
      [],
      [],
      [{ projectKey: 'PAY', since: '2026-12-05T00:00:00.000Z', until: '2026-12-15T00:00:00.000Z' }],
      [{ projectKey: 'PAY', since: PAST, until: '2026-12-02T00:00:00.000Z' }],
    ),
  })
  .map((o) => clean({ ...DEFAULT_SITE_POLICY, ...o }));

/**
 * A whole VerdictInput: a review (or none), threats with a requirement for most of them, acceptances for some, fix
 * checks, confirmations, break-glass, warn-only windows and suppression state, all drawn independently.
 */
export const verdictInputArb = (o: { fixChecks?: boolean } = {}): fc.Arbitrary<VerdictInput> =>
  threatsArb().chain((threats) =>
    fc
      .record({
        review: fc.option(reviewArb, { nil: null, freq: 15 }),
        currentContextHash: fc.constantFrom<string | null>('h1', 'h1', 'h1', 'h1', 'h1', 'h1', 'h1', 'h2', null),
        requirements: fc
          .tuple(...threats.map((t) => fc.option(requirementArb(t.id), { nil: null, freq: 4 })))
          .map((rs) => rs.filter((r): r is Requirement => r !== null)),
        policy: policyArb,
        championConfirmations: fc.subarray([
          { reviewId: 'rev_1', kind: 'review' as const },
          { reviewId: 'rev_1', kind: 'budget' as const },
          { reviewId: 'rev_0', kind: 'review' as const },
        ]),
        breakGlass: fc.constantFrom<VerdictInput['breakGlass']>(
          [],
          [],
          [],
          [],
          [],
          [],
          [{ issueId: '10001', until: FUTURE }],
          [{ issueId: '10001', until: PAST }],
          [{ issueId: '99999', until: FUTURE }],
        ),
        budgetPaused: fc.boolean(),
        injectionSuspected: fc.boolean(),
        activeSuppressions: opt(fc.subarray([...RULES]).map((x) => new Set<string>(x))),
      })
      .chain((r) =>
        fc
          .record({
            acceptances: fc
              .tuple(...r.requirements.map((q) => fc.option(acceptanceArb(q.id), { nil: null, freq: 2 })))
              .map((as) => as.filter((a): a is Acceptance => a !== null)),
            fixChecks:
              o.fixChecks === false
                ? fc.constant(undefined)
                : opt(fc.array(fixCheckArb(r.requirements.map((q) => q.id)), { maxLength: 2 })),
          })
          .map((rest) =>
            clean({ ...r, ...rest, threats, projectKey: 'PAY', now: NOW, panelUrl: 'https://site/browse/PAY-1' }),
          ),
      ),
  );
