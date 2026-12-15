import type { EpicModelDto, FactDto, PanelDto, SeenBeforeDto, Threat, ThreatDiffDto } from './types.js';
import { REQUIREMENT_CONTROLS_FIXTURE } from './compliance-fixtures.js';
import { DIAGRAM_FIXTURE } from './diagram-fixture.js';

const now = '2026-11-16T05:31:25.000Z';
const fact = (id: string, title: string, over: Partial<FactDto> = {}): FactDto => ({
  id, sourceType: 'jira_issue', title, url: '/browse/PAY-6', trust: 'untrusted', injectionSuspected: false, injectionReasons: [], origin: 'rest', ...over,
});
export const FACTS: FactDto[] = [
  fact('fact_meta', 'PAY-6 (Story)', { trust: 'trusted' }),
  fact('fact_body', 'PAY-6 Password reset by magic link'),
  fact('fact_page', 'Magic link design', { sourceType: 'confluence_page', url: 'https://example.atlassian.net/wiki/spaces/PAY/pages/1' }),
];

const threat = (i: number, over: Partial<Threat>): Threat => ({
  id: `thr_${i}`, reviewId: 'rev_66405_1', stride: 'Spoofing', title: 'Magic links never expire', scenario: 'An attacker who finds an old email reuses the sign-in link weeks later.',
  component: 'password reset', likelihood: 4, impact: 4, severity: 'High', votes: 3, samples: 3, grounding: 'supported', confidence: 0.9, state: 'accepted', origin: 'agent',
  citations: [{ factId: 'fact_body', quote: 'Tokens are stored in the users table and do not expire until used.' }],
  mappings: [{ framework: 'ASVS5', refId: 'V2.1.1' }, { framework: 'CWE', refId: 'CWE-640' }],
  plainLanguage: 'Someone could reuse an old sign-in link to take over an account.', ...over,
});

const UNSORTED: Threat[] = [
  threat(1, { component: 'Magic link service' }),
  threat(2, { component: 'Reset API', stride: 'InformationDisclosure', title: 'Reset page reveals which emails have accounts', severity: 'Medium', votes: 2, plainLanguage: 'Anyone can learn which email addresses are customers.', citations: [{ factId: 'fact_body', quote: 'The reset page is public and accepts any email address.' }], mappings: [{ framework: 'CWE', refId: 'CWE-204' }] }),
  threat(3, { component: 'Account settings', stride: 'ElevationOfPrivilege', title: 'Account takeover by changing the email after sign-in', severity: 'Critical', votes: 3, plainLanguage: 'A stolen link lets an attacker lock the real owner out for good.', citations: [{ factId: 'fact_body', quote: 'After sign-in the customer can change the email address and phone number on the account.' }] }),
  threat(4, { component: 'reset-api', origin: 'baseline', stride: 'DenialOfService', title: 'Reset endpoint can be flooded', severity: 'Low', votes: 0, plainLanguage: 'Someone could send thousands of reset emails.', grounding: 'weak', state: 'needs_human', citations: [{ factId: 'fact_page', quote: 'The reset page is public' }] }),
];

const RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 } as const;
/** Same order as the resolver: most severe first. */
export const THREATS: Threat[] = [...UNSORTED].sort((a, b) => RANK[b.severity] - RANK[a.severity]);

/** Sample house-rule results, on the finished review only: the check runs with the review (docs/HOUSE_RULES.md). */
const HOUSE_RULES_SAMPLE: NonNullable<PanelDto['houseRules']> = {
    results: [
      { ruleId: 'R1', rule: 'Sign-in links and tokens expire within 15 minutes.', status: 'not_met', quote: 'Customers sign in with a magic link sent to their email address.', factId: 'fact_body', reason: 'The design never says when the magic link expires.' },
      { ruleId: 'R2', rule: 'Changing an account email requires signing in again.', status: 'unclear', reason: 'The design does not say whether the customer re-authenticates first.', question: 'Does the customer sign in again before the email address changes?' },
      { ruleId: 'R3', rule: 'Public endpoints are rate limited.', status: 'not_met', quote: 'The reset page is public and accepts any email address.', factId: 'fact_body', reason: 'No rate limit on the public reset page.' },
      { ruleId: 'R4', rule: 'Refunds above $50 need a second human approval.', status: 'not_applicable', reason: 'No refunds in this change.' },
    ],
  };

const base: PanelDto = {
  issueId: '66405', issueKey: 'PAY-6',
  verdict: { state: 'block', reviewId: 'rev_66405_1', revision: 1, blockingCount: 2, maxOpenSeverity: 'Critical', reasons: [{ code: 'open_requirement', message: '2 open security requirements at High or above.', requirementIds: ['req_1', 'req_2'] }], inheritedFrom: [], updatedAt: now, panelUrl: '/browse/PAY-6' },
  review: { id: 'rev_66405_1', issueId: '66405', issueKey: 'PAY-6', revision: 1, status: 'ready', contextHash: 'h', riskScore: 72, partial: false, promptVersion: 'v1.1.0', modelIds: [], samplesExpected: 3, samplesReceived: 3, tokensIn: 0, tokensOut: 0, createdAt: '2026-11-16T05:30:43.000Z', updatedAt: now },
  threats: THREATS, threatsCursor: null, threatsTotal: THREATS.length, hiddenThreats: 0, covered: [], hiddenDiscarded: 0, hiddenRequirements: 0,
  discarded: [{ title: 'Quantum computers break the token', stride: 'InformationDisclosure', reason: 'unsupported_citation' }, { title: 'SQL injection in reset form', stride: 'Tampering', reason: 'low_votes' }],
  facts: FACTS,
  requirements: [
    { id: 'req_1', threatId: 'thr_3', issueId: '66405', issueKey: 'PAY-6', title: 'Re-authenticate before changing the account email', criteria: [{ given: 'a signed-in customer', when: 'they change the email address', then: 'they must re-enter a one-time code sent to the old address' }], asvsIds: ['V2.1.1'], severity: 'Critical', status: 'Open', createdAt: '2026-11-01T09:00:00.000Z' },
    { id: 'req_2', threatId: 'thr_1', issueId: '66405', issueKey: 'PAY-6', title: 'Magic links expire after 15 minutes', criteria: [{ given: 'a magic link', when: 'it is older than 15 minutes or already used', then: 'sign-in is refused' }], asvsIds: [], severity: 'High', status: 'Open', createdAt: '2026-11-16T05:31:25.000Z' },
  ],
  acceptances: [],
  viewerAccountId: 'acc-dev',
  acceptancePolicy: { maxExpiryDays: { Critical: 30, default: 90 }, techLeadMaxSeverity: 'Medium', championGroup: 'threatline-security-champions', techLeadGroup: 'threatline-tech-leads' },
  history: [{ revision: 1, createdAt: '2026-11-16T05:30:43.000Z', riskScore: 72, status: 'ready', added: 4, removed: 0 }],
  samples: { received: 3, expected: 3 },
  roles: ['viewer', 'developer'],
  threatModelPage: null,
  requirementControls: REQUIREMENT_CONTROLS_FIXTURE,
  // Generated from the layout (apps/core/test/services/diagram.test.ts keeps it in step: `pnpm vitest run -u`).
  diagram: DIAGRAM_FIXTURE,
};

const withReview = (o: Partial<NonNullable<PanelDto['review']>>, rest: Partial<PanelDto> = {}): PanelDto => ({ ...base, review: { ...base.review!, ...o }, ...rest });

/** Threatline's rule-based threats for PAY-6, as the gather finds them before any model call (the first look). */
const RULE_BASED: Threat[] = [
  threat(11, { origin: 'baseline', stride: 'Spoofing', title: 'Account takeover through weak authentication', component: 'authentication', severity: 'High', votes: 3, plainLanguage: 'Someone could log in as a customer using a stolen password or session.', citations: [{ factId: 'fact_body', quote: 'Customers sign in with a magic link sent to their email address.' }] }),
  threat(12, { origin: 'baseline', stride: 'InformationDisclosure', title: 'Personal data exposed to unauthorised users', component: 'customer data', severity: 'High', votes: 3, plainLanguage: 'Someone could see another customer’s personal details.', citations: [{ factId: 'fact_body', quote: 'After sign-in the customer can change the email address and phone number on the account.' }] }),
  threat(13, { origin: 'baseline', stride: 'DenialOfService', title: 'Public endpoint flooded with requests', component: 'public endpoint', severity: 'Medium', likelihood: 3, impact: 3, votes: 3, plainLanguage: 'Someone could flood the public reset page and slow it down for everyone.', citations: [{ factId: 'fact_body', quote: 'The reset page is public and accepts any email address.' }] }),
];

/**
 * A Threatline Engine review in its third stage, with the first look: what the panel shows seconds after a work item
 * is created (`?state=reviewing`; `?view=status&state=reviewing` for the context column).
 */
const reviewing: PanelDto = withReview(
  { status: 'awaiting_agent', samplesReceived: 1, riskScore: 34, modelIds: [] },
  {
    reviewMode: 'engine',
    threats: RULE_BASED,
    threatsTotal: RULE_BASED.length,
    discarded: [],
    requirements: [],
    requirementControls: {},
    history: [{ revision: 1, createdAt: '2026-11-16T05:30:43.000Z', riskScore: 34, status: 'awaiting_agent', added: 3, removed: 0 }],
    samples: { received: 1, expected: 3 },
    verdict: { ...base.verdict!, blockingCount: 0, maxOpenSeverity: null, reasons: [{ code: 'agent_missing', message: 'Review in progress (1 of 3 agent runs received).' }] },
    firstLook: { risks: RULE_BASED.length, threats: RULE_BASED, hidden: 0, stage: { n: 3, of: 6, name: 'Independent AI runs, 1 of 3 done' } },
  },
);

/**
 * The epic PAY-5 ("Customer account security"), whose stories are PAY-6 (the magic-link sign-in of `ready`) and PAY-7
 * (changing the account email). `?state=epic`: the epic's own review passes; its panel offers the epic threat model.
 */
const epic: PanelDto = {
  ...base,
  issueId: '66404',
  issueKey: 'PAY-5',
  isEpic: true,
  verdict: { ...base.verdict!, reviewId: 'rev_66404_1', state: 'pass', blockingCount: 0, maxOpenSeverity: null, reasons: [], panelUrl: '/browse/PAY-5' },
  review: { ...base.review!, id: 'rev_66404_1', issueId: '66404', issueKey: 'PAY-5', riskScore: 38 },
  threats: [THREATS.find((t) => t.id === 'thr_2')!],
  threatsTotal: 1,
  requirements: [],
  requirementControls: {},
  discarded: [],
  history: [{ revision: 1, createdAt: '2026-11-16T05:30:43.000Z', riskScore: 38, status: 'ready', added: 1, removed: 0 }],
};

/** `panel.epic` for PAY-5 (docs/EPIC.md): two stories the viewer can see, one they cannot, one not reviewed yet. */
export const EPIC_MODEL_FIXTURE: EpicModelDto = {
  issueId: '66404',
  issueKey: 'PAY-5',
  items: [
    { issueId: '66404', issueKey: 'PAY-5', summary: 'Customer account security', issueType: 'Epic', status: 'In Progress', epic: true, gate: 'pass', reviewStatus: 'ready', riskScore: 38, openRequirements: 0, openThreats: 0, hiddenThreats: 0 },
    { issueId: '66405', issueKey: 'PAY-6', summary: 'Password reset by magic link', issueType: 'Story', status: 'In Progress', gate: 'block', reviewStatus: 'ready', riskScore: 72, openRequirements: 2, openThreats: 4, hiddenThreats: 0 },
    { issueId: '66406', issueKey: 'PAY-7', summary: 'Change the account email', issueType: 'Story', status: 'To Do', gate: 'stale', reviewStatus: 'ready', riskScore: 64, openRequirements: 1, openThreats: 2, hiddenThreats: 1 },
    { issueId: '66407', issueKey: 'PAY-8', summary: 'Sign-in audit trail', issueType: 'Story', status: 'To Do', gate: 'not_reviewed', reviewStatus: null, riskScore: null, openRequirements: 0, openThreats: 0, hiddenThreats: 0 },
  ],
  threats: [
    { id: 'thr_3', title: 'Account takeover by changing the email after sign-in', stride: 'ElevationOfPrivilege', severity: 'Critical', component: 'Account settings', plainLanguage: 'A stolen link lets an attacker lock the real owner out for good.', cwes: ['CWE-620'], waiting: false, items: [{ issueKey: 'PAY-6', ref: 'T-1' }, { issueKey: 'PAY-7', ref: 'T-1' }], reason: 'same CWE-620; shared words: account, email, takeover' },
    { id: 'thr_1', title: 'Magic links never expire', stride: 'Spoofing', severity: 'High', component: 'Magic link service', plainLanguage: 'Someone could reuse an old sign-in link to take over an account.', cwes: ['CWE-640'], waiting: false, items: [{ issueKey: 'PAY-6', ref: 'T-2' }] },
    { id: 'thr_2', title: 'Reset page reveals which emails have accounts', stride: 'InformationDisclosure', severity: 'Medium', component: 'Reset API', plainLanguage: 'Anyone can learn which email addresses are customers.', cwes: ['CWE-204'], waiting: false, items: [{ issueKey: 'PAY-6', ref: 'T-3' }, { issueKey: 'PAY-7', ref: 'T-2' }], reason: 'same title and STRIDE category' },
    { id: 'thr_4', title: 'Reset endpoint can be flooded', stride: 'DenialOfService', severity: 'Low', component: 'reset-api', plainLanguage: 'Someone could send thousands of reset emails.', cwes: [], waiting: true, items: [{ issueKey: 'PAY-6', ref: 'T-4' }] },
  ],
  totals: { Critical: 1, High: 1, Medium: 1, Low: 1 },
  blockers: { epic: { gate: 'pass', reasons: [] }, children: ['PAY-6', 'PAY-7'] },
  hiddenChildren: 1,
  hiddenThreats: 1,
  capped: false,
  cap: 100,
};

export const FIXTURES: Record<string, PanelDto> = {
  ready: { ...base, houseRules: HOUSE_RULES_SAMPLE },
  epic,
  // A change with no security impact (core/impact.ts): the threats are listed for information and the gate passes.
  advisory: {
    ...base,
    roles: ['viewer', 'developer', 'champion'],
    verdict: { ...base.verdict!, state: 'pass', blockingCount: 0, maxOpenSeverity: null, reasons: [] },
    requirements: [],
    // Only accepted, non-Critical AI threats become advisory (core/impact.ts).
    threats: THREATS.filter((t) => t.origin === 'agent' && t.state === 'accepted' && t.severity !== 'Critical').map((t) => ({ ...t, advisory: { reason: 'No security impact found in this change: "rename the Password field label" only changes on-screen text.' } })),
    threatsTotal: 2,
  },
  // A keyword rule fired, and the AI runs that read the design did not raise it (core/impact.ts, kind `rules`): listed
  // for information with the minor threats, gating nothing.
  keywordOnly: {
    ...base,
    threats: [
      ...THREATS.filter((t) => t.origin === 'agent'),
      threat(14, { origin: 'baseline', stride: 'Spoofing', title: 'Account takeover through weak authentication', component: 'authentication', severity: 'High', votes: 0, plainLanguage: 'Someone could log in as a customer using a stolen password or session.', citations: [{ factId: 'fact_body', quote: "Rename the field label 'Password' to 'Passphrase'." }], advisory: { kind: 'rules', reason: "Raised only by Threatline's keyword rules: the AI runs that read the design did not raise it, and the verifier did not confirm it." } }),
    ],
  },
  // The full threat model (core/coverage.ts): STRIDE per element, listed for completeness in its own section, never gating.
  fullModel: {
    ...base,
    threats: [
      ...THREATS,
      threat(15, { stride: 'Tampering', title: 'Magic-link emails can be rewritten by anyone with access to the mail provider account', component: 'email provider', severity: 'High', likelihood: 3, impact: 4, votes: 1, samples: 1, foundBy: 'coverage', plainLanguage: 'Someone who controls the email provider account could send customers sign-in links of their choosing.', citations: [{ factId: 'fact_body', quote: 'Customers sign in with a magic link sent to their email address.' }], advisory: { kind: 'coverage', reason: 'From the full threat model of the design: listed for completeness, it does not block Done or merge.' } }),
      threat(16, { stride: 'Repudiation', title: 'No record of which address an account email was changed from', component: 'account settings', severity: 'Medium', likelihood: 3, impact: 3, votes: 1, samples: 1, foundBy: 'coverage', plainLanguage: 'After an account email change, nobody can tell what the old address was or who changed it.', citations: [{ factId: 'fact_body', quote: 'After sign-in the customer can change the email address and phone number on the account.' }], advisory: { kind: 'coverage', reason: 'From the full threat model of the design: listed for completeness, it does not block Done or merge.' } }),
    ],
  },
  // Two-person break-glass (docs/ROLES.md): an administrator asked for an override; a champion (the viewer) confirms it.
  breakGlassPending: {
    ...base,
    roles: ['viewer', 'developer', 'champion'],
    viewerAccountId: 'acc-champ',
    breakGlassPending: [{ requestId: 'bg_00000000-0000-4000-8000-000000000001', requestedBy: 'acc-admin', reason: 'Payment outage fix must ship tonight; the owner is on call and the HMAC check lands tomorrow.', hours: 4, at: '2026-12-05T18:20:00.000Z' }],
  },
  // An approval rule that needs two different approvers (docs/ROLES.md): one champion approved; the viewer, another champion, can approve.
  twoApprovals: {
    ...base,
    roles: ['viewer', 'champion'],
    viewerAccountId: 'acc-champ-2',
    acceptances: [
      {
        id: 'acc_two', requirementId: base.requirements[0]!.id, issueId: base.issueId, severity: 'Critical', reason: 'Ship behind the feature flag while the vendor patch lands.', controls: 'Feature flag off for EU merchants; WAF rule on /refunds',
        acceptedBy: 'acc-dev', createdAt: '2026-12-05T09:00:00.000Z', expiresAt: '2026-12-19T09:00:00.000Z', state: 'pending', approvalsNeeded: 2, approvals: ['acc-champ'],
      },
    ],
  },
  // Separation of duties (docs/VERIFICATION.md): a developer marked a High requirement Verified with a PR link; it waits
  // for a security champion's confirmation (the viewer is one, so the Confirm verified button shows).
  verificationHeld: (() => {
    const req = { ...base.requirements[0]!, status: 'Verified' as const, verifiedBy: 'acc-dev', evidence: { kind: 'pr' as const, ref: 'https://bitbucket.org/acme/payments/pull-requests/42', attester: 'acc-dev' } };
    return {
      ...base,
      roles: ['viewer', 'developer', 'champion'],
      requirements: [req, ...base.requirements.slice(1)],
      verdict: {
        ...base.verdict!,
        reasons: [{ code: 'verification_unconfirmed' as const, message: "1 verified requirement at High or above needs a security champion to confirm it, or CI to send the pull request's change so the fix check can show it is fixed.", requirementIds: [req.id] }, ...base.verdict!.reasons],
      },
    };
  })(),
  // The verifier lowered a threat's severity by one level (core/verify.ts `calibrate`): it says so, and why.
  calibrated: {
    ...base,
    threats: THREATS.map((t) =>
      t.severity === 'Medium' && t.origin === 'agent'
        ? { ...t, severity: 'Low' as const, impact: 2, calibration: { from: 'Medium' as const, likelihood: t.likelihood, impact: t.impact, reason: 'Only says whether an address has an account; the reset page sends nothing else, so the harm is small.' } }
        : t,
    ),
  },
  // A threat the verifier called a repeat of thr_1: folded under it, one click merges it (panel/fold-repeats.ts).
  repeats: {
    ...base,
    roles: ['viewer', 'developer', 'champion'],
    threats: [
      ...THREATS,
      threat(5, {
        title: 'Sign-in links stay valid indefinitely',
        plainLanguage: 'A sign-in link found in an old email still works.',
        state: 'needs_human',
        votes: 2,
        verification: { keep: false, reason: 'Repeats “Magic links never expire”: same reuse of a non-expiring link.', duplicateOf: 'thr_1' },
      }),
    ],
    threatsTotal: THREATS.length + 1,
  },
  not_reviewed: { ...base, review: null, verdict: { ...base.verdict!, reasons: [{ code: 'no_review', message: 'Threatline has not reviewed this work item yet.' }] }, threats: [], threatsTotal: 0, discarded: [], facts: [], requirements: [], history: [], samples: { received: 0, expected: 0 } },
  reviewing,
  in_progress: withReview({ status: 'awaiting_agent', samplesReceived: 1, riskScore: 40 }, { samples: { received: 1, expected: 3 }, verdict: { ...base.verdict!, reasons: [{ code: 'agent_missing', message: 'Review in progress (1 of 3 agent runs received).' }] } }),
  partial: withReview({ partial: true }),
  failed: withReview({ status: 'failed', failureReason: 'context_unavailable' }, { verdict: { ...base.verdict!, reasons: [{ code: 'review_failed', message: 'The security review failed.', action: { label: 'Re-run review', href: '?rerun=1' } }] } }),
  timeout: withReview({ status: 'agent_timeout', samplesReceived: 1 }, { samples: { received: 1, expected: 3 }, verdict: { ...base.verdict!, reasons: [{ code: 'agent_missing', message: 'The AI review did not arrive in time, so the review is incomplete.' }] } }),
  budget: withReview({ status: 'failed', failureReason: 'budget' }, { verdict: { ...base.verdict!, reasons: [{ code: 'budget_paused', message: 'Reviews are paused at the AI budget. A security champion can confirm this work item.' }] } }),
  injection: { ...base, facts: FACTS.map((f) => (f.id === 'fact_page' ? { ...f, injectionSuspected: true, injectionReasons: ['ai_directive'] } : f)) },
  stale: { ...base, verdict: { ...base.verdict!, reasons: [...base.verdict!.reasons, { code: 'review_stale', message: 'The design or linked work changed since the last review.', action: { label: 'Re-run review', href: '?rerun=1' } }] } },
  revised: withReview({ revision: 2 }, { history: [{ revision: 1, createdAt: '2026-11-16T05:30:43.000Z', riskScore: 60, status: 'ready', added: 2, removed: 0 }, { revision: 2, createdAt: '2026-11-17T09:12:00.000Z', riskScore: 72, status: 'ready', added: 2, removed: 0 }] }),
  /** An incident on the component reopened the review (docs/INCIDENTS.md). */
  reopened: withReview({ revision: 2 }, { history: [{ revision: 1, createdAt: '2026-11-16T05:30:43.000Z', riskScore: 60, status: 'ready', added: 2, removed: 0 }, { revision: 2, createdAt: '2026-11-21T09:12:00.000Z', riskScore: 72, status: 'ready', added: 2, removed: 0, reopenedBy: { incidentKey: 'PAY-9', components: ['Payments API'], linked: false, at: '2026-11-21T09:11:00.000Z' } }] }),
  pass: { ...base, verdict: { ...base.verdict!, state: 'pass', blockingCount: 0, maxOpenSeverity: null, reasons: [] }, requirements: base.requirements.map((r) => ({ ...r, status: 'Verified' as const, verifiedBy: 'acc-dev', evidence: { kind: 'pr' as const, ref: 'https://bitbucket.org/acme/payments/pull-requests/42', attester: 'acc-dev' } })) },
  // Fix check (docs/FIX_CHECK.md): CI verified both; the change fixes one and only pretends to fix the other.
  fix_check: {
    ...base,
    verdict: { ...base.verdict!, state: 'block', blockingCount: 1, maxOpenSeverity: 'Critical', reasons: [{ code: 'fix_unconfirmed', message: 'The pull request does not show it fixes 1 verified requirement. A security champion must confirm it, or the developer fixes and pushes again.', requirementIds: ['req_1'] }] },
    roles: ['viewer', 'developer', 'champion'],
    requirements: base.requirements.map((r) => ({ ...r, status: 'Verified' as const, verifiedBy: 'ci:tok_1', evidence: { kind: 'ci' as const, ref: 'https://bitbucket.org/acme/payments-service/pipelines/results/42', note: '2 test(s) passed', commitSha: '4f1c2a9be03d5e6f7a8b9c0d1e2f3a4b5c6d7e8f', repo: 'acme/payments-service', attester: 'ci:tok_1' } })),
    fixChecks: [{
      issueId: '66405', issueKey: 'PAY-6', repo: 'acme/payments-service', commitSha: '4f1c2a9be03d5e6f7a8b9c0d1e2f3a4b5c6d7e8f', prUrl: 'https://bitbucket.org/acme/payments-service/pull-requests/7',
      runUrl: 'https://bitbucket.org/acme/payments-service/pipelines/results/42', status: 'done', requestedAt: now, finishedAt: now, model: 'claude-opus-5', promptVersion: 'fix-v1.0.0', files: 4, omittedFiles: 1,
      findings: [
        {
          requirementId: 'req_1', verdict: 'not_addressed', reason: 'changeEmail() still updates the address straight away; the new test only checks that the endpoint answers 200.', quotes: [],
          missing: 'A one-time code sent to the old address, checked before the email changes.', testsNamed: 2, touchesHints: true,
          suggestion: {
            summary: 'Require a one-time code from the old address before saving the new one',
            code: "export async function changeEmail(user: User, next: string, code: string) {\n  if (!(await otp.verify(user.email, code))) throw new HttpError(403, 'Enter the code we sent to your current address');\n  await users.update(user.id, { email: next });\n  await audit.log('email.changed', { userId: user.id });\n}\n\nit('[req_1] refuses a change without the code from the old address', async () => {\n  await expect(changeEmail(alice, 'evil@example.com', '000000')).rejects.toThrow('403');\n});",
          },
        },
        {
          requirementId: 'req_2', verdict: 'fixed', reason: 'consumeMagicLink() refuses links older than 15 minutes and deletes each link on first use.', testsNamed: 1, touchesHints: true,
          quotes: [
            { path: 'src/auth/magic-link.ts', line: 41, text: 'if (Date.now() - link.createdAt > 15 * 60_000) throw new HttpError(401, "This link has expired");' },
            { path: 'src/auth/magic-link.ts', line: 43, text: 'await links.delete(link.id);' },
          ],
        },
      ],
      confirmations: [],
      briefs: [{ requirementId: 'req_1', subtaskKey: 'PAY-101', at: now }],
      holds: { req_1: { kind: 'unconfirmed', why: 'not_fixed' } },
      fixBriefs: {
        req_1: [
          '## Threatline: not fixed by the pull request',
          '',
          '- Requirement (Critical): Re-authenticate before changing the account email',
          '- Checked: acme/payments-service @ 4f1c2a9be03d (https://bitbucket.org/acme/payments-service/pull-requests/7).',
          '- What the check found: changeEmail() still updates the address straight away; the new test only checks that the endpoint answers 200.',
          '- Still needed: A one-time code sent to the old address, checked before the email changes.',
          '',
          'Done when: Push the fix to the same pull request. Threatline checks the new commit; the hold on PAY-6 clears when the change shows the fix and the requirement\'s tests pass.',
        ].join('\n'),
      },
    }],
  },
};

/** R7 preview: what a re-run after one new design paragraph shows. */
export const DIFF_FIXTURE: ThreatDiffDto = {
  from: 1,
  to: 2,
  added: [
    { id: 'thr_n1', title: 'Forged manager refund approval in chat', stride: 'Spoofing', severity: 'High', state: 'accepted', component: 'refund tool' },
    { id: 'thr_n2', title: 'Order history emailed to an attacker address', stride: 'InformationDisclosure', severity: 'Medium', state: 'accepted', component: 'order export' },
  ],
  removed: [],
  changed: [],
  unchanged: 1,
  hidden: 0,
  summary: '2 new threats since last review',
};

/** "Seen before" for the ready preview (docs/MEMORY.md): an incident, and the same threat verified, accepted and dismissed elsewhere. */
export const SEEN_BEFORE_FIXTURE: SeenBeforeDto = {
  threats: {
    thr_1: [
      { kind: 'incident', key: 'INC-7', text: 'Incident · Old sign-in links reused to take over accounts (Sev-2, accounts)', summary: 'Old sign-in links reused to take over accounts', reason: 'same component accounts; shared words: account, link, sign, takeover' },
      { kind: 'verified', key: 'PAY-3', text: 'same threat · Verified with PR #41', evidence: { label: 'PR #41', url: 'https://bitbucket.org/acme/payments-service/pull-requests/41' }, reason: 'same CWE-640; shared words: expire, link, magic' },
    ],
    thr_3: [{ kind: 'accepted', key: 'PAY-9', text: 'same threat · risk accepted until 2027-01-31', until: '2027-01-31', reason: 'same STRIDE category (Elevation of privilege); shared words: account, change, email, takeover' }],
    thr_2: [{ kind: 'dismissed', key: 'PAY-4', text: 'same threat · dismissed as a false positive', reason: 'same STRIDE category (Information disclosure); same asset (Reset API); shared words: email, reset, reveal' }],
  },
  happenedBefore: { key: 'INC-7', summary: 'Old sign-in links reused to take over accounts', threatId: 'thr_1' },
};
