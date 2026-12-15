import { describe, expect, it } from 'vitest';
import type { Threat } from '@threatline/shared';
import { handleJob } from '../../src/consumers/review-consumer.js';
import { FakeLlm } from '../../../../packages/core/test/fakes/fake-llm.js';
import { HOUSE_RULES_KEY, HOUSE_RULES_STAGE, readHouseRuleResults } from '../../src/services/house-rules.js';
import { panelGet } from '../../src/resolvers/panel.js';
import { coreDeps, drain, POLICY } from '../support/core-deps.js';
import { ADMIN } from '../support/reviewed.js';

const ISSUE = '10042';
const QUOTE = 'Public webhook that receives refund events with customer email address';
const factIdIn = (user: string) => /id="([^"]+)"/.exec(user)?.[1] ?? 'missing';
const extract = (req: { user: string }) =>
  JSON.stringify({
    sketch: { components: ['webhook endpoint'], dataStores: [], externalServices: [], trustBoundaries: [], flows: [], dataClasses: ['pii'], exposure: 'public', llmFeatures: false, injectionSuspected: false },
    evidence: [{ id: 'E1', factId: factIdIn(req.user), quote: QUOTE, about: 'public refund webhook', tags: ['public'] }],
  });
const keyIn = (user: string) => /^Review ([A-Z][A-Z0-9_]*-\d+)\./m.exec(user)?.[1] ?? 'PAY-1';
const RUN = (req: { user: string }) =>
  JSON.stringify({
    schema: 'threatline.threatmodel.v1',
    issueKey: keyIn(req.user),
    threats: [{ stride: 'Spoofing', title: 'Forged refund webhook events', scenario: 'An attacker posts fake refund events to the public webhook.', component: 'webhook endpoint', likelihood: 4, impact: 4, evidence: [{ quote: QUOTE }] }],
  });
const keepAll = (req: { user: string }) => JSON.stringify({ verdicts: [...req.user.matchAll(/^(T\d+) \[/gm)].map((m) => ({ id: m[1]!, keep: true, reason: 'quote shows a public webhook' })) });
const RULES = (req: { user: string }) => {
  expect(req.user).toMatch(/^House rules \(written by this organisation's administrators\):\nR1: Every public endpoint verifies who is calling it\.\nR2: Refund events are kept for at most 30 days\./);
  return JSON.stringify({
    results: [
      { rule: 'R1', status: 'not_met', quote: QUOTE, reason: 'The webhook is public and the design names no caller check.' },
      { rule: 'R2', status: 'unclear', reason: 'Retention is not described.', question: 'How long are refund events kept?' },
    ],
  });
};
const policy = { ...POLICY, reviewMode: 'engine' as const };

async function run(llm: FakeLlm, rules?: string[]) {
  const t = coreDeps({ policy, llm });
  if (rules) await t.deps.state.set(HOUSE_RULES_KEY, { texts: rules });
  await handleJob(t.deps, { kind: 'gather', issueId: ISSUE, reason: 'created' });
  await drain((j) => handleJob(t.deps, j), t.pushed, 100);
  const review = (await t.deps.reviews.latest(ISSUE)) as { ok: true; value: { id: string } };
  const threats = ((await t.deps.reviews.threats(review.value.id)) as { ok: true; value: Threat[] }).value;
  return { t, reviewId: review.value.id, threats };
}

const commentText = (t: ReturnType<typeof coreDeps>) => JSON.stringify(t.jira.commented.filter((c) => c.issueId === ISSUE).at(-1)?.adf ?? null);

describe('house rules in a Threatline Engine review (docs/HOUSE_RULES.md)', () => {
  it('checked once beside the gap check; results stored, in the panel and the comment; no threat or gate changes', async () => {
    const withRules = new FakeLlm({ extract, propose: RUN, verify: keepAll, house_rules: RULES });
    const a = await run(withRules, ['Every public endpoint verifies who is calling it.', 'Refund events are kept for at most 30 days.']);
    expect(withRules.calls.filter((c) => c.purpose === 'house_rules')).toHaveLength(1);
    const results = await readHouseRuleResults(a.t.deps, a.reviewId);
    expect(results?.map((r) => [r.ruleId, r.status])).toEqual([['R1', 'not_met'], ['R2', 'unclear']]);
    expect(results?.[0]?.quote).toBe(QUOTE);
    expect(results?.[1]?.question).toBe('How long are refund events kept?');

    const text = commentText(a.t);
    expect(text).toContain('House rules: 1 not met, 1 unclear.');
    expect(text).toContain('Not met, R1: Every public endpoint verifies who is calling it.');
    // Every source here is the work item itself and nothing looked like an injection, so the question is posted.
    expect(text).toContain('R2: How long are refund events kept?');

    const panel = await panelGet(a.t.deps, { accountId: ADMIN, issueId: ISSUE });
    expect('error' in panel ? panel : panel.houseRules?.results.map((r) => r.status)).toEqual(['not_met', 'unclear']);

    // The same review without rules: the same threats and states, and no house-rules call.
    const without = new FakeLlm({ extract, propose: RUN, verify: keepAll });
    const b = await run(without);
    expect(without.calls.some((c) => c.purpose === 'house_rules')).toBe(false);
    expect(await readHouseRuleResults(b.t.deps, b.reviewId)).toBeNull();
    const shape = (ts: Threat[]) => ts.map((x) => [x.title, x.state, x.severity, !!x.advisory]).sort();
    expect(shape(a.threats)).toEqual(shape(b.threats));
    expect(commentText(b.t)).not.toContain('House rules');
  });

  it('a failed check is recorded and changes nothing else; the review still settles', async () => {
    const failing = new FakeLlm({ extract, propose: RUN, verify: keepAll, house_rules: ['not json', 'still not json'] });
    const a = await run(failing, ['Every public endpoint verifies who is calling it.']);
    const stage = await a.t.deps.reviews.stage(a.reviewId, HOUSE_RULES_STAGE);
    expect(stage.ok && stage.value).toMatchObject({ status: 'failed', error: 'schema' });
    expect(await readHouseRuleResults(a.t.deps, a.reviewId)).toBeNull();
    expect(a.threats.find((x) => x.title === 'Forged refund webhook events')).toMatchObject({ verification: { keep: true } });
    expect(commentText(a.t)).toContain('Threatline security review');
  });
});
