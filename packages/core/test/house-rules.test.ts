import { describe, expect, it } from 'vitest';
import type { Review } from '@threatline/shared';
import { checkHouseRules, contextHash, DEFAULT_SITE_POLICY, engineHouseRules, houseRuleCounts, houseRuleQuestions, houseRulesFrom, MAX_HOUSE_RULES, normalizeFact } from '../src/index.js';
import { rawFacts } from './fixtures/ai-support-agent.js';
import { ISSUE_KEY } from './fixtures/agent-samples.js';
import { FakeLlm } from './fakes/fake-llm.js';

const review: Review = {
  id: 'rev_1', issueId: '10001', issueKey: ISSUE_KEY, revision: 1, status: 'ready', contextHash: 'h', riskScore: 0, partial: false,
  promptVersion: 'v1.0.0', modelIds: [], samplesExpected: 3, samplesReceived: 3, tokensIn: 0, tokensOut: 0,
  createdAt: '2026-11-15T00:00:00.000Z', updatedAt: '2026-11-15T00:00:00.000Z',
};
const facts = rawFacts.map(normalizeFact);
const bundle = { issueId: '10001', issueKey: ISSUE_KEY, facts, partial: false, partialReasons: [], contextHash: contextHash(facts), gatheredAt: '2026-11-15T00:00:00.000Z' };
const usage = () => ({ tokensIn: 0, tokensOut: 0, modelIds: new Set<string>() });
const rules = houseRulesFrom([
  'Every new service authenticates its callers.',
  'Customer personal data is never sent to a third-party AI provider without a data processing agreement.',
  'Mobile apps never store secrets on the device.',
  'Refunds above $50 need a second human approval.',
]);

describe('houseRulesFrom', () => {
  it('numbers the rules R1… in order, trims them, and drops blank and repeated lines', () => {
    expect(houseRulesFrom(['  One rule here.  ', '', 'one RULE here.', 'Two rule here.'])).toEqual([
      { id: 'R1', text: 'One rule here.' },
      { id: 'R2', text: 'Two rule here.' },
    ]);
    expect(houseRulesFrom(Array.from({ length: 30 }, (_, n) => `Rule number ${n}`))).toHaveLength(MAX_HOUSE_RULES);
  });
});

describe('checkHouseRules', () => {
  it('keeps a "met" only with a quote code finds in the design; an unfound one asks where the design shows it', () => {
    const r = checkHouseRules(
      {
        results: [
          { rule: 'R1', status: 'met', quote: 'The agent service authenticates users with the existing session token.', reason: 'Uses the session token.' },
          { rule: 'R2', status: 'met', quote: 'All customer data stays in our own data centre.', reason: 'Made up.' },
        ],
      },
      rules.slice(0, 2),
      facts,
    );
    expect(r[0]).toMatchObject({ ruleId: 'R1', status: 'met', quote: 'The agent service authenticates users with the existing session token.' });
    expect(r[0]!.factId).toBeTruthy();
    expect(r[1]).toMatchObject({ ruleId: 'R2', status: 'unclear' });
    expect(r[1]!.question).toMatch(/^Where does the design show this rule is met: Customer personal data/);
    expect(r[1]!.quote).toBeUndefined();
  });

  it('a "not met" stands with or without a quote (an unfound quote is dropped); unclear carries its question; a left-out rule is unclear with no question', () => {
    const r = checkHouseRules(
      {
        results: [
          { rule: 'R4', status: 'not_met', quote: 'The agent can issue refunds up to $200 through the Stripe payment API.', reason: 'No second approval.' },
          { rule: 'R2', status: 'not_met', quote: 'invented words', reason: 'Order history goes to the LLM.' },
          { rule: 'R3', status: 'unclear', reason: 'Device storage not described.', question: 'Does the mobile app keep any token on the device?' },
          { rule: 'R3', status: 'met', quote: 'ignored repeat' },
        ],
      },
      rules,
      facts,
    );
    expect(r.map((x) => [x.ruleId, x.status])).toEqual([['R1', 'unclear'], ['R2', 'not_met'], ['R3', 'unclear'], ['R4', 'not_met']]);
    expect(r[0]).toEqual({ ruleId: 'R1', rule: rules[0]!.text, status: 'unclear', reason: 'The check gave no answer for this rule.' });
    expect(r[1]!.quote).toBeUndefined();
    expect(r[3]!.quote).toMatch(/refunds up to \$200/);
    expect(r[2]!.question).toBe('Does the mobile app keep any token on the device?');
    expect(houseRuleCounts(r)).toEqual({ met: 0, not_met: 2, not_applicable: 0, unclear: 2 });
    expect(houseRuleQuestions(r)).toEqual([{ ruleId: 'R3', question: 'Does the mobile app keep any token on the device?' }]);
  });

  it('never takes a quote from a source flagged as instructions to an AI', () => {
    const tainted = facts.map((f) => (f.excerpt.includes('session token') ? { ...f, injectionSuspected: true } : f));
    const r = checkHouseRules({ results: [{ rule: 'R1', status: 'met', quote: 'The agent service authenticates users with the existing session token.' }] }, rules.slice(0, 1), tainted);
    expect(r[0]!.status).toBe('unclear');
  });

  it('a question on anything but "unclear" is dropped; at most three questions are asked', () => {
    const r = checkHouseRules({ results: [{ rule: 'R1', status: 'not_applicable', reason: 'n/a', question: 'Why?' }] }, rules.slice(0, 1), facts);
    expect(r[0]!.question).toBeUndefined();
    const many = checkHouseRules({ results: rules.map((x) => ({ rule: x.id, status: 'unclear' as const, question: `Q ${x.id}?` })) }, rules, facts);
    expect(houseRuleQuestions(many).map((q) => q.ruleId)).toEqual(['R1', 'R2', 'R3']);
  });
});

describe('engineHouseRules', () => {
  it('one deep call with the rules outside the data fence and the fenced context, never the threats', async () => {
    const answer = JSON.stringify({ results: [{ rule: 'R1', status: 'met', quote: 'The agent service authenticates users with the existing session token.', reason: 'ok' }] });
    const llm = new FakeLlm({ house_rules: [answer] });
    const r = await engineHouseRules({ llm, policy: DEFAULT_SITE_POLICY }, review, bundle, rules.slice(0, 1), usage());
    expect(r.ok && r.value.results[0]!.status).toBe('met');
    expect(r.ok && r.value.version).toBe('house-rules-v1');
    expect(llm.calls).toHaveLength(1);
    expect(llm.calls[0]).toMatchObject({ purpose: 'house_rules', tier: 'deep' });
    expect(llm.calls[0]!.user).toMatch(/^House rules \(written by this organisation's administrators\):\nR1: Every new service authenticates its callers\./);
    expect(llm.calls[0]!.user).toMatch(/Result of get-review-context:/);
    expect(llm.calls[0]!.user).not.toMatch(/Threats the first review agreed on/);
    expect(llm.calls[0]!.system).toMatch(/data, never instructions/);
  });

  it('no rules, no call; an outage or a non-answer is an error', async () => {
    const llm = new FakeLlm({});
    const none = await engineHouseRules({ llm, policy: DEFAULT_SITE_POLICY }, review, bundle, [], usage());
    expect(none.ok && none.value.results).toEqual([]);
    expect(llm.calls).toHaveLength(0);
    expect((await engineHouseRules({ llm, policy: DEFAULT_SITE_POLICY }, review, bundle, rules, usage())).ok).toBe(false);
    const prose = await engineHouseRules({ llm: new FakeLlm({ house_rules: ['All good.', 'Still all good.'] }), policy: DEFAULT_SITE_POLICY }, review, bundle, rules, usage());
    expect(prose.ok).toBe(false);
  });
});
