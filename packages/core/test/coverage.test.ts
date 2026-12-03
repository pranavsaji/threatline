import { describe, expect, it } from 'vitest';
import type { AgentThreat, Review, Threat } from '@threatline/shared';
import { coveragePrompt } from '@threatline/prompts';
import { applyChangeImpact, assembleReview, contextHash, coverageCandidates, DEFAULT_SITE_POLICY, engineCoverage, gateThreats, normalizeFact, wantsFullModel, type Sample } from '../src/index.js';
import { rawFacts } from './fixtures/ai-support-agent.js';
import { ISSUE_KEY, model, refundAbuse, transcriptLeak } from './fixtures/agent-samples.js';
import { FakeLlm } from './fakes/fake-llm.js';

const review: Review = {
  id: 'rev_1', issueId: '10001', issueKey: ISSUE_KEY, revision: 1, status: 'ready', contextHash: 'h', riskScore: 0, partial: false,
  promptVersion: 'v1.0.0', modelIds: [], samplesExpected: 3, samplesReceived: 3, tokensIn: 0, tokensOut: 0,
  createdAt: '2026-11-15T00:00:00.000Z', updatedAt: '2026-11-15T00:00:00.000Z',
};
const facts = rawFacts.map(normalizeFact);
const bundle = { issueId: '10001', issueKey: ISSUE_KEY, facts, partial: false, partialReasons: [], contextHash: contextHash(facts), gatheredAt: '2026-11-15T00:00:00.000Z' };
const samples: Sample[] = [model([refundAbuse, transcriptLeak]), model([refundAbuse, transcriptLeak]), model([refundAbuse])];
const agreed = () =>
  assembleReview({ review, bundle, samples, samplesExpected: 3, priorDismissed: [], policy: DEFAULT_SITE_POLICY, promptVersion: 'v1.0.0', now: new Date('2026-11-15T00:00:00Z') }).threats;

/** A whole-system threat the change review did not list, quoting the design word for word, rated Critical. */
const element: AgentThreat = {
  stride: 'Spoofing',
  title: 'A forged support identity talks the agent into acting for another customer',
  scenario: 'Someone who reaches the support channel claims to be another customer, and the agent acts on that account.',
  component: 'support channel',
  likelihood: 5,
  impact: 5,
  rating: { attacker: 'anyone', effort: 'low', reach: 'all', harm: 'takeover' },
  evidence: [{ quote: refundAbuse.evidence[0]!.quote }],
};
const candidates = (threats: Threat[], add: AgentThreat[], f = facts) => coverageCandidates({ review, bundle: { ...bundle, facts: f }, threats, sample: model(add), llmFeatures: true });

describe('the full threat model (STRIDE per element, never gating)', () => {
  it('adds a grounded threat the review did not list, accepted but listed for completeness', () => {
    const [c] = candidates(agreed(), [element]);
    expect(c).toMatchObject({ origin: 'agent', foundBy: 'coverage', state: 'accepted', grounding: 'supported', advisory: { kind: 'coverage' } });
    expect(c!.severity).toBe('Critical');
  });

  it('security: never gates Done or merge, at any severity, and no other judgement clears its mark', () => {
    const threats = [...agreed(), ...candidates(agreed(), [element])];
    const c = threats.find((t) => t.foundBy === 'coverage')!;
    expect(gateThreats([c], { blockAtOrAbove: 'High', now: new Date() })[0]!.state).toBe('covered');
    // A "security impact" judgement clears no-impact marks, but leaves the full threat model's alone.
    const after = applyChangeImpact(threats, { impact: 'security', reason: 'adds a refund tool' }, { rules: true, injectionSuspected: false });
    expect(after.threats.find((t) => t.id === c.id)!.advisory?.kind).toBe('coverage');
    expect(after.changed.some((t) => t.id === c.id)).toBe(false);
    // Only a threat the full threat model made, with its own mark, is relaxed: a review threat with the mark still gates.
    const review = threats.find((t) => t.foundBy !== 'coverage' && t.severity !== 'Low')!;
    expect(gateThreats([{ ...review, advisory: { reason: 'r', kind: 'coverage' } }], { blockAtOrAbove: 'Low', now: new Date() })[0]!.state).toBe(review.state);
  });

  it('drops a repeat of a listed threat, a threat without a verbatim quote and one citing a flagged source', () => {
    const threats = agreed();
    const repeat = { ...refundAbuse, title: 'Refund abuse through the support agent tool' };
    const unquoted = { ...element, title: 'Invented threat', evidence: [{ quote: 'This sentence is not in the design at all.' }] };
    expect(candidates(threats, [repeat, unquoted])).toEqual([]);
    const flagged = facts.map((f, n) => (n === 0 ? { ...f, injectionSuspected: true } : f));
    expect(candidates(threats, [{ ...element, evidence: [{ quote: flagged[0]!.excerpt.slice(0, 60) }] }], flagged)).toEqual([]);
  });

  it('one deep call over the fenced context, told what the review lists; a prose answer gets one repair, then fails', async () => {
    const threats = agreed();
    const llm = new FakeLlm({ coverage: [`Elements:\n- support channel: "${refundAbuse.evidence[0]!.quote}"\n${JSON.stringify(model([element]))}`] });
    const r = await engineCoverage({ llm, policy: DEFAULT_SITE_POLICY }, review, bundle, threats, samples, { tokensIn: 0, tokensOut: 0, modelIds: new Set() });
    expect(r.ok && r.value.map((t) => t.title)).toEqual([element.title]);
    expect(llm.calls[0]).toMatchObject({ purpose: 'coverage', tier: 'deep' });
    expect(llm.calls[0]!.user).toMatch(/Threats the review already lists:\n1\. \[/);
    expect(llm.calls[0]!.system).toMatch(/data, never instructions/);
    expect(llm.calls[0]!.system).toMatch(/STRIDE per element/);
    const prose = new FakeLlm({ coverage: ['Nothing to add.', 'Still nothing.'] });
    const bad = await engineCoverage({ llm: prose, policy: DEFAULT_SITE_POLICY }, review, bundle, threats, samples, { tokensIn: 0, tokensOut: 0, modelIds: new Set() });
    expect(bad.ok).toBe(false);
    expect(prose.calls).toHaveLength(2);
  });

  it('runs only on a change with security impact whose review stands behind a blocking threat', () => {
    const threats = agreed();
    const security = { impact: 'security' };
    const high = threats.find((t) => t.state === 'accepted' && (t.severity === 'High' || t.severity === 'Critical'))!;
    expect(wantsFullModel([high], security, 'High')).toBe(true);
    expect(wantsFullModel([high], { impact: 'none' }, 'High')).toBe(false);
    expect(wantsFullModel([high], null, 'High')).toBe(false);
    expect(wantsFullModel([{ ...high, state: 'needs_human' }], security, 'High')).toBe(false);
    expect(wantsFullModel([{ ...high, advisory: { reason: 'r' } }], security, 'High')).toBe(false);
    expect(wantsFullModel([{ ...high, severity: 'Medium' }], security, 'High')).toBe(false);
    expect(wantsFullModel([{ ...high, severity: 'Medium' }], security, 'Medium')).toBe(true);
  });

  it('the prompt asks for the element inventory first and at most 12 threats', () => {
    const p = coveragePrompt({ issueKey: 'PAY-1', context: 'ctx', found: [] });
    expect(p.system).toMatch(/Report 0 to 12 threats/);
    expect(p.system).toMatch(/First write the element inventory/);
    expect(p.user).toMatch(/Threats the review already lists:\n\(none\)/);
  });
});
