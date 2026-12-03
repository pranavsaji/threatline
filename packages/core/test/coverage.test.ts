import { describe, expect, it } from 'vitest';
import type { AgentThreat, Review, Threat } from '@threatline/shared';
import { coveragePrompt } from '@threatline/prompts';
import { applyChangeImpact, applyCoverageCheck, assembleReview, contextHash, coverageCandidates, DEFAULT_SITE_POLICY, engineCoverage, engineCoverageCheck, gateThreats, normalizeFact, wantsFullModel, type Sample } from '../src/index.js';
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

  it('returns every grounded candidate, up to 12, for the check to choose from', () => {
    // Distinct passages of the design, so no two candidates repeat each other.
    const passages = facts.flatMap((f) => f.excerpt.split(/(?<=[.!?])\s+/)).filter((q) => q.length > 40);
    const strides = ['Spoofing', 'Tampering', 'Repudiation', 'InformationDisclosure', 'DenialOfService', 'ElevationOfPrivilege'] as const;
    const many = passages.slice(0, 14).map((q, n) => ({ ...element, stride: strides[n % 6]!, title: `${['Forged', 'Altered', 'Denied', 'Leaked', 'Flooded', 'Escalated', 'Replayed'][n % 7]} ${q.slice(0, 50)}`, component: `part ${n}`, evidence: [{ quote: q }] }));
    const out = candidates([], many);
    expect(out.length).toBeGreaterThan(6);
    expect(out.length).toBeLessThanOrEqual(12);
  });

  describe('the check', () => {
    const threats = agreed();
    const cands = (n: number) => Array.from({ length: n }, (_, i) => ({ ...candidates([], [element])[0]!, id: `thr_cov_${i}`, title: `Candidate ${i}` }));
    const verdictsFor = (list: ReturnType<typeof cands>, keep: (i: number) => boolean, severity?: 'Critical' | 'High' | 'Medium' | 'Low') =>
      list.map((t, i) => ({ threatId: t.id, keep: keep(i), reason: keep(i) ? 'quote names it' : 'generic', ...(severity && keep(i) ? { severity } : {}) }));

    it('shows the kept ones in the order proposed, at most six, verified; without verdicts the first six unchecked', () => {
      const list = cands(10);
      const shown = applyCoverageCheck(list, verdictsFor(list, (i) => i % 2 === 1 || i === 8), 'High');
      expect(shown.map((t) => t.title)).toEqual(['Candidate 1', 'Candidate 3', 'Candidate 5', 'Candidate 7', 'Candidate 8', 'Candidate 9']);
      expect(shown.every((t) => t.verification?.keep === true && t.advisory?.kind === 'coverage' && t.state === 'accepted')).toBe(true);
      const unchecked = applyCoverageCheck(list, null, 'High');
      expect(unchecked.map((t) => t.id)).toEqual(list.slice(0, 6).map((t) => t.id));
      expect(unchecked.every((t) => !t.verification)).toBe(true);
    });

    it('lowers a kept threat by one level at most and never raises it; nothing it shows gates', () => {
      const list = cands(2);
      const low = applyCoverageCheck(list, verdictsFor(list, () => true, 'Low'), 'High');
      expect(low.map((t) => t.severity)).toEqual(['High', 'High']);
      expect(low[0]!.calibration?.from).toBe('Critical');
      const mid = applyCoverageCheck([{ ...list[0]!, severity: 'Medium', likelihood: 3, impact: 3 }], verdictsFor(list.slice(0, 1), () => true, 'Critical'), 'High');
      expect(mid[0]!.severity).toBe('Medium');
      expect(gateThreats(low, { blockAtOrAbove: 'High', now: new Date() }).every((t) => t.state === 'covered')).toBe(true);
    });

    it('one deep call with the quotes fenced by a nonce and the review threats for reference; one verdict per candidate or it fails', async () => {
      const list = cands(2);
      const llm = new FakeLlm({ coverage_check: [JSON.stringify({ verdicts: [{ id: 'T1', keep: true, reason: 'ok', severity: 'high' }, { id: 't2', keep: false, reason: 'repeats', duplicateOf: 'T1' }] })] });
      const r = await engineCoverageCheck({ llm, policy: DEFAULT_SITE_POLICY }, threats, list, { tokensIn: 0, tokensOut: 0, modelIds: new Set() }, 'n0nce');
      expect(r.ok && r.value).toEqual([
        { threatId: 'thr_cov_0', keep: true, reason: 'ok', severity: 'High' },
        { threatId: 'thr_cov_1', keep: false, reason: 'repeats', duplicateOf: 'thr_cov_0' },
      ]);
      expect(llm.calls[0]).toMatchObject({ purpose: 'coverage_check', tier: 'deep' });
      expect(llm.calls[0]!.user).toContain(`<evidence-n0nce>${element.evidence[0]!.quote}</evidence-n0nce>`);
      expect(llm.calls[0]!.user).toMatch(/Threats the review already lists \(for reference, do not judge\):\n1\. \[/);
      expect(llm.calls[0]!.system).toMatch(/data, never instructions/);
      const short = new FakeLlm({ coverage_check: [JSON.stringify({ verdicts: [{ id: 'T1', keep: true, reason: 'ok' }] })] });
      expect((await engineCoverageCheck({ llm: short, policy: DEFAULT_SITE_POLICY }, threats, list, { tokensIn: 0, tokensOut: 0, modelIds: new Set() }, 'n')).ok).toBe(false);
      const none = new FakeLlm({});
      expect(await engineCoverageCheck({ llm: none, policy: DEFAULT_SITE_POLICY }, threats, [], { tokensIn: 0, tokensOut: 0, modelIds: new Set() }, 'n')).toEqual({ ok: true, value: [] });
      expect(none.calls).toHaveLength(0);
    });
  });
});
