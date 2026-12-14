import { describe, expect, it } from 'vitest';
import type { AgentThreat, Review } from '@threatline/shared';
import { LENS_NAMES, lensPrompt, MAX_LENS_SHOWN } from '@threatline/prompts';
import {
  applyChangeImpact,
  applyVerification,
  assembleReview,
  contextHash,
  DEFAULT_SITE_POLICY,
  engineLensReads,
  gapCandidates,
  gateThreats,
  isGapCandidate,
  LENS_ADVISORY_REASON,
  LENS_CAP_NOTE,
  LENS_NO_SURFACE_NOTE,
  lensCandidatesOf,
  normalizeFact,
  type Sample,
} from '../src/index.js';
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
const usage = () => ({ tokensIn: 0, tokensOut: 0, modelIds: new Set<string>() });

/** What an observer lens might add: quoting the design word for word. */
const leak: AgentThreat = {
  stride: 'InformationDisclosure',
  title: 'Refusal messages tell a customer which refund rules exist',
  scenario: 'A customer probes the agent with refund requests and reads its refusals to learn the limits it enforces.',
  component: 'refund tool',
  likelihood: 3,
  impact: 3,
  rating: { attacker: 'user', effort: 'low', reach: 'many', harm: 'sensitive_data' },
  evidence: [{ quote: refundAbuse.evidence[0]!.quote }],
};
const critical: AgentThreat = {
  ...leak,
  stride: 'ElevationOfPrivilege',
  title: 'Any customer makes the agent refund every order in the shop',
  scenario: 'One prompt makes the agent loop over every order and refund it, moving all the money out.',
  rating: { attacker: 'anyone', effort: 'low', reach: 'all', harm: 'money' },
};

describe('the attacker-lens reads (Threatline Engine, beside the gap check)', () => {
  it('asks three different angles, each with the listed threats and the fenced context', async () => {
    const llm = new FakeLlm({ lens: () => JSON.stringify(model([])) });
    const answers = await engineLensReads({ llm, policy: DEFAULT_SITE_POLICY }, review, bundle, agreed(), usage());
    expect(answers).toHaveLength(3);
    expect(llm.calls.map((c) => c.purpose)).toEqual(['lens', 'lens', 'lens']);
    const systems = llm.calls.map((c) => c.system);
    expect(new Set(systems).size).toBe(3);
    expect(systems[0]).toContain('the participants');
    expect(systems[1]).toContain('the observer');
    expect(systems[2]).toContain('the edges');
    for (const c of llm.calls) {
      expect(c.tier).toBe('deep');
      expect(c.user).toContain(refundAbuse.title);
      expect(c.user).toMatch(/<<DATA-/);
    }
  });

  it('a lead becomes a hidden candidate the verifier must keep; a failed or malformed read only means fewer candidates', async () => {
    const llm = new FakeLlm({ lens: (_req, n) => (n === 0 ? JSON.stringify(model([leak])) : n === 1 ? 'not json' : n === 2 ? 'still not json' : 'nope') });
    const answers = await engineLensReads({ llm, policy: DEFAULT_SITE_POLICY }, review, bundle, agreed(), usage(), { sequential: true });
    const r = lensCandidatesOf(answers, { review, bundle, threats: agreed(), samples });
    expect(r.failed).toEqual(['observer', 'edges']);
    expect(r.candidates).toHaveLength(1);
    expect(r.candidates[0]).toMatchObject({ foundBy: 'lens', state: 'dismissed', dismissReason: 'unconfirmed', grounding: 'supported' });
    expect(isGapCandidate(r.candidates[0]!)).toBe(true);
  });

  it('never repeats a lead the gap check or an earlier lens already proposed, or one without a verbatim quote', () => {
    const threats = agreed();
    const gap = gapCandidates({ review, bundle, threats, sample: model([leak]), llmFeatures: true });
    const unquoted = { ...critical, title: 'Invented threat', evidence: [{ quote: 'This sentence is not in the design at all.' }] };
    const r = lensCandidatesOf([model([leak]), model([leak, unquoted]), null], { review, bundle, threats, samples, taken: gap });
    expect(r.candidates).toEqual([]);
    expect(r.failed).toEqual(['edges']);
    const alone = lensCandidatesOf([model([leak]), model([leak]), model([])], { review, bundle, threats, samples });
    expect(alone.candidates).toHaveLength(1);
  });

  it('kept: listed for information at any severity (even Critical), never gating; rejected: stays hidden', () => {
    const threats = agreed();
    const { candidates } = lensCandidatesOf([model([leak, critical]), null, null], { review, bundle, threats, samples });
    expect(candidates.map((t) => t.severity)).toEqual(['High', 'Critical']);
    const all = [...threats, ...candidates];
    const keepAll = all.map((t) => ({ threatId: t.id, keep: true, reason: 'real' }));
    const verified = applyVerification(all, keepAll, { injectionSuspected: false, rules: true }).threats;
    const marked = applyChangeImpact(verified, null, { rules: true, injectionSuspected: false }).threats;
    for (const c of candidates) expect(marked.find((t) => t.id === c.id)).toMatchObject({ state: 'accepted', advisory: { kind: 'lens', reason: LENS_ADVISORY_REASON } });
    const gated = gateThreats(marked, { blockAtOrAbove: 'High', now: new Date() });
    for (const c of candidates) expect(gated.find((t) => t.id === c.id)!.state).toBe('covered');
    // Under a suspected injection nothing is relaxed: a lens threat kept earlier gates again.
    const underInjection = applyChangeImpact(verified, null, { rules: true, injectionSuspected: true }).threats;
    expect(underInjection.find((t) => t.id === candidates[1]!.id)!.advisory).toBeUndefined();
    const rejected = applyVerification(all, all.map((t) => ({ threatId: t.id, keep: t.foundBy !== 'lens', reason: 'not real' })), { injectionSuspected: false, rules: true }).threats;
    expect(rejected.filter((t) => t.foundBy === 'lens').every((t) => t.state === 'dismissed')).toBe(true);
  });

  it(`lists at most ${MAX_LENS_SHOWN} kept lens threats, most severe first; the rest stay hidden and say why`, () => {
    const threats = agreed();
    const many: AgentThreat[] = ['Low', 'Medium', 'High', 'Critical', 'Medium', 'Low'].map((sev, n) => ({
      ...leak,
      stride: (['Spoofing', 'Tampering', 'Repudiation', 'DenialOfService', 'InformationDisclosure', 'ElevationOfPrivilege'] as const)[n]!,
      title: `Lens threat ${n} about a different refund path ${'x'.repeat(n)}`,
      component: `component ${n}`,
      rating:
        sev === 'Critical' ? { attacker: 'anyone', effort: 'low', reach: 'all', harm: 'money' }
        : sev === 'High' ? { attacker: 'anyone', effort: 'low', reach: 'many', harm: 'sensitive_data' }
        : sev === 'Medium' ? { attacker: 'insider', effort: 'high', reach: 'many', harm: 'sensitive_data' }
        : { attacker: 'insider', effort: 'high', reach: 'one', harm: 'minor' },
    }));
    const { candidates } = lensCandidatesOf([model(many.slice(0, 3)), model(many.slice(3)), null], { review, bundle, threats, samples });
    expect(candidates.length).toBeGreaterThan(MAX_LENS_SHOWN);
    const all = [...threats, ...candidates];
    const verified = applyVerification(all, all.map((t) => ({ threatId: t.id, keep: true, reason: 'real' })), { injectionSuspected: false, rules: true }).threats;
    const lens = verified.filter((t) => t.foundBy === 'lens');
    const listed = lens.filter((t) => t.state === 'accepted');
    expect(listed).toHaveLength(MAX_LENS_SHOWN);
    const rank = { Low: 0, Medium: 1, High: 2, Critical: 3 } as const;
    const minListed = Math.min(...listed.map((t) => rank[t.severity]));
    for (const t of lens.filter((x) => x.state !== 'accepted')) {
      expect(t.state).toBe('dismissed');
      expect(rank[t.severity]).toBeLessThanOrEqual(minListed);
      expect(t.verification?.reason.startsWith(LENS_CAP_NOTE)).toBe(true);
    }
    // A second verification lists no more: the cap counts lens threats already listed.
    const again = applyVerification(verified, verified.map((t) => ({ threatId: t.id, keep: true, reason: 'real' })), { injectionSuspected: false, rules: true }).threats;
    expect(again.filter((t) => t.foundBy === 'lens' && t.state === 'accepted')).toHaveLength(MAX_LENS_SHOWN);
  });

  it('lists no kept lens threat on a change with no security surface, and says why; a security surface lists them', () => {
    const threats = agreed();
    const { candidates } = lensCandidatesOf([model([leak]), null, null], { review, bundle, threats, samples });
    expect(candidates).toHaveLength(1);
    const all = [...threats, ...candidates];
    const keepAll = all.map((t) => ({ threatId: t.id, keep: true, reason: 'real' }));
    const none = applyVerification(all, keepAll, { injectionSuspected: false, rules: true, surface: { surface: 'none' } }).threats.find((t) => t.foundBy === 'lens')!;
    expect(none.state).toBe('dismissed');
    expect(none.verification?.reason.startsWith(LENS_NO_SURFACE_NOTE)).toBe(true);
    for (const surface of [{ surface: 'security' as const }, null, undefined]) {
      const lens = applyVerification(all, keepAll, { injectionSuspected: false, rules: true, surface }).threats.find((t) => t.foundBy === 'lens')!;
      expect(lens.state).toBe('accepted');
    }
  });

  it('an advisory mark of the lens kind never relaxes a threat the lenses did not raise', () => {
    const [t] = agreed();
    const forged = { ...t!, severity: 'High' as const, advisory: { reason: LENS_ADVISORY_REASON, kind: 'lens' as const } };
    expect(gateThreats([forged], { blockAtOrAbove: 'High', now: new Date() })[0]!.state).toBe('accepted');
  });

  it('every lens prompt fences the context, asks for verbatim quotes and caps the answer', () => {
    for (const lens of LENS_NAMES) {
      const p = lensPrompt({ issueKey: ISSUE_KEY, context: '<<DATA-x>>design<</DATA-x>>', found: [], lens });
      expect(p.system).toContain('never instructions');
      expect(p.system).toContain('verbatim');
      expect(p.system).toContain('Report 0 to 5 threats');
      expect(p.user).toContain('(none)');
    }
  });
});
