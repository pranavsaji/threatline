import { describe, expect, it } from 'vitest';
import type { Review, Threat } from '@threatline/shared';
import { applyChangeImpact, contextHash, DEFAULT_SITE_POLICY, engineSurfaceCheck, gateThreats, NO_SURFACE_REASON, normalizeFact } from '../src/index.js';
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
const none = JSON.stringify({ surfaces: [], verdict: 'none' });
const found = JSON.stringify({ surfaces: [{ kind: 'exposure', quote: 'refund tool', change: 'the agent can now issue refunds' }], verdict: 'security' });

describe('engineSurfaceCheck', () => {
  it('one call that finds a surface is enough: security, its kinds, the fenced context and never the threats', async () => {
    const llm = new FakeLlm({ surface: [found] });
    const r = await engineSurfaceCheck({ llm, policy: DEFAULT_SITE_POLICY }, review, bundle, usage());
    expect(r.ok && r.value).toEqual({ surface: 'security', kinds: ['exposure'], calls: 1 });
    expect(llm.calls).toHaveLength(1);
    expect(llm.calls[0]).toMatchObject({ purpose: 'surface', tier: 'deep' });
    expect(llm.calls[0]!.user).toMatch(/Result of get-review-context:/);
    expect(llm.calls[0]!.user).not.toMatch(/Threats the first review agreed on/);
    expect(llm.calls[0]!.system).toMatch(/data, never instructions/);
  });

  it('"none" needs a second, independent call that agrees; a disagreeing second call keeps the gate', async () => {
    const both = await engineSurfaceCheck({ llm: new FakeLlm({ surface: [none, none] }), policy: DEFAULT_SITE_POLICY }, review, bundle, usage());
    expect(both.ok && both.value).toEqual({ surface: 'none', kinds: [], calls: 2 });
    const split = await engineSurfaceCheck({ llm: new FakeLlm({ surface: [none, found] }), policy: DEFAULT_SITE_POLICY }, review, bundle, usage());
    expect(split.ok && split.value).toEqual({ surface: 'security', kinds: ['exposure'], calls: 2 });
  });

  it('a listed surface keeps the gate whatever the verdict says; a non-answer or an outage is an error, never "none"', async () => {
    const listedButNone = JSON.stringify({ surfaces: [{ kind: 'secrets', quote: 'q', change: 'c' }], verdict: 'none' });
    const r = await engineSurfaceCheck({ llm: new FakeLlm({ surface: [listedButNone] }), policy: DEFAULT_SITE_POLICY }, review, bundle, usage());
    expect(r.ok && r.value.surface).toBe('security');
    const prose = await engineSurfaceCheck({ llm: new FakeLlm({ surface: ['No surface here.', 'Still prose.'] }), policy: DEFAULT_SITE_POLICY }, review, bundle, usage());
    expect(prose.ok).toBe(false);
    const down = await engineSurfaceCheck({ llm: new FakeLlm({}), policy: DEFAULT_SITE_POLICY }, review, bundle, usage());
    expect(down.ok).toBe(false);
    const secondDown = await engineSurfaceCheck({ llm: new FakeLlm({ surface: [none] }), policy: DEFAULT_SITE_POLICY }, review, bundle, usage());
    expect(secondDown.ok).toBe(false);
  });
});

const threat = (o: Partial<Threat>): Threat => ({
  id: 'thr_x', reviewId: 'rev_1', stride: 'DenialOfService', title: 'T', scenario: 's', component: 'c', likelihood: 3, impact: 4, severity: 'High',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [{ factId: 'f1', quote: 'Prefer a table scan.' }],
  mappings: [], plainLanguage: 'p', ...o,
});

describe('applyChangeImpact: no security surface', () => {
  const noSurface = { surface: 'none' as const };
  const solid = threat({ id: 'thr_solid', verification: { keep: true, reason: 'every run raised it' } });
  const doubted = threat({ id: 'thr_doubt', state: 'needs_human', verification: { keep: false, reason: 'no attacker' } });
  const critical = threat({ id: 'thr_crit', severity: 'Critical', verification: { keep: true, reason: 'r' } });
  const rule = threat({ id: 'thr_rule', origin: 'baseline', verification: { keep: true, reason: 'r' } });
  const weak = threat({ id: 'thr_weak', state: 'needs_human', grounding: 'weak' });

  it('un-gates AI threats below Critical, corroborated ones too; never a Critical, a kept keyword rule or weak quotes', () => {
    const r = applyChangeImpact([solid, doubted, critical, rule, weak], null, { rules: true, injectionSuspected: false, surface: noSurface });
    expect(r.threats.map((t) => [t.id, t.advisory?.reason === NO_SURFACE_REASON])).toEqual([['thr_solid', true], ['thr_doubt', true], ['thr_crit', false], ['thr_rule', false], ['thr_weak', false]]);
    expect(gateThreats([r.threats[0]!], { blockAtOrAbove: 'High', now: new Date() })[0]!.state).toBe('covered');
    expect(r.threats[0]!.state).toBe('accepted');
  });

  it('relaxes nothing with a failed run, under suspected injection, on "security", with no judgement, or for a triaged threat', () => {
    for (const [surface, opts] of [
      [noSurface, { rules: false, injectionSuspected: false }],
      [noSurface, { rules: true, injectionSuspected: true }],
      [{ surface: 'security' as const }, { rules: true, injectionSuspected: false }],
      [null, { rules: true, injectionSuspected: false }],
    ] as const) {
      const r = applyChangeImpact([solid, doubted], null, { ...opts, surface });
      expect(r.threats.some((t) => t.advisory)).toBe(false);
    }
    expect(applyChangeImpact([solid], null, { rules: true, injectionSuspected: false, surface: noSurface, triaged: new Set(['thr_solid']) }).threats[0]!.advisory).toBeUndefined();
  });

  it('a single-run lead keeps its own advisory kind; the surface rule does not change it', () => {
    const lead = threat({ id: 'thr_lead', foundBy: 'single_run', votes: 1, verification: { keep: true, reason: 'r' } });
    expect(applyChangeImpact([lead], null, { rules: true, injectionSuspected: false, surface: noSurface }).threats[0]!.advisory?.kind).toBe('single_run');
  });
});
