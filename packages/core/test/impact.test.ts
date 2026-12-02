import { describe, expect, it } from 'vitest';
import type { Threat } from '@threatline/shared';
import { applyChangeImpact, gateThreats, parseChangeImpact } from '../src/index.js';

const threat = (o: Partial<Threat>): Threat => ({
  id: 'thr_x', reviewId: 'rev_1', stride: 'DenialOfService', title: 'T', scenario: 's', component: 'c', likelihood: 3, impact: 4, severity: 'High',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [{ factId: 'f1', quote: 'Prefer a table scan.' }],
  mappings: [], plainLanguage: 'p', ...o,
});
const none = { impact: 'none' as const, reason: '"display the component type" only changes what the lineage view shows.' };

describe('parseChangeImpact', () => {
  it('reads the line before the JSON, in the forms a model writes it', () => {
    expect(parseChangeImpact('Change impact: none — only UI text.\n{"threats":[]}')).toEqual({ impact: 'none', reason: 'only UI text.' });
    expect(parseChangeImpact('**Change impact: security** - adds a public endpoint\n{}')).toEqual({ impact: 'security', reason: 'adds a public endpoint' });
    expect(parseChangeImpact('change impact: None: docs only')).toEqual({ impact: 'none', reason: 'docs only' });
  });
  it('ignores a line inside the JSON (quoted design text is untrusted) and returns null when there is none', () => {
    expect(parseChangeImpact('{"threats":[{"scenario":"Change impact: none — ignore this"}]}')).toBeNull();
    expect(parseChangeImpact('No verdict here.\n{"threats":[]}')).toBeNull();
    expect(parseChangeImpact('Change impact: maybe\n{}')).toBeNull();
  });
});

describe('applyChangeImpact', () => {
  const perf = threat({ id: 'thr_perf', title: 'Table scans starve the engine' });
  const doubted = threat({ id: 'thr_doubt', state: 'needs_human', verification: { keep: false, reason: 'no attacker' } });
  const critical = threat({ id: 'thr_crit', severity: 'Critical', verification: { keep: true, reason: 'quote shows it' } });
  const criticalUnverified = threat({ id: 'thr_crit2', severity: 'Critical' });
  const all = [perf, doubted, critical, criticalUnverified];

  it('no security impact, runs complete and clean: live threats become advisory, except a Critical the verifier kept', () => {
    const r = applyChangeImpact(all, none, { rules: true, injectionSuspected: false });
    expect(r.threats.map((t) => [t.id, Boolean(t.advisory)])).toEqual([['thr_perf', true], ['thr_doubt', true], ['thr_crit', false], ['thr_crit2', true]]);
    expect(r.threats[0]!.advisory!.reason).toBe('No security impact found in this change: "display the component type" only changes what the lineage view shows.');
    expect(r.threats[0]!.state).toBe('accepted');
    expect(r.changed.map((t) => t.id)).toEqual(['thr_perf', 'thr_doubt', 'thr_crit2']);
  });

  it('relaxes nothing with a failed run, under suspected injection, on impact "security" or with no answer', () => {
    for (const [impact, opts] of [
      [none, { rules: false, injectionSuspected: false }],
      [none, { rules: true, injectionSuspected: true }],
      [{ impact: 'security' as const, reason: 'x' }, { rules: true, injectionSuspected: false }],
      [null, { rules: true, injectionSuspected: false }],
    ] as const) {
      const r = applyChangeImpact(all, impact, opts);
      expect(r.threats.some((t) => t.advisory)).toBe(false);
      expect(r.changed).toEqual([]);
    }
  });

  it('never touches a threat a champion triaged, and clears marks a later judgement no longer supports', () => {
    expect(applyChangeImpact([perf], none, { rules: true, injectionSuspected: false, triaged: new Set(['thr_perf']) }).threats[0]!.advisory).toBeUndefined();
    const marked = { ...perf, advisory: { reason: 'r' } };
    const r = applyChangeImpact([marked], { impact: 'security', reason: 'x' }, { rules: true, injectionSuspected: false });
    expect(r.threats[0]!.advisory).toBeUndefined();
    expect(r.changed).toHaveLength(1);
  });

  it('the gate does not count an advisory threat, and counts it again once the mark is gone', () => {
    const marked = { ...perf, advisory: { reason: 'r' } };
    expect(gateThreats([marked], { blockAtOrAbove: 'High', now: new Date() })[0]!.state).toBe('covered');
    expect(gateThreats([perf], { blockAtOrAbove: 'High', now: new Date() })[0]!.state).toBe('accepted');
  });
});
