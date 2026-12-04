import { describe, expect, it } from 'vitest';
import type { Threat } from '@threatline/shared';
import { applyChangeImpact, applySuppressions, gateThreats, parseChangeImpact, ruleMatches, suggestSuppressions, unhidden, type ActiveSuppression, type DismissalRow } from '../src/index.js';

/** Change impact and suppression edges that mutation testing found unasserted (docs/TESTING.md). */

const threat = (o: Partial<Threat>): Threat => ({
  id: 'thr_x', reviewId: 'rev_1', stride: 'Tampering', title: 'Refund amount tampering', scenario: 's', component: 'refunds', likelihood: 3, impact: 3, severity: 'Medium',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [{ factId: 'f1', quote: 'q' }], mappings: [], plainLanguage: 'p', ...o,
});
const NOW = new Date('2026-12-10T00:00:00.000Z');

describe('parseChangeImpact, spacing and length', () => {
  it('reads the verdict with or without spaces, bold or dash around it', () => {
    expect(parseChangeImpact('Change impact:none - x')).toEqual({ impact: 'none', reason: 'x' });
    expect(parseChangeImpact('Change impact: **none** x')).toEqual({ impact: 'none', reason: 'x' });
    expect(parseChangeImpact('**Change impact:**none—x')).toEqual({ impact: 'none', reason: 'x' });
    expect(parseChangeImpact('Change impact: none because docs')).toEqual({ impact: 'none', reason: 'because docs' });
    expect(parseChangeImpact('Change impact: none')).toEqual({ impact: 'none', reason: '' });
    expect(parseChangeImpact('Change impact: nonesuch')).toBeNull();
  });
  it('collapses whitespace in the reason and keeps at most 400 characters of it', () => {
    expect(parseChangeImpact('Change impact: none —  only   label\ttext')).toEqual({ impact: 'none', reason: 'only label text' });
    expect(parseChangeImpact(`Change impact: none — ${'a'.repeat(450)}`)!.reason).toHaveLength(400);
  });
});

describe('applyChangeImpact, exactly', () => {
  const relax = { rules: true, injectionSuspected: false };
  it('words the advisory reason with and without the gap check\'s own, cut at 400 characters', () => {
    expect(applyChangeImpact([threat({})], { impact: 'none', reason: '' }, relax).threats[0]!.advisory).toEqual({ reason: 'No security impact found in this change.' });
    expect(applyChangeImpact([threat({})], { impact: 'none', reason: 'docs only' }, relax).threats[0]!.advisory).toEqual({ reason: 'No security impact found in this change: docs only' });
    expect(applyChangeImpact([threat({})], { impact: 'none', reason: 'r'.repeat(400) }, relax).threats[0]!.advisory!.reason).toHaveLength(400);
  });
  it('a doubted threat waiting for a champion is relaxed only when the verifier said no, its quotes were all found, it is below Critical and cites nothing flagged', () => {
    const doubted = threat({ state: 'needs_human', verification: { keep: false, reason: 'r' } });
    const marked = (t: Threat, o = {}) => !!applyChangeImpact([t], { impact: 'none', reason: '' }, { ...relax, ...o }).threats[0]!.advisory;
    expect(marked(doubted)).toBe(true);
    expect(marked({ ...doubted, verification: { keep: true, reason: 'r' } })).toBe(false);
    expect(marked({ ...doubted, verification: undefined })).toBe(false);
    expect(marked({ ...doubted, grounding: 'weak' })).toBe(false);
    expect(marked({ ...doubted, severity: 'Critical' })).toBe(false);
    expect(marked(doubted, { taintedFacts: new Set(['f9']) })).toBe(true);
    expect(marked({ ...doubted, citations: [{ factId: 'f1', quote: 'q' }, { factId: 'f2', quote: 'q' }] }, { taintedFacts: new Set(['f2']) })).toBe(false);
    expect(marked({ ...doubted, state: 'dismissed' })).toBe(false);
  });
  it('an advisory mark of the right kind is kept as it is; one of another kind is replaced', () => {
    const t = threat({ advisory: { reason: 'earlier' } });
    const r = applyChangeImpact([t], { impact: 'none', reason: 'now' }, relax);
    expect(r.threats[0]).toBe(t);
    expect(r.changed).toEqual([]);
    const wrong = threat({ origin: 'baseline', advisory: { reason: 'earlier' } });
    const w = applyChangeImpact([wrong], null, { rules: true, quorum: true, injectionSuspected: false });
    expect(w.threats[0]!.advisory?.kind).toBe('rules');
    expect(w.changed).toHaveLength(1);
  });
});

describe('suppressions, exactly', () => {
  const rule = (o: Partial<ActiveSuppression> = {}): ActiveSuppression => ({ id: 'rule_1', stride: 'Tampering', title: 'Refund amount tampering', reason: 'accepted by the team', expiresAt: '2027-01-01T00:00:00.000Z', ...o });

  it('a rule naming a component matches only that component; one without matches any', () => {
    const t = threat({});
    expect(ruleMatches(rule({ component: 'refunds' }), t)).toBe(true);
    expect(ruleMatches(rule({ component: 'auth service' }), t)).toBe(false);
    expect(ruleMatches(rule(), { ...t, component: 'auth service' })).toBe(true);
  });

  it('a rule stops hiding at its expiry instant, and a suppression stops holding at its own', () => {
    const at = (expiresAt: string) => {
      const ts = [threat({})];
      return applySuppressions(ts, [rule({ expiresAt })], { blockAtOrAbove: 'High', injectionSuspected: false, now: NOW }).size;
    };
    expect(at(NOW.toISOString())).toBe(0);
    expect(at(new Date(NOW.getTime() + 1).toISOString())).toBe(1);
    const hidden = threat({ state: 'suppressed', suppression: { ruleId: 'rule_1', reason: 'r', expiresAt: NOW.toISOString(), outcome: 'hidden', restoreTo: 'needs_human' } });
    expect(gateThreats([hidden], { blockAtOrAbove: 'High', now: NOW })[0]!.state).toBe('needs_human');
    expect(gateThreats([hidden], { blockAtOrAbove: 'High', now: new Date(NOW.getTime() - 1) })[0]!.state).toBe('suppressed');
    // Only a hidden outcome is trusted.
    expect(gateThreats([{ ...hidden, suppression: { ...hidden.suppression!, outcome: 'blocking', expiresAt: '2027-01-01T00:00:00.000Z' } }], { blockAtOrAbove: 'High', now: NOW })[0]!.state).toBe('needs_human');
  });

  it('records the rule on a blocking threat it could not hide, and drops a stale mark from one it no longer matches', () => {
    const ts = [threat({ id: 'a', severity: 'High' }), threat({ id: 'b', title: 'Something else entirely', suppression: { ruleId: 'old', reason: 'r', expiresAt: 'x', outcome: 'blocking' } })];
    applySuppressions(ts, [rule()], { blockAtOrAbove: 'High', injectionSuspected: false, now: NOW });
    expect(ts[0]!.suppression).toEqual({ ruleId: 'rule_1', reason: 'accepted by the team', expiresAt: '2027-01-01T00:00:00.000Z', outcome: 'blocking' });
    expect(ts[0]!.state).toBe('accepted');
    expect(ts[1]!.suppression).toBeUndefined();
  });

  it('the gate relaxes an advisory mark only on a threat in force of the matching kind', () => {
    const g = (t: Threat) => gateThreats([t], { blockAtOrAbove: 'High', now: NOW })[0]!.state;
    expect(g(threat({ advisory: { reason: 'r', kind: 'coverage' }, foundBy: 'coverage' }))).toBe('covered');
    expect(g(threat({ advisory: { reason: 'r', kind: 'coverage' }, foundBy: 'coverage', state: 'needs_human' }))).toBe('needs_human');
    expect(g(threat({ advisory: { reason: 'r', kind: 'coverage' } }))).toBe('accepted');
    expect(g(threat({ advisory: { reason: 'r' } }))).toBe('covered');
    expect(g(threat({ advisory: { reason: 'r' }, state: 'proposed' }))).toBe('proposed');
    const doubted = threat({ advisory: { reason: 'r' }, state: 'needs_human', verification: { keep: false, reason: 'r' } });
    expect(g(doubted)).toBe('covered');
    expect(g({ ...doubted, advisory: { reason: 'r', kind: 'rules' } })).toBe('needs_human');
    expect(g({ ...doubted, grounding: 'weak' })).toBe('needs_human');
    expect(g({ ...doubted, origin: 'baseline' })).toBe('needs_human');
  });

  it('unhiding gives back the state a rule hid, and leaves anything else alone', () => {
    const hidden = threat({ state: 'suppressed', suppression: { ruleId: 'rule_1', reason: 'r', expiresAt: 'x', outcome: 'hidden', restoreTo: 'proposed' } });
    expect(unhidden(hidden)).toEqual({ ...hidden, state: 'proposed', suppression: { ruleId: 'rule_1', reason: 'r', expiresAt: 'x', outcome: 'unhidden' } });
    expect(unhidden({ ...hidden, suppression: { ruleId: 'rule_1', reason: 'r', expiresAt: 'x', outcome: 'hidden' } }).state).toBe('accepted');
    const plain = threat({});
    expect(unhidden(plain)).toBe(plain);
    const bare = threat({ state: 'suppressed' });
    expect(unhidden(bare)).toBe(bare);
  });
});

describe('suggestSuppressions, ordering and wording', () => {
  const d = (n: number, o: Partial<DismissalRow> = {}): DismissalRow => ({
    threatId: `t${n}`, component: 'reset api', title: 'Reset endpoint can be flooded', stride: 'DenialOfService', actor: 'acc-champ', reason: 'false_positive',
    issueId: `100${String(n).padStart(2, '0')}`, issueKey: `PAY-${n}`, projectKey: 'PAY', at: `2026-11-${String(n).padStart(2, '0')}T00:00:00.000Z`, ...o,
  });
  const range = (a: number, b: number, o: Partial<DismissalRow> = {}) => Array.from({ length: b - a + 1 }, (_, k) => d(a + k, o));

  it('names at most five work items, then an ellipsis; at most ten pieces of evidence; the most common reason and title', () => {
    const rows = [...range(1, 11), d(12, { reason: 'not_applicable' }), d(13, { reason: 'not_applicable', title: 'Reset endpoint flooded' })];
    const [s] = suggestSuppressions(rows, []);
    expect(s!.suggestedReason).toBe('Dismissed as a false positive on 13 work items (PAY-13, PAY-12, PAY-11, PAY-10, PAY-9, …).');
    expect(s!.evidence).toHaveLength(10);
    expect(s!.title).toBe('Reset endpoint can be flooded');
    expect(suggestSuppressions(range(1, 5), [])[0]!.suggestedReason).toBe('Dismissed as a false positive on 5 work items (PAY-5, PAY-4, PAY-3, PAY-2, PAY-1).');
    // A tie goes to the first seen (the newest).
    const tie = [d(1, { reason: 'not_applicable' }), d(2, { reason: 'not_applicable' }), d(3), d(4)];
    expect(suggestSuppressions(tie, [])[0]!.suggestedReason).toBe('Dismissed as a false positive on 4 work items (PAY-4, PAY-3, PAY-2, PAY-1).');
  });

  it('a dismissal joins a kind when it is like any one of its members, not all', () => {
    const rows = [d(1, { title: 'Reset endpoint can be flooded' }), d(2, { title: 'Reset endpoint can be flooded with requests' }), d(3, { title: 'Reset endpoint can be flooded with requests by bots' })];
    expect(suggestSuppressions(rows, [])[0]!.workItems).toBe(3);
  });

  it('most work items first, then project, then title; at most max', () => {
    const a = range(1, 4, { projectKey: 'OPS' });
    const b = range(11, 13, { projectKey: 'APP', title: 'Session cookie missing the secure flag', stride: 'InformationDisclosure' });
    const c = range(21, 23, { projectKey: 'APP', title: 'Admin export reachable without auth', stride: 'ElevationOfPrivilege' });
    const out = suggestSuppressions([...b, ...a, ...c], []);
    expect(out.map((s) => [s.projectKey, s.workItems, s.title])).toEqual([
      ['OPS', 4, 'Reset endpoint can be flooded'],
      ['APP', 3, 'Admin export reachable without auth'],
      ['APP', 3, 'Session cookie missing the secure flag'],
    ]);
    expect(suggestSuppressions([...b, ...a, ...c], [], { max: 2 })).toHaveLength(2);
    expect(suggestSuppressions([...b, ...a, ...c], [], { minWorkItems: 4 })).toHaveLength(1);
  });
});
