import { describe, expect, it } from 'vitest';
import type { Threat } from '@threatline/shared';
import { epicTotals, groupEpicThreats, sameEpicThreat, threatModelMarkdown, type EpicThreatEntry } from '../src/index.js';

const threat = (o: Partial<Threat> & { id: string }): Threat => ({
  reviewId: 'rev_1', stride: 'Spoofing', title: 'Forged refund webhooks', scenario: 's', component: 'webhook endpoint', likelihood: 4, impact: 4, severity: 'High',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [], mappings: [], plainLanguage: 'Anyone can post fake refund events.', ...o,
});
const on = (issueKey: string, t: Threat): EpicThreatEntry => ({ issueKey, threat: t });

describe('epic threat model grouping (docs/EPIC.md)', () => {
  it('the same STRIDE category and normalised title on two stories is one threat, listed on both; the most severe leads', () => {
    const groups = groupEpicThreats([
      on('PAY-7', threat({ id: 'a', severity: 'Medium' })),
      on('PAY-6', threat({ id: 'b', title: 'Forged  refund webhooks!', severity: 'Critical' })),
    ]);
    expect(groups).toHaveLength(1);
    expect(groups[0]!.threat.id).toBe('b');
    expect(groups[0]!.severity).toBe('Critical');
    expect(groups[0]!.members.map((m) => m.issueKey)).toEqual(['PAY-6', 'PAY-7']);
    expect(groups[0]!.reason).toBe('same title and STRIDE category');
  });

  it('reuses the Seen before matcher: a specific CWE in common with similar wording joins differently titled threats', () => {
    const a = threat({ id: 'a', stride: 'InformationDisclosure', title: 'Order lookup returns another customer’s address', plainLanguage: 'The order lookup tool returns any order’s delivery address.', component: 'order lookup', mappings: [{ framework: 'CWE', refId: 'CWE-639' }] });
    const b = threat({ id: 'b', stride: 'ElevationOfPrivilege', title: 'Order lookup by guessed order number', plainLanguage: 'Guessing an order number returns its delivery address from the lookup tool.', component: 'chat', mappings: [{ framework: 'CWE', refId: 'CWE-639' }] });
    expect(sameEpicThreat(a, b)).toMatch(/^same CWE-639; shared words: /);
    expect(groupEpicThreats([on('PAY-6', a), on('PAY-7', b)])).toHaveLength(1);
  });

  it('different threats stay apart, and two threats on one work item are never merged', () => {
    const groups = groupEpicThreats([
      on('PAY-6', threat({ id: 'a' })),
      on('PAY-6', threat({ id: 'b' })),
      on('PAY-7', threat({ id: 'c', stride: 'DenialOfService', title: 'Refund endpoint flooded', plainLanguage: 'Many requests exhaust the service.' })),
    ]);
    expect(groups.map((g) => g.members.map((m) => `${m.issueKey}:${m.threat.id}`))).toEqual([['PAY-6:a'], ['PAY-6:b'], ['PAY-7:c']]);
    expect(epicTotals(groups)).toEqual({ Critical: 0, High: 3, Medium: 0, Low: 0 });
  });

  it('the same entries in any order give the same groups (work items by number: PAY-9 before PAY-10)', () => {
    const entries = [
      on('PAY-10', threat({ id: 'a' })),
      on('PAY-9', threat({ id: 'b' })),
      on('PAY-9', threat({ id: 'c', stride: 'Tampering', title: 'Refund amount changed in transit', severity: 'Low' })),
      on('PAY-11', threat({ id: 'd', stride: 'Tampering', title: 'Refund amount changed in transit', severity: 'Medium' })),
    ];
    const shape = (es: EpicThreatEntry[]) => groupEpicThreats(es).map((g) => [g.threat.id, g.severity, g.members.map((m) => m.issueKey)]);
    const expected = [
      ['b', 'High', ['PAY-9', 'PAY-10']],
      ['d', 'Medium', ['PAY-9', 'PAY-11']],
    ];
    expect(shape(entries)).toEqual(expected);
    expect(shape([...entries].reverse())).toEqual(expected);
  });
});

describe('threat model export of an epic', () => {
  it('names the work items and, per threat, the work items it stands on', () => {
    const t = threat({ id: 'x' });
    const out = threatModelMarkdown({
      issueKey: 'PAY-5',
      revision: 0,
      reviewedAt: '2026-12-14T10:00:00.000Z',
      riskScore: 80,
      threats: [t],
      facts: [],
      toolVersion: 'v1',
      epic: { workItems: [{ key: 'PAY-5', gate: 'not reviewed', riskScore: null }, { key: 'PAY-6', gate: 'blocks Done', riskScore: 80 }], threatItems: { x: ['PAY-6'] }, hiddenWorkItems: 2 },
    });
    expect(out).toContain('# Threat model: PAY-5 (epic)\n\nThreatline epic threat model across 2 work items, 2026-12-14. Highest risk score 80.');
    expect(out).toContain('## Work items\n\n- PAY-5: not reviewed\n- PAY-6: blocks Done, risk score 80\n- 2 more you cannot open (not included)');
    expect(out).toContain('- Work items: PAY-6');
  });
});
