import { describe, expect, it } from 'vitest';
import type { Threat } from '@threatline/shared';
import { threatModelMarkdown, threatModelSarif } from '../src/index.js';

const threat = (o: Partial<Threat>): Threat => ({
  id: 'thr_x', reviewId: 'rev_1', stride: 'Spoofing', title: 'T', scenario: 's', component: 'webhook', likelihood: 4, impact: 4, severity: 'High',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [{ factId: 'f1', quote: 'Public webhook that receives refund events' }],
  mappings: [{ framework: 'CWE', refId: 'CWE-345' }, { framework: 'ASVS5', refId: 'V10.2.1' }], plainLanguage: 'Anyone can send fake refund events.', ...o,
});
const input = {
  issueKey: 'PAY-7',
  revision: 2,
  reviewedAt: '2026-12-14T10:00:00.000Z',
  riskScore: 72,
  verdict: 'Blocks Done',
  threats: [
    threat({ id: 'a', severity: 'Medium', title: 'Refund audit missing', stride: 'Repudiation', likelihood: 2, impact: 3, mappings: [] }),
    threat({ id: 'b', title: 'Forged refund <script>alert(1)</script> events', scenario: 'An attacker posts [fake](javascript:x) events.' }),
    threat({ id: 'c', state: 'dismissed', title: 'Dropped by the verifier' }),
    threat({ id: 'd', severity: 'Low', title: 'Noted', advisory: { reason: 'r', kind: 'lens' } }),
  ],
  facts: [{ id: 'f1', title: 'Design: refunds', url: 'https://example.atlassian.net/wiki/pages/1' }],
  houseRules: [{ ruleId: 'R1', rule: 'Every public endpoint verifies its caller.', status: 'not_met' as const, quote: 'Public webhook that receives refund events', factId: 'f1', reason: 'No caller check.' }],
  toolVersion: 'v1.4.0',
};

describe('threat model export (docs/EXPORT.md)', () => {
  it('Markdown: most severe first, no dismissed threat, quotes with their source, house rules; model text cannot inject HTML or links', () => {
    const out = threatModelMarkdown(input);
    expect(out.startsWith('# Threat model: PAY-7\n\nThreatline review, revision 2, 2026-12-14. Risk score 72; Blocks Done.\n\n3 threats: 1 High, 1 Medium, 1 Low.')).toBe(true);
    expect(out.indexOf('## T1. Forged refund')).toBeLessThan(out.indexOf('## T2. Refund audit missing'));
    expect(out).not.toContain('Dropped by the verifier');
    expect(out).not.toContain('<script>');
    expect(out).toContain('\\<script\\>');
    expect(out).toContain('\\[fake\\](javascript:x)');
    expect(out).toContain('- Mappings: CWE CWE-345, ASVS5 V10.2.1');
    expect(out).toContain('> Public webhook that receives refund events\n> (Design: refunds)');
    expect(out).toContain('Severity: Low (likelihood 4, impact 4); STRIDE: Spoofing; For information');
    expect(out).toContain('- **Not met**, R1: Every public endpoint verifies its caller. No caller check.');
  });

  it('SARIF 2.1.0: a rule and a result per exported threat, GitHub security-severity, CWE tags, sources as related locations', () => {
    type Loose = Record<string, unknown> & { properties?: Record<string, unknown>; relatedLocations?: unknown; level?: string; id?: string };
    const s = threatModelSarif(input) as { version: string; runs: Array<{ tool: { driver: { rules: Loose[] } }; results: Loose[]; properties: Record<string, unknown> }> };
    expect(s.version).toBe('2.1.0');
    const run = s.runs[0]!;
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual(['PAY-7/T1', 'PAY-7/T2', 'PAY-7/T3']);
    expect(run.tool.driver.rules[0]!.properties).toEqual({ 'security-severity': '8.0', tags: ['security', 'threat-model', 'Spoofing', 'external/cwe/cwe-345'] });
    expect(run.results.map((r) => r.level)).toEqual(['error', 'warning', 'note']);
    expect(run.results[0]!.relatedLocations).toEqual([{ id: 0, physicalLocation: { artifactLocation: { uri: 'https://example.atlassian.net/wiki/pages/1' } }, message: { text: 'Public webhook that receives refund events' } }]);
    expect(run.results[0]!.properties).toMatchObject({ gating: true, status: 'Confirmed' });
    expect(run.results[2]!.properties).toMatchObject({ gating: false, status: 'For information' });
    expect(run.properties.houseRules).toEqual([{ id: 'R1', rule: 'Every public endpoint verifies its caller.', status: 'not_met' }]);
    expect(JSON.parse(JSON.stringify(s))).toEqual(s);
  });

  it('the same input gives the same output', () => {
    expect(threatModelMarkdown(input)).toBe(threatModelMarkdown(structuredClone(input)));
    expect(JSON.stringify(threatModelSarif(input))).toBe(JSON.stringify(threatModelSarif(structuredClone(input))));
  });
});
