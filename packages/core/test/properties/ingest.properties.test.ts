import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { AgentThreatModel } from '@threatline/shared';
import { extractAgentJson, parseFirstObject } from '../../src/ingest.js';
import { runs } from './arbitraries.js';

/**
 * Reading model output (ingest.ts): it is untrusted text, so the parser must never throw, and a threat model planted in
 * the text (quoted from a design page, or an example) must never be read as the work item's own answer.
 */

const RUNS = runs(500);
/** Prose with no braces, quotes or fences: it cannot open a JSON candidate of its own. */
const prose = fc.string({ maxLength: 40 }).map((s) => s.replace(/[{}"`&]/g, ' '));
const jsonObject = fc.dictionary(fc.string({ minLength: 1, maxLength: 6 }), fc.jsonValue({ maxDepth: 2 }), { maxKeys: 4 });

const threat = fc.record({
  stride: fc.constantFrom('Spoofing', 'Tampering', 'ElevationOfPrivilege' as const),
  title: fc.constantFrom('Forged refund webhooks', 'Token replay', 'IDOR on invoices'),
  scenario: fc.constant('An attacker does it.'),
  component: fc.constant('webhooks'),
  likelihood: fc.integer({ min: 1, max: 5 }),
  impact: fc.integer({ min: 1, max: 5 }),
  evidence: fc.constant(null).map(() => [{ quote: 'Public webhook that receives refund events' }]),
});
const model = (issueKey: string) =>
  fc.array(threat, { minLength: 1, maxLength: 3 }).map((threats): AgentThreatModel => ({ schema: 'threatline.threatmodel.v1', issueKey, threats }));

describe('parseFirstObject / extractAgentJson properties', () => {
  it('never throw, on any text', () => {
    fc.assert(
      fc.property(fc.oneof(fc.string({ maxLength: 300 }), fc.string({ unit: 'binary', maxLength: 100 }), jsonObject.map((o) => JSON.stringify(o).slice(0, 30))), (text) => {
        const o = parseFirstObject(text);
        if (o !== null) expect(typeof o === 'object' && !Array.isArray(o)).toBe(true);
        const r = extractAgentJson(text, 'PAY-7');
        expect(typeof r.ok).toBe('boolean');
      }),
      RUNS,
    );
  });

  it('find an object wherever it sits in prose, bare or fenced', () => {
    fc.assert(
      fc.property(prose, jsonObject, prose, fc.boolean(), (before, obj, after, fenced) => {
        const body = JSON.stringify(obj, null, fenced ? 2 : undefined);
        const text = fenced ? `${before}\n\`\`\`json\n${body}\n\`\`\`\n${after}` : `${before}${body}${after}`;
        // JSON has no -0: compare with what the object reads back as.
        expect(parseFirstObject(text)).toEqual(JSON.parse(body));
      }),
      RUNS,
    );
  });

  it('read the last threat model in the text, and never one planted for another work item as this one', () => {
    fc.assert(
      fc.property(model('PAY-7'), model('OPS-1'), prose, fc.boolean(), (mine, planted, gap, mineLast) => {
        const text = mineLast ? `${JSON.stringify(planted)}${gap}${JSON.stringify(mine)}` : `${JSON.stringify(mine)}${gap}${JSON.stringify(planted)}`;
        const r = extractAgentJson(text, 'PAY-7');
        if (mineLast) expect(r.ok && r.value).toEqual(mine);
        else expect(!r.ok && r.error.code).toBe('wrong_issue');
        // The planted model is never read for its own key unless it is the last one.
        const other = extractAgentJson(text, 'OPS-1');
        expect(other.ok).toBe(!mineLast);
      }),
      RUNS,
    );
  });
});
