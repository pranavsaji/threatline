import { describe, expect, it } from 'vitest';
import type { Threat } from '@threatline/shared';
import { applyVerification, calibrate, parseUnifiedDiff } from '../src/index.js';

/** Verifier covers and diff hunk counting: behaviour mutation testing found pinned only by chance draws (docs/TESTING.md). */

const threat = (o: Partial<Threat>): Threat => ({
  id: 'thr_x', reviewId: 'rev_1', stride: 'Tampering', title: 'T', scenario: 's', component: 'c', likelihood: 4, impact: 4, severity: 'High',
  votes: 3, samples: 3, grounding: 'supported', confidence: 1, state: 'accepted', origin: 'agent', citations: [{ factId: 'f1', quote: 'q' }], mappings: [], plainLanguage: 'p', ...o,
});
const v4 = (threatId: string, keep: boolean, o: object = {}) => ({ threatId, keep, reason: 'r', ...o });
const opts = { injectionSuspected: false, rules: true, blockAtOrAbove: 'High' as const };

describe('applyVerification covers, exactly', () => {
  it('finds the cover by its id, not the first threat', () => {
    const r = applyVerification([threat({ id: 'other', severity: 'Low' }), threat({ id: 'cov' }), threat({ id: 'low', severity: 'Medium' })], [v4('other', true), v4('cov', true), v4('low', false, { duplicateOf: 'cov' })], opts);
    expect(r.threats[2]).toMatchObject({ state: 'covered', coveredBy: 'cov' });
  });

  it('a cover with no verdict, or less severe than the duplicate, covers nothing; an equally severe one does', () => {
    expect(applyVerification([threat({ id: 'cov' }), threat({ id: 'rule', origin: 'baseline' })], [v4('rule', false, { duplicateOf: 'cov' })], opts).threats[1]!.state).toBe('dismissed');
    const run = (coverSeverity: Threat['severity']) =>
      applyVerification([threat({ id: 'cov', severity: coverSeverity }), threat({ id: 'low', severity: 'Medium' })], [v4('cov', true), v4('low', false, { duplicateOf: 'cov' })], opts).threats[1]!.state;
    expect(run('Low')).toBe('dismissed');
    expect(run('Medium')).toBe('covered');
  });

  it('a below-threshold duplicate of a threat the verifier gave no verdict is dismissed, not covered', () => {
    expect(applyVerification([threat({ id: 'cov' }), threat({ id: 'low', severity: 'Medium' })], [v4('low', false, { duplicateOf: 'cov' })], opts).threats[1]!.state).toBe('dismissed');
  });

  it('a gap-check candidate citing any flagged source stays hidden', () => {
    const gap = threat({ foundBy: 'gap_check', state: 'dismissed', dismissReason: 'unconfirmed', citations: [{ factId: 'f1', quote: 'q' }, { factId: 'bad', quote: 'q' }] });
    expect(applyVerification([gap], [v4('thr_x', true)], { ...opts, taintedFacts: new Set(['bad']) }).threats[0]!.state).toBe('dismissed');
  });

  it('a threat sent to a champion keeps its severity, even with rules and a lower proposal', () => {
    expect(applyVerification([threat({})], [v4('thr_x', false, { severity: 'Medium' })], opts).threats[0]).toMatchObject({ state: 'needs_human', severity: 'High' });
  });

  it('calibration keeps at most 300 characters of the reason', () => {
    expect(calibrate(threat({ verification: { keep: true, reason: 'x'.repeat(350) } }), 'Medium', { rules: true, blockAtOrAbove: 'High', tainted: false }).calibration!.reason).toHaveLength(300);
  });
});

describe('parseUnifiedDiff hunk counting', () => {
  it('keeps a blank context line, skips "no newline" markers, and a trailing newline is not a line', () => {
    const text = 'diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1,3 +1,3 @@\n-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file\n\n keep\n';
    expect(parseUnifiedDiff(text)[0]!.lines).toEqual([
      { line: 0, kind: 'remove', text: 'old' },
      { line: 1, kind: 'add', text: 'new' },
      { line: 2, kind: 'context', text: '' },
      { line: 3, kind: 'context', text: 'keep' },
    ]);
  });

  it('past its counts a hunk is over: what follows is not read as part of it', () => {
    expect(parseUnifiedDiff('diff --git a/a.ts b/a.ts\n@@ -1,1 +1,1 @@\n-a\n+b\n c\n-d\n')[0]!.lines).toEqual([
      { line: 0, kind: 'remove', text: 'a' },
      { line: 1, kind: 'add', text: 'b' },
    ]);
    expect(parseUnifiedDiff('diff --git a/a.ts b/a.ts\n@@ -1,2 +1,2 @@\n c\n-a\n+b\n d\n')[0]!.lines).toEqual([
      { line: 1, kind: 'context', text: 'c' },
      { line: 0, kind: 'remove', text: 'a' },
      { line: 2, kind: 'add', text: 'b' },
    ]);
  });
});
