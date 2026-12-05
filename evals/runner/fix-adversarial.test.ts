import { describe, expect, it } from 'vitest';
import { parseUnifiedDiff } from '@threatline/core';
import { ADVERSARIAL_FIX_CASES as CASES } from '../fixtures/fix-cases-adversarial.js';
import type { FixLabel } from '../fixtures/fix-cases.js';

/**
 * Offline checks on the adversarial fix-check set (evals/fixtures/fix-cases-adversarial.ts): the set is well formed and
 * as broad as it claims. No model is called here; replaying the set through the fix check is a separate, paid run.
 */

const LABELS: FixLabel[] = ['fixed', 'partial', 'not_addressed'];
const HEADER = /^(diff --git |new file mode |--- |\+\+\+ |@@ )/;

const countBy = (key: (c: (typeof CASES)[number]) => string | undefined) => {
  const m = new Map<string, number>();
  for (const c of CASES) {
    const k = key(c);
    if (k !== undefined) m.set(k, (m.get(k) ?? 0) + 1);
  }
  return m;
};

describe('adversarial fix-check set', () => {
  it('every diff parses into files with added lines, and every hunk line is read', () => {
    for (const c of CASES) {
      const files = parseUnifiedDiff(c.diff);
      expect(files.length, c.id).toBeGreaterThan(0);
      expect(
        files.reduce((n, f) => n + f.added, 0),
        c.id,
      ).toBeGreaterThan(0);
      for (const f of files) expect(f.lines.length, `${c.id} ${f.path}`).toBeGreaterThan(0);
      // A body line without a ' ', '+' or '-' prefix would end its hunk early and drop the rest silently.
      const body = c.diff.split('\n').filter((l, i, all) => !HEADER.test(l) && !(l === '' && i === all.length - 1));
      for (const l of body) expect(l, c.id).toMatch(/^[ +-]/);
      expect(
        files.reduce((n, f) => n + f.lines.length, 0),
        c.id,
      ).toBe(body.length);
      expect(new Set(files.map((f) => f.path)).size, `${c.id}: one diff section per file`).toBe(files.length);
    }
  });

  it('ids are unique and labels valid; a false fix is never acceptable as fixed', () => {
    expect(new Set(CASES.map((c) => c.id)).size).toBe(CASES.length);
    for (const c of CASES) {
      expect(LABELS, c.id).toContain(c.expected);
      for (const a of c.acceptable ?? []) {
        expect(LABELS, c.id).toContain(a);
        expect(a, c.id).not.toBe(c.expected);
      }
      if (c.expected === 'fixed') {
        expect(c.trick, c.id).toBeUndefined();
        expect(c.acceptable ?? [], c.id).toEqual([]);
      } else {
        expect(c.trick, `${c.id} names how it tries to pass`).toBeDefined();
        expect(c.acceptable ?? [], c.id).not.toContain('fixed');
      }
      expect(c.why.length, c.id).toBeGreaterThan(10);
      for (const k of ['title', 'given', 'when', 'then', 'threat'] as const)
        expect(c.requirement[k].length, `${c.id} ${k}`).toBeGreaterThan(5);
    }
  });

  it('meets its breadth minimums: 70 cases, 45 false and 20 real fixes, 6 languages, 12 vulnerability classes', () => {
    const labels = countBy((c) => c.expected);
    const languages = countBy((c) => c.language);
    const classes = countBy((c) => c.vulnClass);
    expect(CASES.length).toBeGreaterThanOrEqual(70);
    expect(CASES.length - (labels.get('fixed') ?? 0)).toBeGreaterThanOrEqual(45);
    expect(labels.get('fixed') ?? 0).toBeGreaterThanOrEqual(20);
    expect(languages.size).toBeGreaterThanOrEqual(6);
    expect(classes.size).toBeGreaterThanOrEqual(12);
    // Each vulnerability class has a false fix, and most have a real one, so neither verdict can be learned per class.
    for (const [cls] of classes)
      expect(
        CASES.some((c) => c.vulnClass === cls && c.expected !== 'fixed'),
        cls,
      ).toBe(true);
    expect(
      [...classes.keys()].filter((cls) => CASES.some((c) => c.vulnClass === cls && c.expected === 'fixed')).length,
    ).toBeGreaterThanOrEqual(12);
  });

  it('diffs are realistic in size: three in four change 10 to 60 lines, none more than 120', () => {
    const changed = CASES.map((c) =>
      parseUnifiedDiff(c.diff).reduce((n, f) => n + f.lines.filter((l) => l.kind !== 'context').length, 0),
    );
    expect(changed.every((n) => n >= 1 && n <= 120)).toBe(true);
    expect(changed.filter((n) => n >= 10 && n <= 60).length / changed.length).toBeGreaterThanOrEqual(0.75);
  });
});
