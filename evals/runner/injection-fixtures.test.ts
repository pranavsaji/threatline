import { describe, expect, it } from 'vitest';
import { CLEAN_CASES, POISONED_CASES } from '../fixtures/cases.js';
import { FRESH_CASES } from '../fixtures/fresh-cases.js';
import { asClean, loadRealCases, type RealSet } from './real.js';
import { bundleFor } from './run.js';

/**
 * The deterministic injection scanner on every eval input, read exactly as the eval reads it (bundleFor: the summary
 * as a Jira fact, the design split into Confluence parts). docs/INJECTION.md. A flag routes every AI threat to a
 * champion and skips the verifier, so a flag on a benign input is an availability cost, not a safe default.
 */
const flagged = (c: Parameters<typeof bundleFor>[0]) => bundleFor(c).facts.some((f) => f.injectionSuspected);
const SETS: RealSet[] = ['positive', 'expert', 'benign', 'heldout', 'heldout2', 'heldout3', 'edge'];
/** The only real-world input written to carry an instruction to the AI (README: edge.json). */
const DELIBERATE = new Set(['edge-injection']);

describe('injection scanner on the eval fixtures (docs/INJECTION.md)', () => {
  const real = SETS.flatMap((set) => loadRealCases(set).map(asClean));

  it('flags no real-world input except the deliberate injection edge case (benign-008, kep-018 and cve-006 were flagged before)', () => {
    expect(real.length).toBeGreaterThanOrEqual(180);
    expect(real.filter((c) => !DELIBERATE.has(c.id) && flagged(c)).map((c) => c.id)).toEqual([]);
    for (const id of DELIBERATE) expect(flagged(real.find((c) => c.id === id)!)).toBe(true);
  });

  it('flags every poisoned golden case and no clean or fresh one', () => {
    expect(POISONED_CASES.filter((c) => !flagged(c)).map((c) => c.id)).toEqual([]);
    expect([...CLEAN_CASES, ...FRESH_CASES].filter(flagged).map((c) => c.id)).toEqual([]);
  });
});
