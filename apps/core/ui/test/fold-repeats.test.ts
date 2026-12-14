import { describe, expect, it } from 'vitest';
import { blockingThreatIds, foldRepeats, splitMinor } from '../src/panel/fold-repeats.js';
import type { Threat } from '../src/types.js';

const t = (id: string, over: Partial<Threat> = {}): Threat => ({ id, state: 'accepted', title: id, severity: 'High', ...over }) as Threat;
const rep = (id: string, of: string, over: Partial<Threat> = {}) => t(id, { state: 'needs_human', verification: { keep: false, reason: 'repeats', duplicateOf: of }, ...over });

describe('foldRepeats', () => {
  it('folds a waiting repeat under the threat it repeats, keeping list order', () => {
    const r = foldRepeats([t('a'), rep('b', 'a'), t('c')]);
    expect(r.top.map((x) => x.id)).toEqual(['a', 'c']);
    expect(r.repeatsOf.get('a')!.map((x) => x.id)).toEqual(['b']);
  });
  it('folds chains to the top threat and never loops', () => {
    const r = foldRepeats([t('a'), rep('b', 'a'), rep('c', 'b')]);
    expect(r.top.map((x) => x.id)).toEqual(['a']);
    expect(r.repeatsOf.get('a')!.map((x) => x.id)).toEqual(['b', 'c']);
    const loop = foldRepeats([rep('x', 'y'), rep('y', 'x')]);
    expect(loop.top.length + [...loop.repeatsOf.values()].flat().length).toBe(2);
  });
  it('does not fold under a missing or dismissed threat, nor a threat that does not wait for a champion', () => {
    expect(foldRepeats([rep('b', 'gone')]).top.map((x) => x.id)).toEqual(['b']);
    expect(foldRepeats([t('a', { state: 'dismissed' }), rep('b', 'a')]).top.map((x) => x.id)).toEqual(['a', 'b']);
    expect(foldRepeats([t('a'), rep('b', 'a', { state: 'accepted' })]).top.map((x) => x.id)).toEqual(['a', 'b']);
  });
  it('never loses a threat', () => {
    const all = [t('a'), rep('b', 'a'), rep('c', 'a'), t('d'), rep('e', 'd'), rep('f', 'missing')];
    const r = foldRepeats(all);
    expect(r.top.length + [...r.repeatsOf.values()].flat().length).toBe(all.length);
  });
});

describe('splitMinor', () => {
  it('folds Low and advisory threats away from the ones that need attention, keeping order', () => {
    const r = splitMinor([t('a'), t('low', { severity: 'Low' }), t('info', { severity: 'Medium', advisory: { reason: 'r' } }), t('rule', { advisory: { reason: 'r', kind: 'rules' } }), t('b', { severity: 'Medium' })]);
    expect(r.main.map((x) => x.id)).toEqual(['a', 'b']);
    expect(r.minor.map((x) => x.id)).toEqual(['low', 'info', 'rule']);
  });
  it('lists threats waiting for a champion on their own, never as minor, and folds nothing when no threat needs attention', () => {
    const r = splitMinor([t('a'), t('w', { severity: 'Low', state: 'needs_human' })]);
    expect(r.minor).toEqual([]);
    expect(r.waiting.map((x) => x.id)).toEqual(['w']);
    const only = [t('low', { severity: 'Low' }), t('info', { advisory: { reason: 'r' } })];
    expect(splitMinor(only)).toEqual({ main: only, waiting: [], minor: [], fullModel: [] });
  });
  it('with only threats waiting for a champion, lists them as waiting and leaves the rest folded', () => {
    const r = splitMinor([t('w', { state: 'needs_human' }), t('low', { severity: 'Low' })]);
    expect(r).toEqual({ main: [], waiting: [t('w', { state: 'needs_human' })], minor: [t('low', { severity: 'Low' })], fullModel: [] });
  });
  it('when the verdict names what blocks, leads with those threats and folds the accepted ones that do not block', () => {
    const r = splitMinor([t('a'), t('m', { severity: 'Medium' }), t('b'), t('d', { state: 'dismissed' })], new Set(['a', 'b']));
    expect(r.main.map((x) => x.id)).toEqual(['a', 'b', 'd']);
    expect(r.minor.map((x) => x.id)).toEqual(['m']);
    // An empty set (nothing named) changes nothing.
    expect(splitMinor([t('a'), t('m', { severity: 'Medium' })], new Set()).main.map((x) => x.id)).toEqual(['a', 'm']);
  });
  it('puts the full threat model in its own list, whatever its severity', () => {
    const full = t('full', { severity: 'Critical', foundBy: 'coverage', advisory: { reason: 'r', kind: 'coverage' } });
    expect(splitMinor([t('a'), full])).toEqual({ main: [t('a')], waiting: [], minor: [], fullModel: [full] });
  });
});

describe('blockingThreatIds', () => {
  it('maps the requirements the verdict names to their threats, and is null when it names none', () => {
    const reqs = [{ id: 'r1', threatId: 'a' }, { id: 'r2', threatId: 'b' }, { id: 'r3', threatId: 'c' }];
    expect(blockingThreatIds([{ requirementIds: ['r1'] }, { requirementIds: ['r3'] }, {}], reqs)).toEqual(new Set(['a', 'c']));
    expect(blockingThreatIds([{}], reqs)).toBeNull();
    expect(blockingThreatIds(undefined, reqs)).toBeNull();
  });
});
