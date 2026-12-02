import { describe, expect, it } from 'vitest';
import { foldRepeats } from '../src/panel/fold-repeats.js';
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
