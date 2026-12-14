import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { gatedDirs, productionReplay, RESULTS, staleRecordings } from './gates.js';
import { runFixEval } from './fix-eval.js';
import { loadRealCases, runRealCase } from './real.js';
import { replayFrom, replayLlm, saveRecording, type Recording } from './recorded.js';
import { runEval } from './run.js';
import { currentVersion, STAGES, staleness, UNKNOWN_VERSION } from './versions.js';

// A version "bump" for the tests below: each constant reads through a getter, so a test can change one and see what a
// real bump would do to the gates, then put it back.
const bump = vi.hoisted(() => ({}) as Record<string, string>);
vi.mock('@threatline/prompts', async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>();
  const mod: Record<string, unknown> = { ...real };
  for (const name of ['PROMPT_VERSION', 'EXTRACT_PROMPT_VERSION', 'GAP_PROMPT_VERSION', 'VERIFY_PROMPT_VERSION', 'COVERAGE_PROMPT_VERSION', 'COVERAGE_CHECK_PROMPT_VERSION', 'SURFACE_PROMPT_VERSION', 'FIX_CHECK_PROMPT_VERSION'])
    Object.defineProperty(mod, name, { get: () => bump[name] ?? real[name], enumerable: true });
  return mod;
});
vi.mock('./match.js', async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>();
  return Object.defineProperty({ ...real }, 'MATCH_VERSION', { get: () => bump.MATCH_VERSION ?? real.MATCH_VERSION, enumerable: true });
});
vi.mock('./judge.js', async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>();
  return Object.defineProperty({ ...real }, 'JUDGE_VERSION', { get: () => bump.JUDGE_VERSION ?? real.JUDGE_VERSION, enumerable: true });
});

const dirs: string[] = [];
afterEach(() => {
  for (const k of Object.keys(bump)) delete bump[k];
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const walk = (d: string): string[] => readdirSync(d).flatMap((e) => (statSync(join(d, e)).isDirectory() ? walk(join(d, e)) : [join(d, e)]));
const allRecordings = () =>
  walk(RESULTS)
    .filter((f) => f.endsWith('.json'))
    .map((f) => ({ file: relative(RESULTS, f), rec: JSON.parse(readFileSync(f, 'utf8')) as Recording }))
    .filter((x) => Array.isArray(x.rec.replies));

describe('recordings carry the version of the prompt that made them', () => {
  it('every recording a CI gate replays carries its stage and that stage’s current version (frozen sets: their pin)', () => {
    expect(gatedDirs().length).toBeGreaterThan(30);
    expect(staleRecordings()).toEqual([]);
  });

  it('every committed recording names its stage and a stage version, never a run label', () => {
    const bad = allRecordings().filter(({ rec }) => !rec.stage || !STAGES.includes(rec.stage) || !rec.promptVersion || rec.promptVersion === 'real-v1');
    expect(bad.map((x) => x.file)).toEqual([]);
  });

  /**
   * Recordings whose prompt version the history cannot settle (scripts/label-recordings.mjs): reported here by
   * directory, and refused by every replay. None is in a directory a gate replays.
   */
  it('recordings of unknown version are listed, with why, and none is replayed by a gate', () => {
    const unknown = allRecordings().filter(({ rec }) => rec.promptVersion === UNKNOWN_VERSION);
    const byDir = unknown.reduce<Record<string, number>>((m, { file }) => ({ ...m, [file.slice(0, file.lastIndexOf('/'))]: (m[file.slice(0, file.lastIndexOf('/'))] ?? 0) + 1 }), {});
    expect(byDir).toEqual({ 'opus-5-v1.4/verified': 10, 'recorded-pipeline': 22 });
    expect(unknown.every(({ rec }) => (rec.versionNote ?? '').length > 20)).toBe(true);
    const gated = new Set(gatedDirs().map((d) => relative(RESULTS, d.dir)));
    expect(Object.keys(byDir).filter((d) => gated.has(d))).toEqual([]);
  });

  it('staleness says which stage, and what was recorded against what is current', () => {
    const rec = { caseId: 'web-04', stage: 'verify' as const, promptVersion: 'verify@7781222' };
    expect(staleness(rec, 'verify')).toBe(`web-04, stage verify: recorded with verify@7781222, current ${currentVersion('verify')}`);
    expect(staleness(rec, 'verify', 'verify@7781222')).toBeNull();
    expect(staleness({ ...rec, promptVersion: 'v1' }, 'verify', 'verify@7781222')).toBe('web-04, stage verify: recorded with v1, pinned verify@7781222');
    expect(staleness({ ...rec, promptVersion: UNKNOWN_VERSION, versionNote: 'n' }, 'verify')).toMatch(/^web-04, stage verify: recorded with an unknown prompt version \(n\)/);
    expect(staleness(rec, 'gaps')).toBe('web-04: a verify recording replayed as stage gaps');
    expect(() => replayLlm({ ...rec, replies: [] }, 'verify')).toThrow(/^stale recording: web-04, stage verify: recorded with verify@7781222, current verify-v2\./);
  });
});

describe('bumping a prompt version fails the gates that replay that stage', () => {
  const fresh = () => runEval({ llm: null, llmName: 'recorded', subset: 'fresh', samples: 3, path: 'engine', ...productionReplay() });

  it('today’s versions: the production gate replays every fresh case', async () => {
    const r = await fresh();
    expect(r.ok && r.value.failures).toEqual([]);
  });

  it.each([
    ['PROMPT_VERSION', 'agent', 'v1.4.0', 'opus-5-v1.5/recorded'],
    ['GAP_PROMPT_VERSION', 'gaps', 'gaps-v4', 'opus-5-v1.5/gaps'],
    ['VERIFY_PROMPT_VERSION', 'verify', 'verify-v2', 'opus-5-v1.5/verified'],
    ['JUDGE_VERSION', 'judge', 'judge-v1', 'opus-5-v1.5/judged'],
  ])('%s: the production gate fails, naming stage %s, recorded %s against the bumped version', async (name, stage, was, dir) => {
    bump[name] = `${was}-next`;
    await expect(fresh()).rejects.toThrow(new RegExp(`stage ${stage}: recorded with ${was}, current ${was}-next`));
    expect(staleRecordings().filter((x) => x.startsWith(`${dir}/`)).length).toBeGreaterThan(0);
  });

  const kep = () => loadRealCases('positive').find((c) => c.id === 'kep-001')!;
  it.each([
    ['COVERAGE_PROMPT_VERSION', 'coverage', 'coverage-v1'],
    ['COVERAGE_CHECK_PROMPT_VERSION', 'coverage-check', 'coverage-check-v2'],
    ['PROMPT_VERSION', 'agent', 'v1.4.0'],
    ['MATCH_VERSION', 'match', 'match-v1'],
  ])('%s: the real-world replay of a case fails, naming stage %s', async (name, stage, was) => {
    expect((await runRealCase(kep(), { set: 'positive', mode: 'recorded' })).ok).toBe(true);
    bump[name] = `${was}-next`;
    const r = await runRealCase(kep(), { set: 'positive', mode: 'recorded' });
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error).toMatch(new RegExp(`^stale recording: .*kep-001, stage ${stage}: recorded with ${was}, current ${was}-next`));
  });

  it('FIX_CHECK_PROMPT_VERSION: the fix-check gate stops on the first stale recording', async () => {
    bump.FIX_CHECK_PROMPT_VERSION = 'fix-v1.0.1';
    await expect(runFixEval({ mode: 'recorded', model: 'recorded' })).rejects.toThrow(/stage fix-check: recorded with fix-v1\.0\.0, current fix-v1\.0\.1/);
  });

  it('EXTRACT_PROMPT_VERSION: an injection-check recording no longer replays', () => {
    const dir = mkdtempSync(join(tmpdir(), 'versions-'));
    dirs.push(dir);
    saveRecording(dir, { caseId: 'x', stage: 'extract', promptVersion: currentVersion('extract'), replies: [{ text: '{}', modelId: 'm' }] });
    expect(replayFrom(dir, 'extract')('x')).not.toBeNull();
    bump.EXTRACT_PROMPT_VERSION = 'extract-v2';
    expect(() => replayFrom(dir, 'extract')('x')).toThrow(/stage extract: recorded with extract-v1, current extract-v2/);
  });
});
