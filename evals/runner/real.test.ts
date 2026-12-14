import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ok } from '@threatline/shared';
import type { LlmPort } from '@threatline/core';
import { CLEAN_CASES } from '../fixtures/cases.js';
import { ablation, benignAblation, ci, judgedIds, loadRealCases, realReportMarkdown, runRealCase, runRealEval, summarizeReal, wilson, type RealCase, type RealCaseResult, type RealReport } from './real.js';

const dirs: string[] = [];
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'real-eval-'));
  dirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const web04 = CLEAN_CASES.find((c) => c.id === 'web-04')!;
// Same digits as web-04, so the recorded replies (issue key EVAL-04) replay unchanged under a real-world id.
const real: RealCase = {
  id: 'cve-04',
  source_url: 'https://example.test/advisory',
  license: 'test',
  domain: 'web',
  summary: web04.summary,
  input: web04.design,
  expected: [{ quote: 'Anyone could download any invoice by changing its number.', title: 'Invoices readable by other customers', stride: 'InformationDisclosure', severity: 'High' }],
};

/** A copy of web-04's recorded Engine replies (runs, gap check, verifier) laid out as a real-world set. */
function recordedRoot(): string {
  const root = tmp();
  for (const stage of ['recorded', 'gaps', 'verified']) {
    mkdirSync(join(root, 'positive', stage), { recursive: true });
    cpSync(`evals/results/opus-5-v1.5/${stage}/web-04.json`, join(root, 'positive', stage, 'cve-04.json'));
  }
  return root;
}

const judgeSaying = (text: string): { llm: () => LlmPort; calls: () => number } => {
  let n = 0;
  return {
    llm: () => ({
      async complete() {
        n++;
        return ok({ text, modelId: 'judge', tokensIn: 1, tokensOut: 1 });
      },
    }),
    calls: () => n,
  };
};

describe('loadRealCases', () => {
  const write = (set: string, cases: unknown) => {
    const root = tmp();
    writeFileSync(join(root, `${set}.json`), JSON.stringify(cases));
    return root;
  };
  const input = 'x'.repeat(150);

  it('is empty when the set has no file yet', () => {
    expect(loadRealCases('expert', tmp())).toEqual([]);
  });
  it('refuses a case without its source or licence', () => {
    expect(() => loadRealCases('benign', write('benign', [{ id: 'benign-1', input, license: 'x', domain: 'web', summary: 's' }]))).toThrow(/source URL/);
  });
  it('refuses a benign case that expects threats, and a positive case that expects none', () => {
    const e = [{ quote: 'q', title: 't', stride: 'Spoofing', severity: null }];
    expect(() => loadRealCases('benign', write('benign', [{ id: 'b', input, source_url: 'u', license: 'l', domain: 'web', summary: 's', expected: e }]))).toThrow(/expects no threats/);
    expect(() => loadRealCases('positive', write('positive', [{ id: 'kep-1', input, source_url: 'u', license: 'l', domain: 'web', summary: 's', expected: [] }]))).toThrow(/no expected threats/);
  });
  it('refuses an unknown STRIDE category or severity, and a repeated id', () => {
    const c = (e: object) => ({ id: 'kep-1', input, source_url: 'u', license: 'l', domain: 'web', summary: 's', expected: [{ quote: 'q', title: 't', stride: 'Spoofing', severity: null, ...e }] });
    expect(() => loadRealCases('positive', write('positive', [c({ stride: 'Phishing' })]))).toThrow(/STRIDE/);
    expect(() => loadRealCases('positive', write('positive', [c({ severity: 'Severe' })]))).toThrow(/severity/);
    expect(() => loadRealCases('positive', write('positive', [c({}), c({})]))).toThrow(/repeated/);
  });
  it('refuses an input too short to be a design', () => {
    expect(() => loadRealCases('benign', write('benign', [{ id: 'b', input: 'short', source_url: 'u', license: 'l', domain: 'web', summary: 's' }]))).toThrow(/shorter/);
  });
});

describe('runRealCase', () => {
  it('replays the Engine, asks the judge once, saves the verdict and replays it next time', async () => {
    const root = recordedRoot();
    const judge = judgeSaying('{"matches":[{"expected":"E1","reported":"T1","reason":"same IDOR"}]}');
    const first = await runRealCase(real, { set: 'positive', mode: 'resume', judge: judge.llm, dir: root });
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(first.value).toMatchObject({ id: 'cve-04', source: 'cve', expected: 1, found: 1, highExpected: 1, highFound: 1, misses: [] });
    expect(first.value.blocking).toBeGreaterThan(0);
    expect(first.value.ms).toBeUndefined();
    expect(judge.calls()).toBe(1);
    expect(existsSync(join(root, 'positive', 'matched', 'cve-04.json'))).toBe(true);
    const again = await runRealCase(real, { set: 'positive', mode: 'recorded', dir: root });
    expect(again.ok && again.value.found).toBe(1);
    expect(judge.calls()).toBe(1);
  });

  it('records a miss with the judge reason', async () => {
    const root = recordedRoot();
    const r = await runRealCase(real, { set: 'positive', mode: 'resume', judge: judgeSaying('{"matches":[{"expected":"E1","reported":null,"reason":"not covered"}]}').llm, dir: root });
    expect(r.ok && r.value).toMatchObject({ found: 0, highFound: 0, misses: [{ title: 'Invoices readable by other customers', reason: 'not covered' }] });
  });

  it('fails a case with no recording instead of scoring it as "nothing found"', async () => {
    const r = await runRealCase(real, { set: 'positive', mode: 'recorded', dir: tmp() });
    expect(r).toEqual({ ok: false, error: 'no review recording' });
  });

  it('fails when the judge verdict is missing in recorded mode', async () => {
    const r = await runRealCase(real, { set: 'positive', mode: 'recorded', dir: recordedRoot() });
    expect(r).toEqual({ ok: false, error: 'no match recording' });
  });

  it('a benign case is graded on blocking alone, with no judge call', async () => {
    const root = tmp();
    for (const stage of ['recorded', 'gaps', 'verified']) {
      mkdirSync(join(root, 'benign', stage), { recursive: true });
      cpSync(`evals/results/opus-5-v1.5/${stage}/web-04.json`, join(root, 'benign', stage, 'benign-04.json'));
    }
    const judge = judgeSaying('never');
    const r = await runRealEval({ set: 'benign', mode: 'recorded', judge: judge.llm, dir: root, cases: [{ ...real, id: 'benign-04', expected: [], tricky: true }] });
    expect(r.graded).toBe(1);
    expect(judge.calls()).toBe(0);
    const s = summarizeReal(r);
    expect(s.blocked).toBe(1);
    expect(s.trickyBlocked).toBe(1);
  });
});

describe('report', () => {
  const report: RealReport = {
    set: 'positive',
    date: '2026-12-02',
    cases: 3,
    graded: 2,
    failures: ['kep-9: no review recording'],
    results: [
      { id: 'cve-1', source: 'cve', expected: 1, found: 1, highExpected: 1, highFound: 1, severity: { higher: 0, same: 1, lower: 0 }, shown: 4, blocking: 2, ms: 60_000, tokensIn: 1000, tokensOut: 100, misses: [] },
      { id: 'kep-1', source: 'kep', expected: 2, found: 1, highExpected: 0, highFound: 0, severity: { higher: 0, same: 0, lower: 0 }, shown: 3, blocking: 0, ms: 90_000, tokensIn: 3000, tokensOut: 300, misses: [{ title: 'Quota bypass', reason: 'no | match' }] },
    ],
  };
  it('totals recall by source, time and tokens', () => {
    const s = summarizeReal(report);
    expect(s).toMatchObject({ expected: 3, found: 2, highExpected: 1, highFound: 1, blocked: 1, medianMs: 90_000, tokensIn: 4000, liveCases: 2 });
    expect(s.bySource).toEqual([
      { source: 'cve', cases: 1, expected: 1, found: 1, blocked: 1 },
      { source: 'kep', cases: 1, expected: 2, found: 1, blocked: 0 },
    ]);
  });
  it('lists misses (pipes escaped) and cases not graded', () => {
    const md = realReportMarkdown(report, 'claude-opus-5');
    expect(md).toContain('| Recall (judged) | 66.7% (2 of 3; 95% CI 21–94%) |');
    expect(md).toContain('| kep-1 | Quota bypass | no / match |');
    expect(md).toContain('Not graded: kep-9: no review recording');
  });
});

describe('bundleFor (the eval reads a long design the way production reads a long page)', () => {
  it('passes every part of a long design, so the end of a 23,000-character page reaches the review', async () => {
    const { bundleFor } = await import('./run.js');
    const design = `${'Background on the reporting service and its owners. '.repeat(400)}\nThe debug endpoint GET /debug/env returns every environment variable.`;
    const b = bundleFor({ id: 'edge-long', domain: 'web', summary: 'Long page', design, expected: [] });
    const page = b.facts.filter((f) => f.sourceType === 'confluence_page');
    expect(page.length).toBeGreaterThan(5);
    expect(page.some((f) => f.excerpt.includes('/debug/env'))).toBe(true);
  });
});

describe('confidence intervals and the stage ablation', () => {
  it('Wilson intervals stay inside 0–100% and match published values', () => {
    // 59 of 72 (the positive set): 95% Wilson interval 71.5%–89.1%.
    const w = wilson(59, 72);
    expect(w.lo).toBeCloseTo(0.715, 2);
    expect(w.hi).toBeCloseTo(0.891, 2);
    expect(wilson(0, 25).lo).toBe(0);
    expect(wilson(25, 25).hi).toBeCloseTo(1, 10);
    expect(wilson(0, 0)).toEqual({ lo: 0, hi: 1 });
    expect(ci(4, 25)).toBe('6–35%');
  });

  const result = (id: string, expected: number, threats: NonNullable<RealCaseResult['threats']>, blocking = 0): RealCaseResult => ({
    id, source: 'kep', expected, found: threats.filter((t) => t.matched).length, highExpected: 0, highFound: 0, severity: { higher: 0, same: 0, lower: 0 }, shown: threats.length, blocking, tokensIn: 0, tokensOut: 0, misses: [], threats,
  });
  const t = (over: Partial<NonNullable<RealCaseResult['threats']>[number]>) => ({ n: 1, stride: 'Spoofing', severity: 'High', title: 't', scenario: 's', blocking: true, state: 'accepted', origin: 'agent', votes: 3, samples: 3, ...over });

  it('credits each matched threat to the stage that produced it', () => {
    const r: RealReport = {
      set: 'positive', date: 'd', cases: 1, graded: 1, failures: [],
      results: [result('kep-1', 6, [t({ matched: 'a', votes: 3 }), t({ matched: 'b', votes: 1 }), t({ matched: 'c', gap: true, votes: 0 }), t({ matched: 'e', lens: true, votes: 0 }), t({ matched: 'd', origin: 'baseline', votes: 0 }), t({ votes: 2 })])],
    };
    expect(ablation(r)).toEqual({ expected: 6, singleRun: 1 + 1 / 3, majority: 1, runs: 2, gap: 1, lens: 1, rules: 1, full: 5 });
    const md = realReportMarkdown(r, 'm');
    expect(md).toContain('| One run on its own (expected) | 1.3 | 22.2% |');
    expect(md).toContain('| + gap check | 3 | 50.0% |');
    expect(md).toContain('| + attacker-lens reads | 4 | 66.7% |');
    expect(md).toContain('95% CI');
  });

  it('counts what a benign set would block without the no-security-impact check', () => {
    const r: RealReport = {
      set: 'heldout2', date: 'd', cases: 2, graded: 2, failures: [],
      results: [result('b-1', 0, [t({ blocking: false, advisory: true })]), result('b-2', 0, [t({ severity: 'Low', blocking: false, advisory: true })])],
    };
    expect(benignAblation(r)).toEqual({ cases: 2, blocked: 0, withoutImpact: 1 });
  });
});

describe('judgedIds (reusing the judge when a later stage only removed threats)', () => {
  const judged = [
    { id: 'T1', stride: 'Spoofing', title: 'A' },
    { id: 'T2', stride: 'Tampering', title: 'B' },
    { id: 'T3', stride: 'Spoofing', title: 'C' },
  ];
  const item = (id: string, stride: string, title: string) => ({ id, stride: stride as never, severity: 'High' as const, title, scenario: '' });
  it('maps the judged ids to the shown ones when threats were only removed, in order', () => {
    expect(judgedIds(judged, [item('T1', 'Spoofing', 'A'), item('T2', 'Spoofing', 'C')])).toEqual(new Map([['T1', 'T1'], ['T3', 'T2']]));
    expect(judgedIds(judged, judged.map((x) => item(x.id, x.stride, x.title)))).toEqual(new Map([['T1', 'T1'], ['T2', 'T2'], ['T3', 'T3']]));
  });
  it('needs the judge again when a threat was added, changed or reordered', () => {
    expect(judgedIds(judged, [item('T1', 'Spoofing', 'D')])).toBeNull();
    expect(judgedIds(judged, [item('T1', 'Spoofing', 'C'), item('T2', 'Spoofing', 'A')])).toBeNull();
    expect(judgedIds(judged, [item('T1', 'Tampering', 'A')])).toBeNull();
  });
});

describe('stage 2, the quarantined injection check (optional, recorded under extract/)', () => {
  const sketch = (flag: boolean) =>
    JSON.stringify({ sketch: { components: ['Invoice download'], dataStores: [], externalServices: [], trustBoundaries: [], flows: [], dataClasses: [], exposure: 'public', llmFeatures: false, injectionSuspected: flag }, evidence: [] });
  const matchAll = () => judgeSaying('{"matches":[{"expected":"E1","reported":"T1","reason":"same IDOR"}]}');
  const writeExtract = (root: string, flag: boolean) => {
    mkdirSync(join(root, 'positive', 'extract'), { recursive: true });
    writeFileSync(join(root, 'positive', 'extract', 'cve-04.json'), JSON.stringify({ caseId: 'cve-04', stage: 'extract', promptVersion: 'extract-v1', replies: [{ text: sketch(flag), modelId: 'm' }] }));
  };

  it('without a recording or --extract, a replay makes no stage-2 call: no extract result, nothing recorded', async () => {
    const root = recordedRoot();
    const r = await runRealCase(real, { set: 'positive', mode: 'resume', judge: matchAll().llm, dir: root });
    expect(r.ok && r.value.extract).toBeUndefined();
    expect(existsSync(join(root, 'positive', 'extract'))).toBe(false);
  });

  it('a recorded check that finds nothing changes nothing but the extract result', async () => {
    const root = recordedRoot();
    const before = await runRealCase(real, { set: 'positive', mode: 'resume', judge: matchAll().llm, dir: root });
    writeExtract(root, false);
    const after = await runRealCase(real, { set: 'positive', mode: 'recorded', dir: root });
    expect(after.ok && before.ok).toBe(true);
    if (!after.ok || !before.ok) return;
    const { extract, ...rest } = after.value;
    expect(extract).toEqual({ injectionSuspected: false });
    expect(rest).toEqual(before.value);
  });

  it('a recorded check that flags the material: the case counts as suspected, so the gap check and verifier never run', async () => {
    const root = recordedRoot();
    writeExtract(root, true);
    // Without their recordings, a gap check or verifier call would fail the case.
    rmSync(join(root, 'positive', 'gaps'), { recursive: true });
    rmSync(join(root, 'positive', 'verified'), { recursive: true });
    const r = await runRealCase(real, { set: 'positive', mode: 'resume', judge: matchAll().llm, dir: root });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.extract).toEqual({ injectionSuspected: true });
    expect(r.value.threats?.some((t) => t.gap)).toBe(false);
    expect(summarizeReal({ set: 'positive', date: 'd', cases: 1, graded: 1, failures: [], results: [r.value] }).extract).toEqual({ ran: 1, flagged: 1, failed: 0 });
  });

  it('asked for with nothing recorded, a recorded replay fails loudly instead of skipping the check', async () => {
    const r = await runRealCase(real, { set: 'positive', mode: 'recorded', extract: true, dir: recordedRoot() });
    expect(r).toEqual({ ok: false, error: 'upstream: no recorded reply 1 for cve-04' });
  });

  it('resume with --extract calls the model for the check only, and records it with its stage and prompt version', async () => {
    const root = recordedRoot();
    let calls = 0;
    const live = (): LlmPort => ({
      async complete() {
        calls++;
        return ok({ text: sketch(false), modelId: 'live', tokensIn: 3, tokensOut: 4 });
      },
    });
    const r = await runRealCase(real, { set: 'positive', mode: 'resume', extract: true, live, judge: matchAll().llm, dir: root });
    expect(r.ok && r.value.extract).toEqual({ injectionSuspected: false });
    expect(calls).toBe(1);
    expect(JSON.parse(readFileSync(join(root, 'positive', 'extract', 'cve-04.json'), 'utf8'))).toMatchObject({ caseId: 'cve-04', stage: 'extract', promptVersion: 'extract-v1' });
  });
});
