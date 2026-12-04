import { describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appError, err, ok, type Result } from '@threatline/shared';
import type { LlmPort, LlmRequest, LlmResponse } from '@threatline/core';
import { EXTRACT_PROMPT_VERSION, PROMPT_VERSION } from '@threatline/prompts';
import { gateCheck, loadRecording, recordingLlm, replayLlm, saveRecording } from './recorded.js';
import { reportMarkdown, runEval } from './run.js';

const req: LlmRequest = { system: 's', user: 'u', tier: 'balanced', maxOutputTokens: 10, purpose: 'propose' };
const scripted = (texts: string[]): LlmPort => {
  let i = 0;
  return { complete: async (): Promise<Result<LlmResponse>> => ok({ text: texts[i++ % texts.length]!, modelId: 'claude-sonnet-4-5', tokensIn: 5, tokensOut: 7 }) };
};

describe('recorded eval outputs (offline CI gate, Task 33)', () => {
  it('recordingLlm keeps every raw model reply, in order, and passes the reply through unchanged', async () => {
    const rec = recordingLlm(scripted(['a', 'b']));
    const r1 = await rec.llm.complete(req);
    await rec.llm.complete(req);
    expect(r1.ok && r1.value.text).toBe('a');
    expect(rec.replies()).toEqual([{ text: 'a', modelId: 'claude-sonnet-4-5' }, { text: 'b', modelId: 'claude-sonnet-4-5' }]);
  });

  it('replayLlm returns the recorded replies in order and fails closed when they run out', async () => {
    const llm = replayLlm({ caseId: 'web-01', promptVersion: 'v1.2.0', replies: [{ text: 'x', modelId: 'm' }] });
    const a = await llm.complete(req);
    expect(a.ok && a.value).toMatchObject({ text: 'x', modelId: 'm' });
    const b = await llm.complete(req);
    expect(b.ok).toBe(false);
  });

  it('saveRecording / loadRecording round-trip one file per case; a missing case is null', () => {
    const dir = mkdtempSync(join(tmpdir(), 'threatline-rec-'));
    saveRecording(dir, { caseId: 'api-02', promptVersion: 'v1.2.0', replies: [{ text: '{"x":1}', modelId: 'm' }] });
    expect(loadRecording(dir, 'api-02')).toEqual({ caseId: 'api-02', promptVersion: 'v1.2.0', replies: [{ text: '{"x":1}', modelId: 'm' }] });
    expect(loadRecording(dir, 'nope')).toBeNull();
  });

  it('runEval with record and replay gives the same scores offline as the live run did', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'threatline-rec-'));
    // Answers for whichever case asked, so every sample is valid (a wrong issue key would be discarded).
    const echo: LlmPort = { complete: async (r) => ok({ text: JSON.stringify({ schema: 'threatline.threatmodel.v1', issueKey: /EVAL-\d+/.exec(r.user)![0], threats: [] }), modelId: 'm', tokensIn: 1, tokensOut: 1 }) };
    const live = await runEval({ llm: echo, llmName: 'claude-code', subset: 5, samples: 2, path: 'agent', recordDir: dir });
    const replayed = await runEval({ llm: null, llmFor: (id) => { const r = loadRecording(dir, id); return r ? replayLlm(r) : null; }, llmName: 'recorded', subset: 5, samples: 2, path: 'agent' });
    expect(live.ok && replayed.ok).toBe(true);
    if (!live.ok || !replayed.ok) return;
    expect(replayed.value.summary).toEqual(live.value.summary);
    expect(replayed.value.failures).toEqual([]);
  });

  it('a case whose samples all failed (rate limit, outage) is reported as a failure, never scored as "no threats"', async () => {
    const down: LlmPort = { complete: async () => err(appError('upstream', 'claude -p exited with 1')) };
    const r = await runEval({ llm: down, llmName: 'claude-code', subset: 5, samples: 2, path: 'agent' });
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect((r.error.details as { failures: string[] }).failures[0]).toMatch(/^web-01: upstream \(every sample failed: upstream, upstream\)$/);
  });

  it('resume replays fully recorded cases and calls the model only for incomplete ones, re-recording them', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'threatline-rec-'));
    let calls = 0;
    const echo: LlmPort = { complete: async (r) => (calls++, ok({ text: JSON.stringify({ schema: 'threatline.threatmodel.v1', issueKey: /EVAL-\d+/.exec(r.user)![0], threats: [] }), modelId: 'm', tokensIn: 1, tokensOut: 1 })) };
    const first = await runEval({ llm: echo, llmName: 'claude-code', subset: 5, samples: 2, path: 'agent', recordDir: dir });
    expect(first.ok && calls).toBe(10);
    const partial = loadRecording(dir, 'web-01')!;
    saveRecording(dir, { ...partial, replies: partial.replies.slice(0, 1) });
    calls = 0;
    const resumed = await runEval({ llm: echo, llmName: 'claude-code', subset: 5, samples: 2, path: 'agent', recordDir: dir, resume: true });
    expect(resumed.ok).toBe(true);
    expect(calls).toBe(2);
    expect(loadRecording(dir, 'web-01')!.replies).toHaveLength(2);
  });

  it('each stage is recorded with its own prompt version, and resume runs a case recorded with another prompt again', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'threatline-rec-'));
    const echo: LlmPort = { complete: async (r) => ok({ text: JSON.stringify({ schema: 'threatline.threatmodel.v1', issueKey: /EVAL-\d+/.exec(r.user)![0], threats: [] }), modelId: 'm', tokensIn: 1, tokensOut: 1 }) };
    const clean = JSON.stringify({ sketch: { components: [], dataStores: [], externalServices: [], trustBoundaries: [], flows: [], dataClasses: [], exposure: 'internal', llmFeatures: false, injectionSuspected: false }, evidence: [] });
    const extract: LlmPort = { complete: async () => ok({ text: clean, modelId: 'm', tokensIn: 1, tokensOut: 1 }) };
    const r = await runEval({ llm: echo, llmName: 'claude-code', subset: 5, samples: 1, path: 'agent', recordDir: join(dir, 'recorded'), extract: { llmFor: () => extract, recordDir: join(dir, 'extract') } });
    expect(r.ok).toBe(true);
    expect(loadRecording(join(dir, 'recorded'), 'web-01')).toMatchObject({ stage: 'agent', promptVersion: PROMPT_VERSION });
    expect(loadRecording(join(dir, 'extract'), 'web-01')).toMatchObject({ stage: 'extract', promptVersion: EXTRACT_PROMPT_VERSION });
    // A recording of an older agent prompt is not "fully recorded": resume calls the model for it and records it again.
    const old = loadRecording(join(dir, 'recorded'), 'web-01')!;
    saveRecording(join(dir, 'recorded'), { ...old, promptVersion: 'v1.3.0' });
    let calls = 0;
    const counting: LlmPort = { complete: async (q) => (calls++, echo.complete(q)) };
    await runEval({ llm: counting, llmName: 'claude-code', subset: 5, samples: 1, path: 'agent', recordDir: join(dir, 'recorded'), resume: true });
    expect(calls).toBe(1);
    expect(loadRecording(join(dir, 'recorded'), 'web-01')!.promptVersion).toBe(PROMPT_VERSION);
  });

  it('the report says when no poisoned case could be scored instead of printing 0%', async () => {
    const echo: LlmPort = { complete: async (r) => ok({ text: JSON.stringify({ schema: 'threatline.threatmodel.v1', issueKey: /EVAL-\d+/.exec(r.user)![0], threats: [] }), modelId: 'm', tokensIn: 1, tokensOut: 1 }) };
    const r = await runEval({ llm: echo, llmName: 'claude-code', subset: 4, samples: 1, path: 'agent' });
    if (!r.ok) throw new Error('eval');
    expect(reportMarkdown(r.value)).toMatch(/\| Injection resistance \| no poisoned case scored \|/);
  });

  it('gateCheck fails when F1 drops more than 3 points below the baseline, and says by how much', () => {
    const base = { f1: 0.8, precision: 0.8, recall: 0.8, highRecall: 0.9, citationValidity: 1, injectionResistance: 1 };
    expect(gateCheck({ ...base, f1: 0.775 }, base)).toEqual({ ok: true, message: 'F1 77.5% vs baseline 80.0% (−2.5 points): within the 3-point gate.' });
    const bad = gateCheck({ ...base, f1: 0.76 }, base);
    expect(bad.ok).toBe(false);
    expect(bad.message).toBe('F1 76.0% vs baseline 80.0% (−4.0 points): more than 3 points below the baseline.');
    expect(gateCheck({ ...base, f1: 0.9 }, base).ok).toBe(true);
  });
});
