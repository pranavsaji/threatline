import { describe, expect, it } from 'vitest';
import type { ChangedFile } from '../src/index.js';
import type { FixCheckRecord, FixQuote, Requirement, Threat } from '@threatline/shared';
import {
  carryForward,
  checkQuote,
  commentedLines,
  DEFAULT_SITE_POLICY,
  earlierFixes,
  FIX_PROMPT_BUDGET,
  fixCheckCovers,
  fixCheckFiles,
  fixCheckItems,
  fixHold,
  fixShows,
  pullRequestLink,
  runFixCheck,
  settleFixCheck,
} from '../src/index.js';
import { FakeLlm } from './fakes/fake-llm.js';
import { requirement } from './fixtures/verdict.js';

/** More fix check edges mutation testing found unasserted (docs/TESTING.md): budgets, caps, links and freshness. */

const file = (path: string, lines: ChangedFile['lines']): ChangedFile => ({ path, lines, added: lines.filter((l) => l.kind === 'add').length, binary: false, deleted: false });
const add = (line: number, text: string) => ({ line, kind: 'add' as const, text });
const usage = () => ({ tokensIn: 0, tokensOut: 0, modelIds: new Set<string>() });
const CODE = 'if (!verifySignature(raw, sig)) return deny();';
const SHA = 'a'.repeat(40);
const NOW = new Date('2026-12-10T12:00:00.000Z');
const rec = (o: Partial<FixCheckRecord> = {}): FixCheckRecord => ({
  issueId: '10001', issueKey: 'PROJ-1', repo: 'acme/pay', commitSha: SHA, runUrl: 'https://ci', status: 'done', requestedAt: '2026-12-10T00:00:00.000Z', by: 't', files: 1, omittedFiles: 0,
  findings: [{ requirementId: 'req_1', verdict: 'fixed', reason: 'r', quotes: [], testsNamed: 0, touchesHints: null }], confirmations: [], ...o,
});
const verified = (o: Partial<Requirement> = {}) => requirement({ status: 'Verified', confirmedBy: undefined, verifiedAt: '2026-12-05T00:00:00.000Z', ...o });

describe('the prompt budget, line for line', () => {
  it('a file gets what is left of the budget after the earlier files, their paths and framing', () => {
    const lines = Array.from({ length: 4000 }, (_, n) => add(n + 1, 'zzzzzz'));
    const { shown } = fixCheckFiles(Array.from({ length: 4 }, (_, n) => file(`src/f${n}.ts`, lines)), []);
    const used = (f: { lines: string[] }) => f.lines.filter((l) => !l.startsWith('…')).reduce((n, l) => n + l.length + 1, 0);
    const left = FIX_PROMPT_BUDGET - shown.slice(0, 3).reduce((n, f) => n + used(f) + f.path.length + 40, 0);
    let fit = 0;
    let total = 0;
    for (const l of lines) {
      const len = `+${l.line} ${l.text}`.length + 1;
      if (total + len > left) break;
      total += len;
      fit++;
    }
    expect(shown[3]!.lines.filter((l) => !l.startsWith('…'))).toHaveLength(fit);
  });
});

describe('quotes and settling', () => {
  it('checkQuote: only the "+n" prefix is taken off; an empty or comment-looking quote never counts; a long line is cut at 300', () => {
    const f = file('src/a.ts', [add(1, 'short'), add(2, ''), add(3, 'total = price * quantity + fee;'), add(4, `x = ${'y'.repeat(400)};`)]);
    expect(checkQuote([f], { path: 'src/a.ts', line: 1, text: '+short' })).toEqual({ path: 'src/a.ts', line: 1, text: 'short' });
    expect(checkQuote([f], { path: 'src/a.ts', line: 2, text: '+2 ' })).toBeNull();
    expect(checkQuote([f], { path: 'src/a.ts', line: 3, text: '* quantity + fee;' })).toBeNull();
    expect(checkQuote([f], { path: 'src/a.ts', line: 4, text: 'x = yyyyyyyy' })!.text).toHaveLength(300);
    // `/*/` opens a block comment: its "*/" overlaps the opener.
    expect([...commentedLines(file('src/b.ts', [add(1, 'a = "/*/"'), add(2, 'b')]))]).toEqual([1, 2]);
  });

  it('settleFixCheck: an unclear claim keeps at most 400 characters of reason', () => {
    const f = [file('src/a.ts', [add(10, CODE)])];
    const q: FixQuote = { path: 'src/a.ts', line: 10, text: CODE };
    const [long] = settleFixCheck([requirement()], f, { results: [{ id: 'R1', verdict: 'fixed', reason: 'x'.repeat(390), quotes: [{ ...q, text: 'not in the change at all' }] }] });
    expect(long!.verdict).toBe('unclear');
    expect(long!.reason).toHaveLength(400);
  });

  it('carried reasons, earlier fixes and threat text are capped', () => {
    const long = (n: number) => `src/${'d'.repeat(120)}/${n}.ts`;
    const e = [{ requirementId: 'a', commitSha: SHA, quotes: [1, 2, 3, 4].map((n) => ({ path: long(n), line: 1, text: 'if (x) deny();' })) }];
    expect(carryForward([{ requirementId: 'a', verdict: 'not_addressed', reason: 'r', quotes: [], testsNamed: 0, touchesHints: null }], e, [], false)[0]!.reason).toHaveLength(400);
    const findings = Array.from({ length: 41 }, (_, n) => ({ requirementId: `r${n}`, verdict: 'fixed' as const, reason: 'r', quotes: [{ path: 'a', line: 1, text: 'x' }], testsNamed: 0, touchesHints: null }));
    expect(earlierFixes(rec({ findings }))).toHaveLength(40);
    const t = { id: 'thr_1', title: 'T', scenario: 's'.repeat(800) } as Threat;
    expect(fixCheckItems([requirement()], [t])[0]!.threat).toHaveLength(700);
  });

  it('runFixCheck asks the deep tier for a fix check, passes a failed call through, and names a reply that stays invalid', async () => {
    const diff = `diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1,1 +1,2 @@\n ctx\n+${CODE}\n`;
    const ok = new FakeLlm({ fix_check: [JSON.stringify({ results: [{ id: 'R1', verdict: 'not_addressed', reason: 'r', quotes: [] }] })] });
    const r = await runFixCheck({ llm: ok, policy: DEFAULT_SITE_POLICY }, { requirements: [requirement()], threats: [], diff }, usage() as never, 'n');
    expect(r.ok).toBe(true);
    expect(ok.calls[0]).toMatchObject({ purpose: 'fix_check', tier: 'deep' });
    const down = await runFixCheck({ llm: new FakeLlm({}), policy: DEFAULT_SITE_POLICY }, { requirements: [requirement()], threats: [], diff }, usage() as never, 'n');
    expect(!down.ok && down.error.code).toBe('upstream');
    const junk = await runFixCheck({ llm: new FakeLlm({ fix_check: () => 'no json here' }), policy: DEFAULT_SITE_POLICY }, { requirements: [requirement()], threats: [], diff }, usage() as never, 'n');
    expect(!junk.ok && junk.error).toMatchObject({ code: 'schema', message: 'the fix check reply was not valid after one repair' });
  });
});

describe('links, coverage and freshness', () => {
  it('pullRequestLink drops query, fragment, trailing slashes and a final sub-page only', () => {
    expect(pullRequestLink('  https://host/acme/pay/pull/2/files//  ')).toBe('https://host/acme/pay/pull/2');
    expect(pullRequestLink('https://host/acme/pay/pull/2?x=1#y')).toBe('https://host/acme/pay/pull/2');
    expect(pullRequestLink('https://host/acme/pay/pull/2/files/a.ts')).toBe('https://host/acme/pay/pull/2/files/a.ts');
    expect(pullRequestLink('https://host/acme/pay/pull/2//files')).toBe('https://host/acme/pay/pull/2');
    expect(pullRequestLink('https://host/acme/pay/pull/2///files')).toBe('https://host/acme/pay/pull/2');
  });

  it('fixCheckCovers: no evidence and not covered is not covered; a note naming the pull request is not pull request evidence', () => {
    expect(fixCheckCovers(rec({ prUrl: 'https://host/acme/pay/pull/1' }), verified({ evidence: undefined }))).toBe(false);
    expect(fixCheckCovers(rec({ prUrl: 'https://host/acme/pay/pull/1' }), verified({ evidence: { kind: 'manual', ref: 'https://host/acme/pay/pull/1', attester: 'dev' } }))).toBe(false);
  });

  it('a pending check fails exactly at its timeout', () => {
    const pending = rec({ status: 'pending', requestedAt: new Date(NOW.getTime() - 30 * 60 * 1000).toISOString(), covered: ['req_1'] });
    expect(fixHold(pending, verified(), NOW)).toEqual({ kind: 'unconfirmed', why: 'failed' });
    expect(fixHold({ ...pending, requestedAt: new Date(NOW.getTime() - 30 * 60 * 1000 + 1).toISOString() }, verified(), NOW)).toEqual({ kind: 'pending' });
  });

  it('fixShows speaks only for this verification', () => {
    const ci = (commitSha: string) => verified({ verifiedAt: '2026-12-09T00:00:00.000Z', evidence: { kind: 'ci', ref: 'https://ci', commitSha, repo: 'acme/pay', attester: 'ci' } });
    const early = rec({ finishedAt: '2026-12-08T00:00:00.000Z', covered: ['req_1'] });
    expect(fixShows([early], ci(SHA), NOW)).toBe(true);
    expect(fixShows([early], ci('b'.repeat(40)), NOW)).toBe(false);
    expect(fixShows([{ ...early, repo: 'ACME/pay' }], ci(SHA), NOW)).toBe(false);
    const pr = (ref: string) => verified({ verifiedAt: '2026-12-09T00:00:00.000Z', evidence: { kind: 'pr', ref, attester: 'dev' } });
    expect(fixShows([{ ...early, prUrl: 'https://host/acme/pay/pull/1' }], pr('https://host/acme/pay/pull/1/files'), NOW)).toBe(true);
    expect(fixShows([{ ...early, prUrl: 'https://host/acme/pay/pull/2' }], pr('https://host/acme/pay/pull/1'), NOW)).toBe(false);
    expect(fixShows([early], pr('https://host/acme/pay/pull/1'), NOW)).toBe(false);
    // Otherwise: finished, or confirmed for this requirement, at or after the verification.
    const note = verified({ verifiedAt: '2026-12-08T00:00:00.000Z', evidence: undefined });
    expect(fixShows([early], note, NOW)).toBe(true);
    expect(fixShows([{ ...early, finishedAt: '2026-12-07T23:59:59.999Z' }], note, NOW)).toBe(false);
    const confirmedOther = { ...early, finishedAt: '2026-12-01T00:00:00.000Z', confirmations: [{ requirementId: 'req_2', by: 'c', at: '2026-12-09T00:00:00.000Z' }] };
    expect(fixShows([confirmedOther], note, NOW)).toBe(false);
    const confirmedHere = (at: string) => ({ ...early, finishedAt: '2026-12-09T00:00:00.000Z', findings: [], confirmations: [{ requirementId: 'req_1', by: 'c', at }] });
    expect(fixShows([confirmedHere('2026-12-08T00:00:00.000Z')], note, NOW)).toBe(true);
    // A confirmation decides on its own time, even when the check finished later.
    expect(fixShows([confirmedHere('2026-12-07T00:00:00.000Z')], note, NOW)).toBe(false);
    // Several checks of the repository's history: one that speaks for the verification is enough.
    expect(fixShows([{ ...early, finishedAt: '2026-12-01T00:00:00.000Z' }, early], note, NOW)).toBe(true);
  });
});
