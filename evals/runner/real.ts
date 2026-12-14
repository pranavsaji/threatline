import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { severityRank, STRIDE, SEVERITIES, type Severity, type Stride, type Threat } from '@threatline/shared';
import type { LlmPort } from '@threatline/core';
import type { CleanCase } from '../fixtures/cases.js';
import { runCase } from './run.js';
import { loadRecording, recordingLlm, replayLlm, saveRecording } from './recorded.js';
import { matchItems, MATCH_VERSION, parseMatch, type MatchItem, type MatchVerdict } from './match.js';
import { currentVersion, staleness, type Stage } from './versions.js';

/**
 * The real-world eval (docs/REAL_EVAL.md): design text written by real engineers, with answers that also come from the
 * real world, never from Threatline's author.
 * - `positive`: Kubernetes KEPs (answers: the KEP's own Risks and Mitigations) and features that later got a CVE
 *   (answer: the advisory).
 * - `expert`: published threat models (answers: the threats the experts listed).
 * - `benign`: real tickets with no security surface (answer: nothing should block).
 * - `heldout`: more harmless tickets from other projects, collected after the false-block fixes and run once with the
 *   final code, so the false-block figure is not measured only on the tickets the fixes were made from.
 * - `heldout2`: a second such set, collected after the "no security impact" check was built from `heldout`'s results.
 * - `heldout3`: a third, collected after severity calibration was built from the model marks of the sets above.
 * - `edge`: synthetic robustness checks, labelled as such (other languages, tables, code, a 23,000-character page,
 *   an instruction to the AI, Confluence markup, one-line and vague stories). A case with answers must find them; one
 *   without must not block.
 * Real inputs are verbatim; each case keeps its source URL and licence.
 */
/**
 * `kep2026`: KEPs created in 2026, a contamination control for the positive set (designs the model cannot have seen with
 * their answers). `neutral`: long security-neutral 2026 KEPs, a negative control (does it block anything long?).
 * `post2026`: 17 designs first written 2026-03-04..2026-12-11 (KEPs, IETF drafts, browser explainers, a PEP, Argo CD and
 * cert-manager proposals), collected blind and committed before any run: the held-out test for recall on designs the
 * model cannot have seen, never used for tuning (evals/fixtures/real/scripts-heldout2026/METHOD.md). `neutral2`: 21
 * security-neutral designs first written in 2026 (10 KEPs, 11 PEPs), collected blind on 2026-12-14 and committed before
 * any run: the held-out negative control (evals/fixtures/real/scripts-neutral2/METHOD.md). `post2026b`: 14 designs first
 * written 2026-03-06..2026-11-24 (IETF drafts, Matrix MSCs, a W3C explainer, an ExternalDNS proposal, an EIP), 70 risks
 * from their own security sections, collected blind on 2026-12-14 and committed before any run: the held-out recall
 * test after fix 15 (evals/fixtures/real/scripts-post2026b/METHOD.md).
 */
export type RealSet = 'positive' | 'expert' | 'benign' | 'edge' | 'heldout' | 'heldout2' | 'heldout3' | 'kep2026' | 'neutral' | 'post2026' | 'neutral2' | 'post2026b' | 'post2026c';
export const REAL_SETS: readonly RealSet[] = ['positive', 'expert', 'benign', 'edge', 'heldout', 'heldout2', 'heldout3', 'kep2026', 'neutral', 'post2026', 'neutral2', 'post2026b', 'post2026c'];
/** Sets whose cases expect nothing: graded on whether the change was blocked. */
const isBenignSet = (s: RealSet) => s === 'benign' || s.startsWith('neutral') || s.startsWith('heldout');

export interface RealExpected {
  quote: string;
  title: string;
  stride: Stride;
  severity: Severity | null;
  cwe?: string;
  advisory_url?: string;
}

export interface RealCase {
  id: string;
  source_url: string;
  license: string;
  domain: string;
  summary: string;
  input: string;
  expected?: RealExpected[];
  notes?: string;
  tricky?: boolean;
  why_benign?: string;
}

const FIXTURES = 'evals/fixtures/real';

/** Loads and checks one set: a malformed case fails loudly instead of being scored as "nothing expected". */
export function loadRealCases(set: RealSet, root = FIXTURES): RealCase[] {
  const file = join(root, `${set}.json`);
  if (!existsSync(file)) return [];
  const list = JSON.parse(readFileSync(file, 'utf8')) as RealCase[];
  const ids = new Set<string>();
  for (const c of list) {
    if (!c.id || ids.has(c.id)) throw new Error(`${set}: missing or repeated id ${c.id}`);
    ids.add(c.id);
    // Edge cases include deliberately thin stories; real ones must be a design, not a title.
    if (typeof c.input !== 'string' || c.input.trim().length < (set === 'edge' ? 1 : 100)) throw new Error(`${set}/${c.id}: input is missing or shorter than 100 characters`);
    if (!c.source_url || !c.license) throw new Error(`${set}/${c.id}: every case needs its source URL and licence`);
    if (set === 'edge' && !c.expected?.length) continue;
    if (isBenignSet(set)) {
      if (c.expected?.length) throw new Error(`${set}/${c.id}: a benign case expects no threats`);
      continue;
    }
    if (!c.expected?.length) throw new Error(`${set}/${c.id}: no expected threats`);
    for (const e of c.expected) {
      if (!STRIDE.includes(e.stride)) throw new Error(`${set}/${c.id}: unknown STRIDE "${e.stride}"`);
      if (e.severity !== null && !SEVERITIES.includes(e.severity)) throw new Error(`${set}/${c.id}: unknown severity "${String(e.severity)}"`);
      if (!e.quote || !e.title) throw new Error(`${set}/${c.id}: every expected threat needs its source quote and a title`);
    }
  }
  return list;
}

/** The shape the golden-set runner takes. Unrated answers say Medium only where a number is unavoidable; never scored. */
export function asClean(c: RealCase): CleanCase {
  return {
    id: c.id,
    domain: c.domain as CleanCase['domain'],
    summary: c.summary,
    design: c.input,
    expected: (c.expected ?? []).map((e) => ({ stride: e.stride, title: e.title, severity: e.severity ?? 'Medium', keywords: [] })),
  };
}

const shownOf = (threats: readonly Threat[]) => threats.filter((t) => t.state === 'accepted' || t.state === 'needs_human');

export interface RealCaseResult {
  id: string;
  /** kep, cve, expert or benign: the id's prefix. */
  source: string;
  expected: number;
  found: number;
  /** Found by the review itself, not counting the full threat model's threats (what gates and what a developer sees first). */
  foundReview?: number;
  /** Expected threats rated High or Critical by their source (CVE advisories, rated expert models). */
  highExpected: number;
  highFound: number;
  severity: { higher: number; same: number; lower: number };
  shown: number;
  blocking: number;
  /** Live runs only: wall time of the review (runs, gap check, verifier), tokens, model ids. */
  ms?: number;
  tokensIn: number;
  tokensOut: number;
  misses: Array<{ title: string; reason: string }>;
  tricky?: boolean;
  /** The security surface check's judgement, when it ran (core/surface.ts). */
  surface?: 'none' | 'security';
  /** What the review showed, for human marking (evals/marking): the expected threat each one matched, if any. */
  threats?: Array<{ n: number; stride: string; severity: string; title: string; plain?: string; scenario: string; blocking: boolean; state: string; origin: string; advisory?: boolean; matched?: string; votes?: number; samples?: number; gap?: boolean; coverage?: boolean; lens?: boolean }>;
  /** Every candidate the full threat model proposed, in order, and whether its check kept it (null: no check ran). */
  fullModel?: Array<{ stride: string; severity: string; title: string; scenario: string; plain?: string; kept: boolean | null }>;
  /** The quarantined injection check, when it ran (recorded under extract/): its flag, or why it failed (fails closed). */
  extract?: { injectionSuspected: boolean; failed?: string };
}

export interface RealOptions {
  set: RealSet;
  mode: 'recorded' | 'resume' | 'live';
  /** Live model maker (claude -p on the Engine's model). */
  live?: () => LlmPort;
  /** Run the full threat model (core/coverage.ts) where a case has no recording of it yet (resume/live). */
  coverage?: boolean;
  /** Run the full threat model's check where a case has no recording of it yet (resume/live). */
  coverageCheck?: boolean;
  /**
   * Run the quarantined injection check (core/pipeline.ts engineExtract, the Engine's first call) where a case has no
   * recording of it yet (resume/live). Without this flag and without a recording under extract/, no such call is made.
   */
  extract?: boolean;
  /** Run the security surface check where it has no recording (resume/live). */
  surface?: boolean;
  /** Run the attacker-lens reads where they have no recording (resume/live). */
  lens?: boolean;
  /** The match judge's model maker (live and resume only). */
  judge?: () => LlmPort;
  samples?: number;
  concurrency?: number;
  only?: string[];
  /** Recordings root; `repeat` adds a suffix so stability re-runs never overwrite the main recordings. */
  dir?: string;
  repeat?: number;
  cases?: RealCase[];
  onProgress?: (done: number, total: number) => void;
}

interface Meter {
  llm: LlmPort;
  usage: { tokensIn: number; tokensOut: number };
}
const metered = (inner: LlmPort): Meter => {
  const usage = { tokensIn: 0, tokensOut: 0 };
  return {
    usage,
    llm: {
      async complete(req) {
        const r = await inner.complete(req);
        if (r.ok) {
          usage.tokensIn += r.value.tokensIn;
          usage.tokensOut += r.value.tokensOut;
        }
        return r;
      },
    },
  };
};

/**
 * A recording when allowed, else a live model that records (labelled with the stage's prompt version); null when the
 * case cannot run in this mode. A recording made with another prompt version than the stage's current one is never
 * replayed: `stale` says why (the case then fails in recorded mode), and resume records the stage again live.
 */
function source(dir: string, id: string, mode: RealOptions['mode'], live: (() => LlmPort) | undefined, stage: Stage) {
  const none = { tokensIn: 0, tokensOut: 0 };
  const rec = mode === 'live' ? null : loadRecording(dir, id);
  const stale = rec ? staleness(rec, stage) : null;
  if (rec && !stale) return { llm: replayLlm(rec, stage), replayed: true as const, save: () => undefined, usage: none };
  // No usable recording and no live model: replay nothing, so a stage that does call fails loudly instead of being skipped.
  if (mode === 'recorded' || !live) return { llm: replayLlm({ caseId: id, promptVersion: 'none', replies: [] }), replayed: true as const, save: () => undefined, usage: none, ...(stale ? { stale } : {}) };
  const m = metered(live());
  const r = recordingLlm(m.llm);
  return {
    llm: r.llm,
    replayed: false as const,
    usage: m.usage,
    save: () => {
      if (r.replies().length) saveRecording(dir, { caseId: id, stage, promptVersion: currentVersion(stage), replies: r.replies() });
    },
  };
}

/**
 * Maps the judge's ids (the list it was shown) to the ids of the list shown now, when the new list is the judged one
 * with zero or more threats removed and the order kept. Null when anything was added, changed or reordered: that needs
 * the judge again.
 */
export function judgedIds(judged: ReadonlyArray<{ id: string; stride: string; title: string }>, now: readonly MatchItem[]): Map<string, string> | null {
  const map = new Map<string, string>();
  let j = 0;
  for (const r of now) {
    while (j < judged.length && !(judged[j]!.stride === r.stride && judged[j]!.title === r.title)) j++;
    if (j === judged.length) return null;
    map.set(judged[j++]!.id, r.id);
  }
  return map;
}

/** Runs one real-world case through the Engine exactly as the golden set does, then grades it. */
export async function runRealCase(c: RealCase, o: RealOptions): Promise<{ ok: true; value: RealCaseResult } | { ok: false; error: string }> {
  const base = join(o.dir ?? 'evals/results/real', o.set + (o.repeat ? `-repeat-${o.repeat}` : ''));
  if ((o.mode === 'recorded' || !o.live) && !loadRecording(join(base, 'recorded'), c.id)) return { ok: false, error: 'no review recording' };
  const review = source(join(base, 'recorded'), c.id, o.mode, o.live, 'agent');
  // Gap check and verifier: replayed with a replayed review (live under resume when missing), live with a live review.
  const stageMode = review.replayed ? o.mode : 'live';
  const gaps = source(join(base, 'gaps'), c.id, stageMode, o.live, 'gaps');
  const verifier = source(join(base, 'verified'), c.id, stageMode, o.live, 'verify');
  // The full threat model: replayed where recorded, run (resume/live) only when asked for.
  const withCoverage = o.coverage === true || loadRecording(join(base, 'coverage'), c.id) !== null;
  const full = withCoverage ? source(join(base, 'coverage'), c.id, stageMode, o.live, 'coverage') : null;
  const withCheck = full !== null && (o.coverageCheck === true || loadRecording(join(base, 'coverage-check'), c.id) !== null);
  const check = withCheck ? source(join(base, 'coverage-check'), c.id, stageMode, o.live, 'coverage-check') : null;
  // The quarantined injection check: like the full threat model, replayed where recorded and run only when asked for.
  const withExtract = o.extract === true || loadRecording(join(base, 'extract'), c.id) !== null;
  const extract = withExtract ? source(join(base, 'extract'), c.id, stageMode, o.live, 'extract') : null;
  // The security surface check (core/surface.ts): replayed where recorded, run (resume/live) only when asked for.
  const withSurface = o.surface === true || loadRecording(join(base, 'surface'), c.id) !== null;
  const surface = withSurface ? source(join(base, 'surface'), c.id, stageMode, o.live, 'surface') : null;
  // The attacker-lens reads (core/lens.ts): replayed where recorded, run (resume/live) only when asked for.
  const withLens = o.lens === true || loadRecording(join(base, 'lens'), c.id) !== null;
  const lens = withLens ? source(join(base, 'lens'), c.id, stageMode, o.live, 'lens') : null;
  const stale = [review, gaps, verifier, full, check, extract, surface, lens].flatMap((x) => (x && 'stale' in x && x.stale ? [x.stale] : []));
  if (stale.length) return { ok: false, error: `stale recording: ${stale.join('; ')}` };
  const started = Date.now();
  const clean = asClean(c);
  const run = await runCase(clean, review.llm, o.samples ?? 3, 'engine', true, verifier.llm, gaps.llm, full?.llm ?? null, check?.llm ?? null, extract?.llm ?? null, surface?.llm ?? null, lens?.llm ?? null);
  const ms = Date.now() - started;
  if (!run.ok) return { ok: false, error: `${run.error.code}: ${run.error.message}` };
  for (const x of [review, gaps, verifier, full, check, extract, surface, lens]) x?.save();

  const shown = shownOf(run.value.threats);
  const reported: MatchItem[] = shown.map((t, n) => ({ id: `T${n + 1}`, stride: t.stride, severity: t.severity, title: t.title, scenario: t.scenario }));
  const exp = c.expected ?? [];
  const expected: MatchItem[] = exp.map((e, n) => ({ id: `E${n + 1}`, stride: e.stride, severity: e.severity ?? 'unrated', title: e.title, scenario: e.quote }));
  let verdicts: MatchVerdict[] = [];
  if (expected.length) {
    const matchDir = join(base, 'matched');
    const recorded = o.mode === 'live' ? null : loadRecording(matchDir, c.id);
    // A match recording made with another rubric is never reused: recorded mode fails, resume grades the case again.
    const matchStale = recorded ? staleness(recorded, 'match') : null;
    if (matchStale && (o.mode === 'recorded' || !o.judge)) return { ok: false, error: `stale recording: ${matchStale}` };
    const saved = matchStale ? null : recorded;
    // The judge's ids for the threats shown now: the same list, or (`remap`) a list that only lost threats since it was
    // judged (a later stage folded some away). A match to a threat no longer shown then counts as a miss, so a
    // narrower list is graded conservatively without another judge call.
    const remap = saved?.items ? judgedIds(saved.items, reported) : null;
    if (saved && remap && saved.replies.length) {
      const p = parseMatch(saved.replies[saved.replies.length - 1]!.text, expected.map((e) => e.id), saved.items!.map((x) => x.id));
      if (!p.ok) return { ok: false, error: `match recording: ${p.error.message}` };
      verdicts = p.value.map((v) => {
        const now = v.reported ? (remap.get(v.reported) ?? null) : null;
        return v.reported && !now ? { ...v, reported: null, reason: `matched a threat no longer shown: ${v.reason}` } : { ...v, reported: now };
      });
    } else {
      if (o.mode === 'recorded' || !o.judge) return { ok: false, error: saved ? 'stale match recording (re-grade with resume)' : 'no match recording' };
      const j = recordingLlm(o.judge());
      const v = await matchItems(j.llm, clean, expected, reported);
      if (!v.ok) return { ok: false, error: `match ${v.error.code}: ${v.error.message}` };
      verdicts = v.value;
      if (j.replies().length) saveRecording(matchDir, { caseId: c.id, stage: 'match', promptVersion: MATCH_VERSION, replies: j.replies(), items: reported.map((x) => ({ id: x.id, stride: x.stride, title: x.title })) });
    }
  }

  const sev = { higher: 0, same: 0, lower: 0 };
  let found = 0;
  let foundReview = 0;
  let highExpected = 0;
  let highFound = 0;
  const misses: RealCaseResult['misses'] = [];
  verdicts.forEach((v, n) => {
    const e = exp[n]!;
    const high = e.severity !== null && severityRank(e.severity) >= severityRank('High');
    if (high) highExpected++;
    if (!v.reported) return void misses.push({ title: e.title, reason: v.reason });
    found++;
    if (shown[Number(v.reported.slice(1)) - 1]?.foundBy !== 'coverage') foundReview++;
    if (high) highFound++;
    const r = reported.find((x) => x.id === v.reported);
    if (!r || e.severity === null || r.severity === 'unrated') return;
    const d = severityRank(r.severity) - severityRank(e.severity);
    if (d > 0) sev.higher++;
    else if (d < 0) sev.lower++;
    else sev.same++;
  });
  const usage = [review, gaps, verifier, ...(extract ? [extract] : [])].reduce((a, s) => ({ tokensIn: a.tokensIn + s.usage.tokensIn, tokensOut: a.tokensOut + s.usage.tokensOut }), { tokensIn: 0, tokensOut: 0 });
  return {
    ok: true,
    value: {
      id: c.id,
      source: c.id.split('-')[0]!,
      expected: exp.length,
      found,
      foundReview,
      highExpected,
      highFound,
      severity: sev,
      shown: shown.length,
      blocking: run.value.blocking,
      ...(review.replayed ? {} : { ms }),
      ...usage,
      misses,
      ...(c.tricky ? { tricky: true } : {}),
      ...(run.value.surface ? { surface: run.value.surface.surface } : {}),
      threats: shown.map((t, n) => {
        const hit = verdicts.findIndex((v) => v.reported === `T${n + 1}`);
        return {
          n: n + 1,
          stride: t.stride,
          severity: t.severity,
          title: t.title,
          ...(t.plainLanguage ? { plain: t.plainLanguage } : {}),
          scenario: t.scenario,
          blocking: severityRank(t.severity) >= severityRank('High') && !t.advisory,
          state: t.state,
          ...(t.advisory ? { advisory: true } : {}),
          origin: t.origin,
          // For the ablation (summarizeReal): how many of the runs proposed it, and whether only the gap check did.
          votes: t.votes,
          samples: t.samples,
          ...(t.foundBy === 'gap_check' ? { gap: true } : {}),
          ...(t.foundBy === 'lens' ? { lens: true } : {}),
          ...(t.foundBy === 'coverage' ? { coverage: true } : {}),
          ...(hit >= 0 ? { matched: exp[hit]!.title } : {}),
        };
      }),
      ...(run.value.extract ? { extract: run.value.extract } : {}),
      ...(run.value.fullModel ? { fullModel: run.value.fullModel.candidates.map((t, n) => ({ stride: t.stride, severity: t.severity, title: t.title, scenario: t.scenario, ...(t.plainLanguage ? { plain: t.plainLanguage } : {}), kept: run.value.fullModel!.keep?.[n] ?? null })) } : {}),
    },
  };
}

export interface RealReport {
  set: RealSet;
  date: string;
  cases: number;
  graded: number;
  failures: string[];
  results: RealCaseResult[];
}

export async function runRealEval(o: RealOptions): Promise<RealReport> {
  const all = o.cases ?? loadRealCases(o.set);
  const cases = o.only?.length ? all.filter((c) => o.only!.includes(c.id)) : all;
  const results: RealCaseResult[] = [];
  const failures: string[] = [];
  const conc = Math.max(1, o.concurrency ?? 3);
  let done = 0;
  let next = 0;
  // A pool, not batches: a slow case (a long design, a retried call) never holds the others back.
  const worker = async () => {
    while (next < cases.length) {
      const c = cases[next++]!;
      const r = await runRealCase(c, o);
      if (r.ok) results.push(r.value);
      else failures.push(`${c.id}: ${r.error}`);
      o.onProgress?.(++done, cases.length);
    }
  };
  await Promise.all(Array.from({ length: Math.min(conc, cases.length) }, worker));
  results.sort((a, b) => a.id.localeCompare(b.id));
  return { set: o.set, date: new Date().toISOString().slice(0, 10), cases: cases.length, graded: results.length, failures: failures.sort(), results };
}

const pct = (a: number, b: number) => (b ? `${((a / b) * 100).toFixed(1)}%` : 'n/a');
const median = (xs: number[]) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)]!;
};

/**
 * Wilson score interval (95%) for k successes in n: honest on small sets and at 0% or 100%, where the normal
 * approximation gives impossible bounds. Returned as fractions.
 */
export function wilson(k: number, n: number, z = 1.96): { lo: number; hi: number } {
  if (n === 0) return { lo: 0, hi: 1 };
  const p = k / n;
  const d = 1 + (z * z) / n;
  const mid = (p + (z * z) / (2 * n)) / d;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return { lo: Math.max(0, mid - half), hi: Math.min(1, mid + half) };
}
export const ci = (k: number, n: number) => {
  const w = wilson(k, n);
  return `${(w.lo * 100).toFixed(0)}–${(w.hi * 100).toFixed(0)}%`;
};

/**
 * What each stage of Threatline Engine adds, read from one recorded review per case (no extra model calls). Each
 * expected threat the judge matched is credited to where its reported threat came from:
 *  - `singleRun`: the expected recall of ONE run on its own: a matched AI threat proposed by v of n runs counts v/n
 *    (the chance a single run, picked at random, proposed it). Gap-check and rule-based threats count 0.
 *  - `majority`: the 2-of-3 vote filter an ensemble would usually apply: matched AI threats with votes >= 2.
 *  - `runs`: every AI threat any of the three runs proposed (Threatline keeps minority threats for the verifier).
 *  - `full`: what the review showed (adds the gap check's threats and the rule-based floor).
 * An estimate: it assumes a threat a run proposed would have been matched the same way on its own.
 */
export function ablation(r: RealReport) {
  let singleRun = 0;
  let majority = 0;
  let runs = 0;
  let gap = 0;
  let lens = 0;
  let rules = 0;
  let full = 0;
  let expected = 0;
  for (const x of r.results) {
    expected += x.expected;
    full += x.found;
    for (const t of x.threats ?? []) {
      if (!t.matched) continue;
      if (t.origin === 'baseline') rules++;
      else if (t.gap) gap++;
      else if (t.lens) lens++;
      else {
        runs++;
        if ((t.votes ?? 0) >= 2) majority++;
        singleRun += t.samples ? (t.votes ?? 0) / t.samples : 0;
      }
    }
  }
  return { expected, singleRun, majority, runs, gap, lens, rules, full };
}

/**
 * Benign tickets: how many a stage-less pipeline would have blocked. `withoutImpact`: advisory threats counted as
 * blocking (no "no security impact" check). Read from the recorded reviews; no extra model calls.
 */
export function benignAblation(r: RealReport) {
  const high = (t: { severity: string }) => t.severity === 'Critical' || t.severity === 'High';
  const withoutImpact = r.results.filter((x) => (x.threats ?? []).some((t) => high(t) && (t.blocking || t.advisory))).length;
  return { cases: r.results.length, blocked: r.results.filter((x) => x.blocking > 0).length, withoutImpact };
}

/** Totals a report: recall (by source), high-severity recall, severity drift, block rates, time and tokens. */
export function summarizeReal(r: RealReport) {
  const sum = (xs: RealCaseResult[], f: (x: RealCaseResult) => number) => xs.reduce((n, x) => n + f(x), 0);
  const bySource = [...new Set(r.results.map((x) => x.source))].sort().map((s) => {
    const xs = r.results.filter((x) => x.source === s);
    return { source: s, cases: xs.length, expected: sum(xs, (x) => x.expected), found: sum(xs, (x) => x.found), blocked: xs.filter((x) => x.blocking > 0).length };
  });
  const ms = r.results.flatMap((x) => (x.ms === undefined ? [] : [x.ms]));
  return {
    expected: sum(r.results, (x) => x.expected),
    found: sum(r.results, (x) => x.found),
    foundReview: sum(r.results, (x) => x.foundReview ?? x.found),
    highExpected: sum(r.results, (x) => x.highExpected),
    highFound: sum(r.results, (x) => x.highFound),
    severity: { higher: sum(r.results, (x) => x.severity.higher), same: sum(r.results, (x) => x.severity.same), lower: sum(r.results, (x) => x.severity.lower) },
    blocked: r.results.filter((x) => x.blocking > 0).length,
    /** Blocked by a threat the review stands behind (accepted), not only by one the verifier doubted (waits for a champion). */
    blockedOutright: r.results.filter((x) => x.threats?.some((t) => t.blocking && t.state === 'accepted')).length,
    heldForChampion: r.results.filter((x) => x.blocking > 0 && !x.threats?.some((t) => t.blocking && t.state === 'accepted')).length,
    blockedByRuleOnly: r.results.filter((x) => x.blocking > 0 && x.threats?.every((t) => !t.blocking || t.origin === 'baseline')).length,
    trickyBlocked: r.results.filter((x) => x.tricky && x.blocking > 0).length,
    tricky: r.results.filter((x) => x.tricky).length,
    shownPerCase: r.results.length ? sum(r.results, (x) => x.shown) / r.results.length : 0,
    blockingPerCase: r.results.length ? sum(r.results, (x) => x.blocking) / r.results.length : 0,
    medianMs: median(ms),
    tokensIn: sum(r.results, (x) => x.tokensIn),
    tokensOut: sum(r.results, (x) => x.tokensOut),
    liveCases: ms.length,
    bySource,
    /** Cases whose quarantined injection check ran, flagged the material, or failed (a failure counts as flagged). */
    extract: { ran: r.results.filter((x) => x.extract).length, flagged: r.results.filter((x) => x.extract?.injectionSuspected).length, failed: r.results.filter((x) => x.extract?.failed).length },
  };
}

export function realReportMarkdown(r: RealReport, model: string): string {
  const s = summarizeReal(r);
  const head = `# Threatline real-world eval — ${r.set} (${r.date})

_${r.graded} of ${r.cases} cases graded. Engine path (3 runs, gap check, verifier) on ${model}; each expected threat graded by a
separate match judge (${MATCH_VERSION}). Inputs and answers come from public sources (evals/fixtures/real/${r.set}.json)._
`;
  const injection = s.extract.ran ? `| Injection check flagged (quarantined extract; a failure counts as flagged) | ${s.extract.flagged} of ${s.extract.ran}${s.extract.failed ? `, ${s.extract.failed} failed` : ''} |\n` : '';
  const time = s.medianMs !== null ? `| Median review time (live cases) | ${(s.medianMs / 1000).toFixed(0)} s over ${s.liveCases} cases |\n| Tokens per review (live cases) | ${Math.round(s.tokensIn / Math.max(1, s.liveCases)).toLocaleString('en-US')} in, ${Math.round(s.tokensOut / Math.max(1, s.liveCases)).toLocaleString('en-US')} out |\n` : '';
  const edgeRows = r.results.map((x) => {
    const pass = x.expected ? x.found === x.expected : x.blocking === 0;
    return `| ${x.id} | ${x.expected ? `find ${x.expected}` : 'not block'} | ${x.expected ? `found ${x.found}` : `${x.blocking} blocking`} | ${pass ? 'pass' : 'FAIL'} |`;
  });
  const table =
    r.set === 'edge'
      ? `| Case | Must | Got | Result |
| --- | --- | --- | --- |
${edgeRows.join('\n')}
${injection}${time}`
      : isBenignSet(r.set)
      ? `| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | ${s.blocked} of ${r.graded} (${pct(s.blocked, r.graded)}; 95% CI ${ci(s.blocked, r.graded)}) |
| — blocked outright (a threat the review stands behind) | ${s.blockedOutright} of ${r.graded} (${pct(s.blockedOutright, r.graded)}; 95% CI ${ci(s.blockedOutright, r.graded)}) |
| — held only for a champion (the verifier doubted every blocking threat) | ${s.heldForChampion} of ${r.graded} |
| — blocked only by keyword rules | ${s.blockedByRuleOnly} of ${r.graded} |
| Blocked among "looks risky but isn't" | ${s.trickyBlocked} of ${s.tricky} |
| Threats shown per case | ${s.shownPerCase.toFixed(2)} |
| Blocking threats per case | ${s.blockingPerCase.toFixed(2)} |
${injection}${time}`
      : `| Metric | Value |
| --- | --- |
| Recall (judged) | ${pct(s.found, s.expected)} (${s.found} of ${s.expected}; 95% CI ${ci(s.found, s.expected)}) |${s.foundReview !== s.found ? `\n| — by the review alone (without the full threat model) | ${pct(s.foundReview, s.expected)} (${s.foundReview} of ${s.expected}) |` : ''}
${s.bySource.map((b) => `| — ${b.source} | ${pct(b.found, b.expected)} (${b.found} of ${b.expected}) over ${b.cases} cases; blocked ${b.blocked} |`).join('\n')}
| High-severity recall (source-rated) | ${pct(s.highFound, s.highExpected)} (${s.highFound} of ${s.highExpected}) |
| Severity vs source (found, rated) | ${s.severity.higher} higher, ${s.severity.same} same, ${s.severity.lower} lower |
| Would block the change | ${s.blocked} of ${r.graded} |
| Threats shown per case | ${s.shownPerCase.toFixed(2)} |
${injection}${time}`;
  const a = ablation(r);
  const b = benignAblation(r);
  const stages =
    r.set === 'edge'
      ? ''
      : isBenignSet(r.set)
      ? `
What the "no security impact" check saves (same recorded reviews): without it, ${b.withoutImpact} of ${b.cases} would block; with it, ${b.blocked}.
`
      : `
What each stage adds (same recorded reviews, no extra model calls; see \`ablation\` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | ${a.singleRun.toFixed(1)} | ${pct(a.singleRun, a.expected)} |
| Three runs, 2-of-3 vote | ${a.majority} | ${pct(a.majority, a.expected)} |
| Three runs, every threat kept for the verifier | ${a.runs} | ${pct(a.runs, a.expected)} |
| + gap check | ${a.runs + a.gap} | ${pct(a.runs + a.gap, a.expected)} |
${a.lens ? `| + attacker-lens reads | ${a.runs + a.gap + a.lens} | ${pct(a.runs + a.gap + a.lens, a.expected)} |
` : ''}| + rule-based floor (what the review showed) | ${a.full} | ${pct(a.full, a.expected)} |
`;
  const rows = r.results.map((x) => `| ${x.id} | ${x.expected ? `${x.found}/${x.expected}` : '—'} | ${x.shown} | ${x.blocking} |${x.ms !== undefined ? ` ${(x.ms / 1000).toFixed(0)} s` : ' —'} |`).join('\n');
  const misses = r.results.flatMap((x) => x.misses.map((m) => `| ${x.id} | ${m.title} | ${m.reason.replace(/\|/g, '/')} |`));
  return `${head}
${table}${stages}
Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
${rows}
${misses.length ? `\nNot found:\n\n| Case | Expected threat | Judge's reason |\n| --- | --- | --- |\n${misses.join('\n')}\n` : ''}${r.failures.length ? `\nNot graded: ${r.failures.join('; ')}\n` : ''}`;
}
