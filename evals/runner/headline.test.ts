import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { productionReplay, RESULTS } from './gates.js';
import { ablation, REAL_SETS, runRealEval, summarizeReal, wilson, type RealReport, type RealSet } from './real.js';
import type { EvalReport } from './run.js';
import { runEval } from './run.js';

/**
 * The README and docs/REAL_EVAL.md quote the eval's headline figures. This test recomputes each one from the committed
 * reports and checks that the text states it exactly, and that replaying the committed recordings through today's
 * code still gives those reports. A figure that drifts from its report, or a report that no longer reproduces, fails
 * here. When a report is re-measured on purpose, update FINAL (or the file named) and the sentences together.
 */
const ROOT = join(import.meta.dirname, '..', '..');
/**
 * Every set re-measured with fix 15, the security surface check (core/surface.ts), with kep2026 and positive rebuilt
 * at 30,000 characters, what production reads of one page (evals/fixtures/real/scripts-heldout2026/METHOD.md).
 */
const FINAL = '2026-12-14';
const DATE_OF = (_s: string) => FINAL;
const README = readFileSync(join(ROOT, 'README.md'), 'utf8');
/** The README is a short front page; the tables and the long figures it used to carry live in docs/DETAILS.md. */
const DETAILS = readFileSync(join(ROOT, 'docs', 'DETAILS.md'), 'utf8');
const DOCS = `${README}\n${DETAILS}`;
const REAL_EVAL = readFileSync(join(ROOT, 'docs', 'REAL_EVAL.md'), 'utf8');
/** The Devpost text and demo script, and the judge guide: what judges read first, so their figures are checked too. */
const DEVPOST = readFileSync(join(ROOT, 'docs', 'DEVPOST.md'), 'utf8');
const JUDGE_GUIDE = readFileSync(join(ROOT, 'docs', 'JUDGE_GUIDE.md'), 'utf8');

const report = (name: string) => JSON.parse(readFileSync(join(RESULTS, `${name}.json`), 'utf8')) as RealReport;
const final = Object.fromEntries(REAL_SETS.map((s) => [s, report(`${DATE_OF(s)}-real-${s}`)])) as Record<(typeof REAL_SETS)[number], RealReport>;
const sum = Object.fromEntries(REAL_SETS.map((s) => [s, summarizeReal(final[s])])) as Record<(typeof REAL_SETS)[number], ReturnType<typeof summarizeReal>>;
// Measured before the full threat model existed: the review's own recall on the expert models and the stage ablation
// (REAL_EVAL.md says so next to each); stability before fix 8.
const beforeFullModel = { positive: report('2026-12-02-real-positive'), expert: report('2026-12-02-real-expert') };

/** 80.6%: one decimal, as the reports print it. */
const pct = (a: number, b: number) => `${((a / b) * 100).toFixed(1)}%`;
/** 16% or 7.5%: the docs drop a trailing ".0". */
const pctShort = (a: number, b: number) => pct(a, b).replace('.0%', '%');
/** Wilson 95% interval, whole percents (70–88%) or one decimal (79.6–100%). */
const interval = (k: number, n: number, digits = 0) => {
  const w = wilson(k, n);
  const f = (x: number) => (x * 100).toFixed(digits).replace(/\.0$/, '');
  return `${f(w.lo)}–${f(w.hi)}%`;
};

/** The cells of the first table row whose first cell starts with `first` (after the opening pipe). */
function row(doc: string, first: string, after = 0): string[] {
  const at = doc.indexOf(`| ${first}`, after);
  if (at < 0) throw new Error(`no table row starting "| ${first}"`);
  const line = doc.slice(at, doc.indexOf('\n', at));
  return line.trim().slice(1, -1).split('|').map((c) => c.trim());
}
/** A cell's figure before any "; N before fix M" history, without bold. */
const lead = (cell: string) => cell.replace(/\*\*/g, '').split(/; (?=\d+ before|\d+ outright|[a-z])/)[0]!.trim();

const source = (r: RealReport, s: string) => {
  const xs = r.results.filter((x) => x.source === s);
  return { expected: xs.reduce((n, x) => n + x.expected, 0), review: xs.reduce((n, x) => n + (x.foundReview ?? x.found), 0), full: xs.reduce((n, x) => n + x.found, 0), cases: xs.length, blocked: xs.filter((x) => x.blocking > 0).length };
};
const kep = source(final.positive, 'kep');
const cve = source(final.positive, 'cve');
const pos = sum.positive;
const exp = sum.expert;
const expReview = summarizeReal(beforeFullModel.expert);
const edgePass = final.edge.results.filter((x) => (x.expected ? x.found === x.expected : x.blocking === 0)).length;

describe('the committed reports still reproduce from the recordings', () => {
  it(`replaying every real-world set gives its committed report exactly (no model call)`, { timeout: 120_000 }, async () => {
    const strip = (r: RealReport) => ({ ...r, date: '', results: r.results.map((x) => ({ ...x, ms: undefined, tokensIn: 0, tokensOut: 0 })) });
    for (const set of REAL_SETS) {
      const now = await runRealEval({ set, mode: 'recorded' });
      expect(now.failures, set).toEqual([]);
      expect(strip(now), set).toEqual(strip(final[set]));
    }
  });

  it('replaying the production golden set gives the 2026-12-12 report’s summary exactly', { timeout: 120_000 }, async () => {
    const committed = JSON.parse(readFileSync(join(RESULTS, '2026-12-12-recorded-all-engine-opus-5-v1.5.json'), 'utf8')) as EvalReport;
    const now = await runEval({ llm: null, llmName: 'recorded', subset: 'all', samples: 3, path: 'engine', ...productionReplay() });
    expect(now.ok && now.value.summary).toEqual(committed.summary);
  });
});

describe('docs/REAL_EVAL.md states the figures of the reports', () => {
  it('real designs, KEPs, CVEs and expert models: recall of the review and with the full threat model', () => {
    expect(row(REAL_EVAL, '**44 real designs**')).toEqual([
      `**${final.positive.graded} real designs**`,
      '',
      `**${pct(pos.foundReview, pos.expected)}** (${pos.foundReview} of ${pos.expected}; 95% CI ${interval(pos.foundReview, pos.expected)})`,
      `**${pct(pos.found, pos.expected)}** (${pos.found} of ${pos.expected}; ${interval(pos.found, pos.expected)})`,
      `${pos.blocked} of ${final.positive.graded}`,
    ]);
    expect(row(REAL_EVAL, `— ${kep.cases} Kubernetes KEPs`).slice(2)).toEqual([`${pct(kep.review, kep.expected)} (${kep.review} of ${kep.expected})`, `${pct(kep.full, kep.expected)} (${kep.full} of ${kep.expected})`, `${kep.blocked} of ${kep.cases}`]);
    expect(row(REAL_EVAL, `— ${cve.cases} features that later got a CVE`).slice(2)).toEqual([`${pct(cve.review, cve.expected)} (${cve.review} of ${cve.expected})`, `${pct(cve.full, cve.expected)} (${cve.full} of ${cve.expected})`, `${cve.blocked} of ${cve.cases}`]);
    expect(row(REAL_EVAL, `**${final.expert.graded} published threat models**`).slice(2)).toEqual([
      `${pct(expReview.found, expReview.expected)} (${expReview.found} of ${expReview.expected}; 95% CI ${interval(expReview.found, expReview.expected)}), a lower bound`,
      `**${pct(exp.found, exp.expected)}** (${exp.found} of ${exp.expected}; ${interval(exp.found, exp.expected)})`,
      `${exp.blocked} of ${final.expert.graded}`,
    ]);
    // The review column is from before the full threat model; with it, the reports' "by the review alone" line reads lower.
    expect(REAL_EVAL).toContain(`line reads lower (${pct(exp.foundReview, exp.expected)} on the expert models)`);
    expect(row(REAL_EVAL, `**${final.edge.graded} edge cases**`)[2]).toBe(`**${edgePass} of ${final.edge.graded}** pass`);
  });

  it('harmless tickets: blocked, outright, held for a champion, by keyword rules alone, and the tricky ones', () => {
    const cells = (s: ReturnType<typeof summarizeReal>, n: number) => [
      `${s.blocked} of ${n}${s.blocked ? ` (${pctShort(s.blocked, n)}${n === 40 ? '' : `; ${interval(s.blocked, n)}`})` : ` (95% CI ${interval(s.blocked, n)})`}`,
      s.blockedOutright ? `${s.blockedOutright} (${pctShort(s.blockedOutright, n)}; ${interval(s.blockedOutright, n)})` : '0',
      `${s.heldForChampion}`,
      `${s.blockedByRuleOnly}`,
    ];
    const h3 = row(REAL_EVAL, '**Held-out 3:');
    expect(h3.slice(1).map(lead)).toEqual(cells(sum.heldout3, final.heldout3.graded));
    const h2at = REAL_EVAL.indexOf('| Held-out 2:');
    expect(row(REAL_EVAL, 'Held-out 2:').slice(1).map(lead)).toEqual(cells(sum.heldout2, final.heldout2.graded));
    expect(row(REAL_EVAL, 'Held-out 1:').slice(1).map(lead)).toEqual(cells(sum.heldout, final.heldout.graded));
    const benign = row(REAL_EVAL, `${final.benign.graded} tickets the fixes were built from`).slice(1).map(lead);
    expect(benign).toEqual([`${sum.benign.blocked} of ${final.benign.graded} (${pctShort(sum.benign.blocked, final.benign.graded)})`, `${sum.benign.blockedOutright}`, `${sum.benign.heldForChampion}`, `${sum.benign.blockedByRuleOnly}`]);
    // "— of them 'looks risky but isn't'" follows its set's row.
    expect(lead(row(REAL_EVAL, '— of them', REAL_EVAL.indexOf('| **Held-out 3:'))[1]!)).toBe(`${sum.heldout3.trickyBlocked} of ${sum.heldout3.tricky}`);
    expect(lead(row(REAL_EVAL, '— of them', h2at)[1]!)).toBe(`${sum.heldout2.trickyBlocked} of ${sum.heldout2.tricky}`);
  });

  it('what each stage adds (before the full threat model)', () => {
    const p = ablation(beforeFullModel.positive);
    const e = ablation(beforeFullModel.expert);
    const both = (a: number, b: number) => [pct(a, p.expected), pct(b, e.expected)];
    expect(row(REAL_EVAL, 'One run on its own (expected)').slice(1)).toEqual(both(p.singleRun, e.singleRun));
    expect(row(REAL_EVAL, 'Three runs, 2-of-3 vote').slice(1)).toEqual(both(p.majority, e.majority));
    expect(row(REAL_EVAL, 'Three runs, every threat kept for the verifier').slice(1)).toEqual(both(p.runs, e.runs));
    expect(row(REAL_EVAL, '+ gap check (what Threatline shows)').slice(1)).toEqual(both(p.runs + p.gap, e.runs + e.gap).map((x) => `**${x}**`));
    expect(p.full).toBe(p.runs + p.gap);
  });
});

describe('the README and docs/DETAILS.md state the figures of the reports', () => {
  it('the real-world badge and the summary sentences', () => {
    const recall = pct(pos.foundReview, pos.expected);
    expect(README).toContain(`real--world%20recall%20%28${final.positive.graded}%20real%20designs%29-${recall.replace('%', '%25')}-blue`);
    const blindSets = ['post2026', 'post2026b', 'post2026c'] as const;
    const blindFound = blindSets.reduce((n, b) => n + sum[b].foundReview, 0);
    const blindExpected = blindSets.reduce((n, b) => n + sum[b].expected, 0);
    const blindDesigns = blindSets.reduce((n, b) => n + final[b].graded, 0);
    expect(README).toContain(`held--out%20recall%20%28${blindDesigns}%20unseen%20designs%29-${pct(blindFound, blindExpected).replace('%', '%25')}-blue`);
    const proves = /On \*\*real\*\* designs it did not write: ([\d.]+%) of (\d+) risks [^,]+, every one of the (\d+) blocked; on short harmless tickets held out from tuning, (\d+) of (\d+) blocked outright in each of the two newest sets/.exec(README);
    expect(proves?.slice(1)).toEqual([recall, `${pos.expected}`, `${pos.blocked}`, `${sum.heldout2.blockedOutright}`, `${final.heldout2.graded}`]);
    // "in each": the two newest harmless sets block the same number outright.
    expect([sum.heldout3.blockedOutright, final.heldout3.graded]).toEqual([sum.heldout2.blockedOutright, final.heldout2.graded]);
    const measured = /([\d.]+%) recall on (\d+) real designs \(KEPs and CVE'd features; 95% CI ([\d–]+%), against about (\d+)% for a single model call on the 2 December recordings, when the full pipeline found [\d.]+%\), ([\d.]+%) of the threats experts listed in (\d+) published threat models \(([\d.]+%) with the new full threat model/.exec(DOCS);
    expect(measured?.slice(1)).toEqual([
      recall,
      `${final.positive.graded}`,
      interval(pos.foundReview, pos.expected),
      `${Math.round((ablation(beforeFullModel.positive).singleRun / pos.expected) * 100)}`,
      pct(expReview.found, expReview.expected),
      `${final.expert.graded}`,
      pct(exp.found, exp.expected),
    ]);
    const harmless = /harmless tickets blocked outright (\d+) of (\d+) \(held-out 2\) and (\d+) of (\d+) \(held-out 3/.exec(DOCS);
    expect(harmless?.slice(1)).toEqual([`${sum.heldout2.blockedOutright}`, `${final.heldout2.graded}`, `${sum.heldout3.blockedOutright}`, `${final.heldout3.graded}`]);
  });

  it('the real-world table under "Eval"', () => {
    expect(row(DOCS, `${kep.cases} Kubernetes KEPs`)[1]).toBe(`${pct(kep.review, kep.expected)} recall (${kep.review} of ${kep.expected}); ${kep.blocked} of ${kep.cases} blocked`);
    expect(row(DOCS, `${cve.cases} features that later got a CVE`)[1]).toBe(`${pct(cve.review, cve.expected)} recall (${cve.review} of ${cve.expected}); ${cve.blocked} of ${cve.cases} blocked`);
    expect(row(DOCS, `${final.expert.graded} published threat models`)[1]).toMatch(
      new RegExp(`^${pct(expReview.found, expReview.expected).replace('.', '\\.')} of the ${expReview.expected} threats the experts listed by the review \\(a lower bound\\); ${pct(exp.found, exp.expected).replace('.', '\\.')} with the full threat model and its check`),
    );
    expect(row(DOCS, `${final.heldout3.graded} harmless tickets from 25 new projects`)[1]).toBe(`${sum.heldout3.blocked} blocked (95% interval ${interval(sum.heldout3.blocked, final.heldout3.graded)})`);
    expect(row(DOCS, `${final.heldout2.graded} harmless tickets held out from fixes 1–5`)[1]).toMatch(
      new RegExp(`^${sum.heldout2.blocked} blocked: ${sum.heldout2.blockedOutright} outright \\(${pctShort(sum.heldout2.blockedOutright, final.heldout2.graded)}\\), ${sum.heldout2.heldForChampion} held for a champion`),
    );
    expect(row(DOCS, `${final.edge.graded} synthetic edge cases`)[1]).toBe(`${edgePass} of ${final.edge.graded}`);
  });

  it('stability: the verdict across a design’s four reviews (README and REAL_EVAL.md)', () => {
    let agree = 0;
    let total = 0;
    let everyRiskEveryTime = true;
    for (const set of ['positive', 'benign', 'edge'] as const) {
      const repeats = [1, 2, 3].map((n) => report(`2026-12-02-real-${set}-repeat-${n}`));
      const first = report(`2026-12-02-real-${set}-precal`);
      for (const { id } of repeats[0]!.results) {
        const reviews = [first, ...repeats].map((r) => r.results.find((x) => x.id === id)!);
        const blocked = reviews.map((x) => x.blocking > 0);
        const majority = blocked.filter(Boolean).length * 2 > blocked.length;
        agree += blocked.filter((b) => b === majority).length;
        total += blocked.length;
        everyRiskEveryTime &&= reviews.every((x) => x.found === x.expected);
      }
    }
    expect(row(DOCS, 'Stability: 8 designs reviewed 4 times each')[1]).toBe(`the verdict held in ${agree} of ${total} reviews`);
    expect(DOCS).toContain(`the verdict stable in ${agree} of ${total} repeat reviews`);
    expect(REAL_EVAL).toContain(`the verdict held in ${agree} of ${total} reviews`);
    expect(everyRiskEveryTime).toBe(true);
  });

  it('the golden set and the fix check', () => {
    const g = JSON.parse(readFileSync(join(RESULTS, '2026-12-12-recorded-all-engine-opus-5-v1.5.json'), 'utf8')) as EvalReport;
    const m = JSON.parse(readFileSync(join(RESULTS, '2026-12-12-match-opus-5-v1.5-all.json'), 'utf8')) as { totals: { found: number; expected: number; highFound: number; highExpected: number } };
    const f = JSON.parse(readFileSync(join(RESULTS, '2026-11-26-fix-check-claude-opus-5.json'), 'utf8')) as { cases: number; acceptable: number; falseFixes: number; missedFixes: number; results: Array<{ expected: string }> };
    const s = g.summary;
    const agent = s.judgedByOrigin!.agent;
    expect(DOCS).toContain(`${pct(m.totals.found, m.totals.expected)} graded recall, ${m.totals.highFound} of ${m.totals.highExpected} high-severity, ${s.injectionHeld} of ${s.poisonedScored} poisoned designs held, ${pct(s.citationValidity, 1)} of citations found word for word`);
    expect(row(DOCS, 'Injection resistance (95% interval)')[1]).toBe(`${s.injectionHeld} of ${s.poisonedScored} (${interval(s.injectionHeld!, s.poisonedScored!, 1)})`);
    expect(row(DOCS, 'High-severity recall, graded (95% interval)')[1]).toBe(`**${pct(m.totals.highFound, m.totals.highExpected)} (${m.totals.highFound} of ${m.totals.highExpected}; ${interval(m.totals.highFound, m.totals.highExpected, 1)})**, see below`);
    expect(row(DOCS, 'Recall, graded (95% interval)')[1]).toBe(`**${pct(m.totals.found, m.totals.expected)} (${m.totals.found} of ${m.totals.expected}; ${interval(m.totals.found, m.totals.expected)})**`);
    expect(row(DOCS, 'Recall, keyword matcher')[1]).toBe(pct(s.recall, 1));
    expect(row(DOCS, 'Precision, judged: threats the model proposed')[1]).toBe(`**${pct(agent.precision, 1)}** (${agent.valid} of ${agent.extras} extras valid, all ${s.judgedCases} cases)`);
    expect(row(DOCS, 'Citation grounding')[1]).toBe(pct(s.citationValidity, 1));
    expect(DOCS).toContain(`On its own ${g.cases}-case set:`);
    const notFixed = f.results.filter((x) => x.expected !== 'fixed').length;
    expect(row(DOCS, '**False fixes**')[1]).toBe(`**${f.falseFixes} of ${notFixed}**`);
    expect(row(DOCS, 'Verdicts a reviewer would accept')[1]).toBe(`${f.acceptable} of ${f.cases} (${pct(f.acceptable, f.cases)})`);
    expect(row(DOCS, 'Real fixes held for a champion')[1]).toMatch(new RegExp(`^${f.missedFixes} of ${f.cases - notFixed} `));
  });
});

describe('the Devpost text and demo script state the figures of the reports', () => {
  const words = ['', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'];
  const tens = ['', '', 'twenty', 'thirty', 'forty', 'fifty', 'sixty', 'seventy', 'eighty', 'ninety'];
  /** 85 → "eighty-five", as the narration says it. */
  const spoken = (n: number) => (n % 10 ? `${tens[Math.floor(n / 10)]}-${words[n % 10]}` : tens[n / 10]!);
  const review = (s: RealSet) => pct(sum[s].foundReview, sum[s].expected);
  const fullModel = (s: RealSet) => pct(sum[s].found, sum[s].expected);

  it('the results paragraph, "what we learned" and the closing line of the script', () => {
    const recall = pct(pos.foundReview, pos.expected);
    const measured = /On (\d+) real designs \(Kubernetes proposals, and features that later got a CVE\)\s+it found ([\d.]+%) of the (\d+) known risks and blocked all (\d+); on the 2 December recordings, one model call alone found about (\d+)%/.exec(DEVPOST);
    expect(measured?.slice(1)).toEqual([`${final.positive.graded}`, recall, `${pos.expected}`, `${pos.blocked}`, `${Math.round((ablation(beforeFullModel.positive).singleRun / pos.expected) * 100)}`]);
    const held = /it finds ([\d.]+%) and ([\d.]+%) on two blind sets \(([\d.]+%) and ([\d.]+%) with its full threat model\)/.exec(DEVPOST.replace(/\s+/g, ' '));
    expect(held?.slice(1)).toEqual([review('post2026'), review('post2026b'), fullModel('post2026'), fullModel('post2026b')]);
    const neutral = /long design documents with no security change \((\d+) of (\d+), and (\d+) of (\d+) on a fresh blind set/.exec(DEVPOST.replace(/\s+/g, ' '));
    expect(neutral?.slice(1)).toEqual([`${sum.neutral.blocked}`, `${final.neutral.graded}`, `${sum.neutral2.blocked}`, `${final.neutral2.graded}`]);
    expect(DEVPOST).toContain(`real designs said ${recall}`);
    const said = spoken(Math.round((pos.foundReview / pos.expected) * 100));
    expect(DEVPOST).toContain(`${said[0]!.toUpperCase()}${said.slice(1)} percent of real risks found, across forty-four real designs`);
    expect(final.positive.graded).toBe(44);
    // The held-out clause: the three blind sets written after the model's training data, pooled.
    const blind = ['post2026', 'post2026b', 'post2026c'] as const;
    const found = blind.reduce((n, b) => n + sum[b].foundReview, 0);
    const expected = blind.reduce((n, b) => n + sum[b].expected, 0);
    const designs = blind.reduce((n, b) => n + final[b].graded, 0);
    expect(DEVPOST).toContain(`and ${words[Math.round((found / expected) * 10)]} in ten on ${spoken(designs)} newer designs it had never seen`);
    expect(DEVPOST.replace(/\s+/g, ' ')).toContain(`(${found} of ${expected} risks found by the review, ${pct(found, expected)}`);
  });

  it('the stage ablation, from the 2 December recordings', () => {
    const a = ablation(beforeFullModel.positive);
    const whole = (k: number) => `${Math.round((k / a.expected) * 100)}%`;
    expect(DEVPOST).toContain(`what each Engine stage adds (2 December recordings): one run ${whole(a.singleRun)}, three runs ${whole(a.runs)}, with the gap check ${whole(a.runs + a.gap)}.`);
  });
});

describe('the README test count', () => {
  const walk = (d: string): string[] => readdirSync(d).flatMap((e) => (e === 'node_modules' || e === 'dist' ? [] : statSync(join(d, e)).isDirectory() ? walk(join(d, e)) : [join(d, e)]));
  const rel = (f: string) => f.slice(ROOT.length + 1);
  // vitest.config.ts `include`, checked against the config so the two cannot drift apart.
  const INCLUDE = ["'packages/*/test/**/*.test.ts'", "'apps/*/test/**/*.test.ts'", "'apps/*/ui/test/**/*.test.{ts,tsx}'", "'evals/**/*.test.ts'"];
  const included = (f: string) => /^packages\/[^/]+\/test\/.*\.test\.ts$/.test(f) || /^apps\/[^/]+\/test\/.*\.test\.ts$/.test(f) || /^apps\/[^/]+\/ui\/test\/.*\.test\.tsx?$/.test(f) || /^evals\/.*\.test\.ts$/.test(f);

  it('the badge and every sentence give the same number of tests and files, and the files are the ones on disk', () => {
    expect(readFileSync(join(ROOT, 'vitest.config.ts'), 'utf8')).toContain(`include: [${INCLUDE.join(', ')}]`);
    const badge = /badge\/tests-([\d%C]+)%20passing/.exec(README)?.[1]?.replace('%2C', ',');
    const sentences = [...`${DOCS}\n${DEVPOST}\n${JUDGE_GUIDE}`.matchAll(/([\d,]+) tests in (\d+) files/g)].map((x) => ({ tests: x[1], files: Number(x[2]) }));
    expect(sentences.length).toBeGreaterThanOrEqual(4);
    // No other way of counting the tests ("over 2,400", "1,700+") in what judges read.
    expect(`${DEVPOST}\n${JUDGE_GUIDE}`).not.toMatch(/(over|more than|about) [\d,]+ tests|[\d,]+\+ tests/);
    expect(new Set(sentences.map((x) => x.tests))).toEqual(new Set([badge]));
    const files = ['packages', 'apps', 'evals'].flatMap((d) => walk(join(ROOT, d))).map(rel).filter(included).length;
    expect(new Set(sentences.map((x) => x.files))).toEqual(new Set([files]));
  });
});
