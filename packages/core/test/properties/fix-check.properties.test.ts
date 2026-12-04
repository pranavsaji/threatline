import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { FixCheckRecord, FixFinding, FixQuote } from '@threatline/shared';
import {
  carryForward,
  checkQuote,
  commentedLines,
  earlierFixes,
  fixCheckCovers,
  fixHold,
  fixHoldAll,
  fixShows,
  parseUnifiedDiff,
  type ChangedLine,
} from '../../src/fix-check.js';
import { fixCheckArb, NOW, requirementArb, runs } from './arbitraries.js';

const RUNS = runs(1000);

// ---- Diffs: generated as structured files, rendered to unified diff text, parsed back. ----

type Kind = ChangedLine['kind'];
interface GenLine {
  kind: Kind;
  text: string;
}
interface GenFile {
  path: string;
  hunks: Array<{ oldStart: number; newStart: number; lines: GenLine[] }>;
}

const word = fc.constantFrom('amount', 'limit', 'token', 'user', 'refund', 'sig', 'nonce');
/** Code: at least 8 characters, no comment marker anywhere it could start or open one. */
const codeText = fc
  .tuple(word, word, fc.integer({ min: 0, max: 99 }))
  .map(([a, b, n]) => `if (${a}${n} > ${b}) throw new Error('${a}');`);
const commentText = fc
  .tuple(fc.constantFrom('// ', '# ', '* ', '-- ', '<!-- '), word)
  .map(([p, w]) => `${p}${w} is checked here`);
const blockOpen = word.map((w) => `/* ${w} starts a block`);
const blockClose = word.map((w) => `${w} ends it */`);
const docQuote = fc.constantFrom('"""', "'''");
/** Anything at all on a line (no line breaks): the parser and checkQuote must cope. */
const anyText = fc.string({ maxLength: 30 }).map((s) => s.replace(/[\r\n]/g, ' '));

const lineText = (withBlocks: boolean) =>
  withBlocks
    ? fc.oneof({ arbitrary: codeText, weight: 5 }, commentText, blockOpen, blockClose, docQuote, anyText)
    : fc.oneof({ arbitrary: codeText, weight: 5 }, commentText);
const genLine = (withBlocks: boolean): fc.Arbitrary<GenLine> =>
  fc.record({ kind: fc.constantFrom<Kind>('add', 'add', 'context', 'remove'), text: lineText(withBlocks) });

const PATHS = ['src/payments/refund.ts', 'src/auth/login.py', 'README.md', 'docs/notes.txt', 'lib/a b.ts'] as const;
const genFiles = (withBlocks = true): fc.Arbitrary<GenFile[]> =>
  fc.uniqueArray(fc.constantFrom(...PATHS), { minLength: 1, maxLength: 3 }).chain((paths) =>
    fc.tuple(
      ...paths.map((path) =>
        fc
          .array(
            fc.record({
              gap: fc.integer({ min: 0, max: 20 }),
              lines: fc.array(genLine(withBlocks), { minLength: 1, maxLength: 8 }),
            }),
            { minLength: 1, maxLength: 3 },
          )
          .map((hs) => {
            // Hunks in order, never overlapping, numbered as git does.
            let oldAt = 1;
            let newAt = 1;
            const hunks = hs.map((h) => {
              oldAt += h.gap;
              newAt += h.gap;
              const hunk = { oldStart: oldAt, newStart: newAt, lines: h.lines };
              oldAt += h.lines.filter((l) => l.kind !== 'add').length;
              newAt += h.lines.filter((l) => l.kind !== 'remove').length;
              return hunk;
            });
            return { path, hunks };
          }),
      ),
    ),
  );

const PREFIX: Record<Kind, string> = { add: '+', remove: '-', context: ' ' };
function render(files: readonly GenFile[], crlf = false): string {
  const out: string[] = [];
  for (const f of files) {
    out.push(
      `diff --git a/${f.path} b/${f.path}`,
      `index 1111111..2222222 100644`,
      `--- a/${f.path}`,
      `+++ b/${f.path}`,
    );
    for (const h of f.hunks) {
      const oldN = h.lines.filter((l) => l.kind !== 'add').length;
      const newN = h.lines.filter((l) => l.kind !== 'remove').length;
      out.push(`@@ -${h.oldStart},${oldN} +${h.newStart},${newN} @@ context`);
      for (const l of h.lines) out.push(`${PREFIX[l.kind]}${l.text}`);
    }
  }
  return out.map((l) => (crlf ? `${l}\r` : l)).join('\n');
}
/** What parseUnifiedDiff should give back: new-file line numbers for added and context lines, 0 for removed ones. */
function expected(f: GenFile): ChangedLine[] {
  const lines: ChangedLine[] = [];
  for (const h of f.hunks) {
    let n = h.newStart;
    for (const l of h.lines) lines.push({ line: l.kind === 'remove' ? 0 : n++, kind: l.kind, text: l.text });
  }
  return lines;
}

const norm = (s: string) => s.replace(/\s+/g, ' ').trim();
const COMMENT_START = ['//', '#', '/*', '*', '<!--', '--', '"""', "'''"];
const PROSE = /\.(md|txt)$/;

describe('parseUnifiedDiff properties', () => {
  it('reads back exactly the files, lines and new-file line numbers a diff was made from (LF or CRLF)', () => {
    fc.assert(
      fc.property(genFiles(), fc.boolean(), (files, crlf) => {
        const parsed = parseUnifiedDiff(render(files, crlf));
        expect(parsed.map((f) => f.path)).toEqual(files.map((f) => f.path));
        parsed.forEach((p, n) => {
          expect(p.lines).toEqual(expected(files[n]!));
          expect(p.added).toBe(p.lines.filter((l) => l.kind === 'add').length);
          expect(p.binary).toBe(false);
          expect(p.deleted).toBe(false);
        });
      }),
      RUNS,
    );
  });

  it('never throws on any text, and what it returns is self-consistent', () => {
    const diffish = fc.array(
      fc.oneof(
        fc.constantFrom(
          'diff --git a/x.ts b/x.ts',
          '--- a/x.ts',
          '+++ b/x.ts',
          '+++ /dev/null',
          '--- /dev/null',
          '@@ -1,2 +1,3 @@',
          '@@ -0,0 +1 @@',
          '@@ -3 +3,2 @@',
          '+added',
          '-removed',
          ' context',
          '\\ No newline at end of file',
          'Binary files a/x and b/x differ',
          '',
        ),
        anyText,
      ),
      { maxLength: 40 },
    );
    fc.assert(
      fc.property(
        fc.oneof(
          diffish.map((ls) => ls.join('\n')),
          fc.string({ maxLength: 200 }),
        ),
        (text) => {
          const files = parseUnifiedDiff(text);
          for (const f of files) {
            expect(f.added).toBe(f.lines.filter((l) => l.kind === 'add').length);
            for (const l of f.lines) if (l.kind === 'remove') expect(l.line).toBe(0);
          }
        },
      ),
      RUNS,
    );
  });
});

/** A quote drawn from anywhere in the change: any line of any file (or a path not in it), near or far, whole or part. */
const quoteCase = genFiles().chain((files) => {
  const parsed = parseUnifiedDiff(render(files));
  const all = parsed.flatMap((f) => f.lines.map((l) => ({ path: f.path, l })));
  return fc.record({
    parsed: fc.constant(parsed),
    q: fc
      .record({
        pick: fc.constantFrom(...all),
        offset: fc.integer({ min: -5, max: 5 }),
        cut: fc.integer({ min: 0, max: 6 }),
        prefix: fc.constantFrom('', '+', '+12 '),
        path: fc.option(fc.constantFrom(...PATHS, 'other.ts'), { nil: undefined, freq: 4 }),
      })
      .map(({ pick, offset, cut, prefix, path }): FixQuote => ({
        path: path ?? pick.path,
        line: Math.max(1, (pick.l.line || 1) + offset),
        text: `${prefix}${pick.l.text.slice(cut)}` || 'x',
      })),
  });
});

describe('checkQuote properties (docs/FIX_CHECK.md: a claim counts only with added code)', () => {
  it('accepts a quote only on an added, non-comment line of that (non-prose) file, within 3 lines of where it was claimed', () => {
    fc.assert(
      fc.property(quoteCase, ({ parsed, q }) => {
        const hit = checkQuote(parsed, q);
        if (!hit) return;
        const f = parsed.find((x) => x.path === q.path)!;
        expect(f).toBeDefined();
        expect(PROSE.test(f.path)).toBe(false);
        const l = f.lines.find((x) => x.kind === 'add' && x.line === hit.line);
        expect(l, 'the quoted line is an added line').toBeDefined();
        expect(Math.abs(l!.line - q.line)).toBeLessThanOrEqual(3);
        expect(COMMENT_START.some((c) => norm(l!.text).startsWith(c))).toBe(false);
        expect(commentedLines(f).has(l!.line)).toBe(false);
        const want = norm(q.text.replace(/^\+\d*\s?/, ''));
        expect(COMMENT_START.some((c) => want.startsWith(c))).toBe(false);
        expect(norm(l!.text) === want || (want.length >= 8 && norm(l!.text).includes(want))).toBe(true);
        expect(hit).toEqual({ path: f.path, line: l!.line, text: norm(l!.text).slice(0, 300) });
      }),
      RUNS,
    );
  });

  it('accepts any added line of code quoted where it is (no block comments in play)', () => {
    fc.assert(
      fc.property(genFiles(false), fc.nat(), (files, k) => {
        const parsed = parseUnifiedDiff(render(files));
        const code = parsed
          .filter((f) => !PROSE.test(f.path))
          .flatMap((f) =>
            f.lines
              .filter((l) => l.kind === 'add' && !COMMENT_START.some((c) => norm(l.text).startsWith(c)))
              .map((l) => ({ path: f.path, l })),
          );
        if (code.length === 0) return;
        const { path, l } = code[k % code.length]!;
        const hit = checkQuote(parsed, { path, line: l.line, text: l.text });
        expect(hit).not.toBeNull();
        expect(hit!.text).toContain(norm(l.text));
        // Prose files never count, whatever they hold.
        for (const f of parsed.filter((x) => PROSE.test(x.path)))
          for (const pl of f.lines)
            expect(checkQuote(parsed, { path: f.path, line: Math.max(1, pl.line), text: pl.text || 'x' })).toBeNull();
      }),
      RUNS,
    );
  });

  it('every line from a block comment opening to its close is a comment, and no other line is', () => {
    const blocky = fc.oneof({ arbitrary: codeText, weight: 3 }, commentText, blockOpen, blockClose);
    const files = fc
      .array(fc.record({ kind: fc.constantFrom<Kind>('add', 'context', 'remove'), text: blocky }), {
        minLength: 1,
        maxLength: 20,
      })
      .map((lines): GenFile[] => [{ path: 'src/a.ts', hunks: [{ oldStart: 1, newStart: 1, lines }] }]);
    fc.assert(
      fc.property(files, (gen) => {
        const f = parseUnifiedDiff(render(gen))[0]!;
        const want = new Set<number>();
        let open = false;
        for (const l of f.lines) {
          if (l.kind === 'remove') continue;
          if (open) {
            want.add(l.line);
            if (l.text.includes('*/')) open = false;
          } else if (l.text.includes('/*') && !l.text.slice(l.text.lastIndexOf('/*') + 2).includes('*/')) {
            want.add(l.line);
            open = true;
          }
        }
        expect(commentedLines(f)).toEqual(want);
      }),
      RUNS,
    );
  });
});

// ---- Fix holds: what a fix check does to a verified requirement. ----

const holdCase = fc.record({
  req: requirementArb('t0'),
  records: fc.array(fixCheckArb(['req_t0', 'req_t1']), { maxLength: 3 }),
});

describe('fixHold / fixHoldAll / fixShows properties', () => {
  it('a check that covers a requirement lets it through only when done, clean and "fixed", or confirmed by a champion', () => {
    fc.assert(
      fc.property(holdCase, ({ req, records }) => {
        for (const r of records) {
          const h = fixHold(r, req, NOW);
          if (!fixCheckCovers(r, req)) {
            expect(h).toBeNull();
            continue;
          }
          const confirmed = r.confirmations.some((c) => c.requirementId === req.id);
          const fixed =
            r.status === 'done' &&
            !r.injectionSuspected &&
            r.findings.find((f) => f.requirementId === req.id)?.verdict === 'fixed';
          expect(h === null).toBe(confirmed || fixed);
          if (h?.kind === 'pending') expect(r.status).toBe('pending');
        }
      }),
      RUNS,
    );
  });

  it('only a Verified requirement is ever covered or held', () => {
    fc.assert(
      fc.property(holdCase, ({ req, records }) => {
        if (req.status === 'Verified') return;
        expect(fixHoldAll(records, req, NOW)).toBeNull();
        expect(fixShows(records, req, NOW)).toBe(false);
      }),
      RUNS,
    );
  });

  it('across repositories: held if any check holds it, whatever the order; a check for another repository never releases it', () => {
    fc.assert(
      fc.property(holdCase, fc.nat(), ({ req, records }, k) => {
        const all = fixHoldAll(records, req, NOW);
        const holds = records.map((r) => fixHold(r, req, NOW));
        const want = holds.find((h) => h?.kind === 'unconfirmed') ?? holds.find((h) => h?.kind === 'pending') ?? null;
        expect(all?.kind ?? null).toBe(want?.kind ?? null);
        const rotated = [...records.slice(k % (records.length || 1)), ...records.slice(0, k % (records.length || 1))];
        expect(fixHoldAll(rotated, req, NOW)?.kind ?? null).toBe(all?.kind ?? null);
        // Adding any other check can only keep or strengthen a hold.
        if (all?.kind === 'unconfirmed')
          for (const extra of records) expect(fixHoldAll([...records, extra], req, NOW)?.kind).toBe('unconfirmed');
      }),
      RUNS,
    );
  });

  it('a fix check stands behind a verification only when every check that covers it lets it through', () => {
    fc.assert(
      fc.property(holdCase, ({ req, records }) => {
        if (!fixShows(records, req, NOW)) return;
        expect(req.status).toBe('Verified');
        const covering = records.filter((r) => fixCheckCovers(r, req));
        expect(covering.length).toBeGreaterThan(0);
        for (const r of covering) expect(fixHold(r, req, NOW)).toBeNull();
        expect(fixHoldAll(records, req, NOW)).toBeNull();
        // And at least one of them speaks for this verification, not an earlier one.
        const e = req.evidence;
        const fresh = covering.some((r) => {
          if (e?.kind === 'ci' && e.commitSha === r.commitSha && e.repo === r.repo) return true;
          if (e?.kind === 'pr' && r.prUrl) return true;
          if (!req.verifiedAt) return false;
          const c = r.confirmations.find((x) => x.requirementId === req.id);
          return c ? c.at >= req.verifiedAt : !!r.finishedAt && r.finishedAt >= req.verifiedAt;
        });
        expect(fresh).toBe(true);
      }),
      RUNS,
    );
  });
});

describe('carryForward / earlierFixes properties', () => {
  const finding = (requirementId: string) =>
    fc
      .constantFrom<FixFinding['verdict']>('fixed', 'partial', 'not_addressed', 'unclear')
      .map((verdict): FixFinding => ({
        requirementId,
        verdict,
        reason: 'r',
        quotes: [],
        testsNamed: 0,
        touchesHints: null,
      }));
  const quote = fc.record({
    path: fc.constantFrom(...PATHS),
    line: fc.integer({ min: 1, max: 50 }),
    text: fc.constant('if (x) throw'),
  });
  const earlier = fc.array(
    fc.record({
      requirementId: fc.constantFrom('r1', 'r2', 'r3'),
      commitSha: fc.constant('c'.repeat(40)),
      quotes: fc.array(quote, { maxLength: 2 }),
    }),
    { maxLength: 3 },
  );

  it('carries a fix only through a change that touches none of its files, never under injection, and never undoes "fixed"', () => {
    fc.assert(
      fc.property(
        fc.tuple(finding('r1'), finding('r2'), finding('r3')),
        earlier,
        genFiles(),
        fc.boolean(),
        (findings, prev, files, injection) => {
          const parsed = parseUnifiedDiff(render(files));
          const out = carryForward(findings, prev, parsed, injection);
          expect(out.map((f) => f.requirementId)).toEqual(findings.map((f) => f.requirementId));
          if (injection) expect(out).toEqual(findings);
          out.forEach((o, n) => {
            const f = findings[n]!;
            if (f.verdict === 'fixed') expect(o).toBe(f);
            if (o.carriedFrom) {
              const e = prev.find((x) => x.requirementId === f.requirementId)!;
              expect(e.quotes.length).toBeGreaterThan(0);
              for (const q of e.quotes) expect(parsed.some((p) => p.path === q.path)).toBe(false);
              expect(o.verdict).toBe('fixed');
            }
          });
        },
      ),
      RUNS,
    );
  });

  it('passes on only what a clean, finished check showed fixed with a quote', () => {
    fc.assert(
      fc.property(fixCheckArb(['r1', 'r2']), fc.array(quote, { maxLength: 2 }), (r0, quotes) => {
        const record: FixCheckRecord = { ...r0, findings: r0.findings.map((f) => ({ ...f, quotes })) };
        const out = earlierFixes(record);
        if (record.status !== 'done' || record.injectionSuspected) expect(out).toEqual([]);
        for (const e of out) {
          const f = record.findings.find((x) => x.requirementId === e.requirementId)!;
          expect(f.verdict).toBe('fixed');
          expect(e.quotes.length).toBeGreaterThan(0);
        }
      }),
      RUNS,
    );
  });
});
