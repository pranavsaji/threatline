#!/usr/bin/env node
// Builds the data for the human marking page (docs/REAL_EVAL.md, "Human marks") from the real-world reports:
//   node scripts/marking-data.mjs <out.json>
// Every threat the reviews show, plus every candidate the full threat model proposed (kept or dropped by its check),
// each keyed by case and a hash of its title so a mark survives a later run that renumbers the list. A seeded, blind,
// stratified set of 50 comes first ("first50"): 20 threats that block outright, 10 waiting for a champion, 15 from the
// full threat model (8 its check kept, 7 it dropped) and 5 shown on harmless tickets. Nothing on the page says which
// stratum a threat is in, whether it blocks or what any model thought of it.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const out = process.argv[2];
if (!out) throw new Error('usage: node scripts/marking-data.mjs <out.json>');
const DATE = process.env.REPORT_DATE ?? '2026-12-03';
const SETS = ['positive', 'expert', 'benign', 'heldout', 'heldout2', 'heldout3', 'edge'];
const PAGE_SET = { positive: 'positive', expert: 'expert', edge: 'edge', benign: 'benign', heldout: 'benign', heldout2: 'benign', heldout3: 'benign' };
const key = (caseId, title) => `${caseId}~${createHash('sha256').update(title).digest('hex').slice(0, 10)}`;

const cases = [];
const items = [];
const strata = { blocking: [], champion: [], fullKept: [], fullDropped: [], harmless: [] };
for (const set of SETS) {
  const fixtures = new Map(JSON.parse(readFileSync(`evals/fixtures/real/${set}.json`, 'utf8')).map((c) => [c.id, c]));
  const report = JSON.parse(readFileSync(`evals/results/${DATE}-real-${set}.json`, 'utf8'));
  for (const r of report.results) {
    const review = (r.threats ?? []).filter((t) => !t.coverage);
    const full = r.fullModel ?? [];
    if (!review.length && !full.length) continue;
    const f = fixtures.get(r.id);
    cases.push({ id: r.id, set: PAGE_SET[set], summary: f.summary, source_url: f.source_url, domain: f.domain, input: f.input });
    const all = [...review, ...full];
    all.forEach((t, n) => {
      const item = { key: key(r.id, t.title), caseId: r.id, set: PAGE_SET[set], n: n + 1, of: all.length, stride: t.stride, severity: t.severity, title: t.title, ...(t.plain ? { plain: t.plain } : {}), scenario: t.scenario };
      if (items.some((x) => x.key === item.key)) return;
      items.push(item);
      const harmless = PAGE_SET[set] === 'benign';
      if (n < review.length) {
        if (harmless) strata.harmless.push(item.key);
        else if (t.blocking && t.state === 'accepted') strata.blocking.push(item.key);
        else if (t.state === 'needs_human' && !t.advisory) strata.champion.push(item.key);
      } else if (!harmless && t.kept !== null && t.kept !== undefined) (t.kept ? strata.fullKept : strata.fullDropped).push(item.key);
    });
  }
}

function seeded(seed) {
  let s = seed;
  return () => (s = (s * 16807) % 2147483647) / 2147483647;
}
const rnd = seeded(20261203);
const pick = (list, n) => {
  const a = [...list];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a.slice(0, n);
};
const first50 = pick([...pick(strata.blocking, 20), ...pick(strata.champion, 10), ...pick(strata.fullKept, 8), ...pick(strata.fullDropped, 7), ...pick(strata.harmless, 5)], 50);
// The strata are written to a separate file, never served with the page, so scoring can split the marks later.
const strataOf = Object.fromEntries(Object.entries(strata).flatMap(([s, keys]) => keys.filter((k) => first50.includes(k)).map((k) => [k, s])));
writeFileSync(out, JSON.stringify({ cases, items, first50 }));
writeFileSync(out.replace(/\.json$/, '.strata.json'), JSON.stringify({ date: DATE, strata: strataOf }, null, 1));
console.log(`${cases.length} designs, ${items.length} threats; first 50: ${Object.entries(strata).map(([s, k]) => `${s} ${k.filter((x) => first50.includes(x)).length} of ${k.length}`).join(', ')}`);
