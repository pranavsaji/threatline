import type { Threat } from '../types.js';

/**
 * Folds the threats the verifier called repeats under the threat they repeat, so the list shows each attack once.
 * Display only: a folded threat keeps its state, still gates Done and merge, and a champion still decides it (one
 * click merges it). A threat folds only when the threat it repeats is listed and in force; chains fold to the top.
 */
export function foldRepeats(threats: readonly Threat[]): { top: Threat[]; repeatsOf: Map<string, Threat[]> } {
  const byId = new Map(threats.map((t) => [t.id, t]));
  const live = (t: Threat | undefined) => !!t && (t.state === 'accepted' || t.state === 'needs_human');
  const coverOf = (t: Threat): string | null => {
    let cur: Threat = t;
    const seen = new Set<string>([t.id]);
    for (;;) {
      const next = cur.state === 'needs_human' ? cur.verification?.duplicateOf : undefined;
      if (!next || seen.has(next) || !live(byId.get(next))) return cur.id === t.id ? null : cur.id;
      seen.add(next);
      cur = byId.get(next)!;
    }
  };
  const repeatsOf = new Map<string, Threat[]>();
  const top: Threat[] = [];
  for (const t of threats) {
    const cover = coverOf(t);
    if (cover === null) top.push(t);
    else repeatsOf.set(cover, [...(repeatsOf.get(cover) ?? []), t]);
  }
  return { top, repeatsOf };
}

/**
 * Splits the listed threats into the ones that need attention and the minor ones: Low threats and threats listed for
 * information (advisory), none waiting for a champion. On the real-world eval 18% of Low threats were real, against
 * 69% of High ones (docs/REAL_EVAL.md). Display only: a minor threat keeps its state and still gates whatever it gated,
 * and nothing is folded when no threat needs attention (the list is then shown as it is).
 */
export function splitMinor(threats: readonly Threat[]): { main: Threat[]; minor: Threat[]; fullModel: Threat[] } {
  // The full threat model's threats (core/coverage.ts) have their own section: listed for completeness, never gating.
  const fullModel = threats.filter((t) => t.foundBy === 'coverage');
  const rest = threats.filter((t) => t.foundBy !== 'coverage');
  const isMinor = (t: Threat) => t.state !== 'needs_human' && (!!t.advisory || (t.severity === 'Low' && t.state === 'accepted'));
  const main = rest.filter((t) => !isMinor(t));
  return main.length === 0 ? { main: [...rest], minor: [], fullModel } : { main, minor: rest.filter(isMinor), fullModel };
}
