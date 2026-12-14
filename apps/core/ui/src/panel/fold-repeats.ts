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
 * Splits the listed threats so the list leads with what stands between the work item and Done:
 * - `main`: the threats whose requirements block Done now (when the verdict names them), else every threat that needs
 *   attention;
 * - `waiting`: threats waiting for a security champion (they block too, but only a champion can act on them);
 * - `minor`: everything else: Low threats, threats listed for information (advisory), and threats whose requirement
 *   does not block (below the project's level, or already handled). On the real-world eval 18% of Low threats were
 *   real, against 69% of High ones (docs/REAL_EVAL.md);
 * - `fullModel`: the full threat model's threats, which never gate.
 * Display only: every threat keeps its state and still gates whatever it gated. When nothing blocks and nothing waits,
 * nothing is folded (the list is shown as it is).
 */
export function splitMinor(
  threats: readonly Threat[],
  blocking: ReadonlySet<string> | null = null,
): { main: Threat[]; waiting: Threat[]; minor: Threat[]; fullModel: Threat[] } {
  // The full threat model's threats (core/coverage.ts) have their own section: listed for completeness, never gating.
  const fullModel = threats.filter((t) => t.foundBy === 'coverage');
  const rest = threats.filter((t) => t.foundBy !== 'coverage');
  const waiting = rest.filter((t) => t.state === 'needs_human');
  const others = rest.filter((t) => t.state !== 'needs_human');
  const isMinor = (t: Threat) =>
    !!t.advisory || (t.severity === 'Low' && t.state === 'accepted') || (!!blocking && blocking.size > 0 && t.state === 'accepted' && !blocking.has(t.id));
  const main = others.filter((t) => !isMinor(t));
  if (main.length === 0 && waiting.length === 0) return { main: [...others], waiting: [], minor: [], fullModel };
  return { main, waiting, minor: others.filter(isMinor), fullModel };
}

/** The threats behind the requirements the verdict says block Done now (null when it names none). */
export function blockingThreatIds(
  reasons: ReadonlyArray<{ requirementIds?: readonly string[] }> | undefined,
  requirements: ReadonlyArray<{ id: string; threatId: string }>,
): Set<string> | null {
  const ids = new Set((reasons ?? []).flatMap((r) => r.requirementIds ?? []));
  if (ids.size === 0) return null;
  return new Set(requirements.filter((r) => ids.has(r.id)).map((r) => r.threatId));
}
