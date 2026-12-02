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
