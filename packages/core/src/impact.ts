import type { Threat } from '@threatline/shared';

/**
 * The gap check's judgement of the change as a whole (prompt `gaps-v3`): whether it adds or alters anything an attacker
 * could use. `none` with a reason that quotes what the change does; `security` otherwise.
 */
export interface ChangeImpact {
  impact: 'none' | 'security';
  reason: string;
}

/**
 * Reads the verdict from the FIRST non-empty line of the gap check's reply ("Change impact: none — …"), where the prompt
 * asks for it. A matching line anywhere else (inside the plain-text check, or in design text a model echoed) is not a
 * verdict, so untrusted text cannot supply one. Anything missing or malformed is null, which never relaxes the gate.
 */
export function parseChangeImpact(text: string): ChangeImpact | null {
  const first = text.split('\n').map((l) => l.trim()).find((l) => l.length > 0) ?? '';
  const m = /^\**\s*change impact:\s*\**\s*(none|security)\b\**\s*[—–:-]*\s*(.*)$/i.exec(first.slice(0, 600));
  if (!m) return null;
  const reason = (m[2] ?? '').replace(/\s+/g, ' ').trim().slice(0, 400);
  return { impact: m[1]!.toLowerCase() === 'none' ? 'none' : 'security', reason };
}

/**
 * Deterministic: what a "no security impact" judgement does (docs/REAL_EVAL.md). An AI threat the review stands behind
 * (accepted), below Critical, stays listed but becomes advisory, so the gate does not count it (suppressions.ts
 * `gateThreats`) and it opens no requirement. Only when every run answered and nothing suspected injection (`rules`).
 * Never relaxed: a Critical threat, a rule-based one (the verifier already decided those), one waiting for a champion,
 * and one a champion triaged. Anything else (impact `security`, no answer) clears advisory marks an earlier judgement set.
 */
export function applyChangeImpact(
  threats: readonly Threat[],
  impact: ChangeImpact | null,
  opts: { rules: boolean; injectionSuspected: boolean; triaged?: ReadonlySet<string> },
): { threats: Threat[]; changed: Threat[] } {
  const relax = impact?.impact === 'none' && opts.rules && !opts.injectionSuspected;
  const reason = impact?.reason ? `No security impact found in this change: ${impact.reason}` : 'No security impact found in this change.';
  const changed: Threat[] = [];
  const out = threats.map((t) => {
    if (opts.triaged?.has(t.id)) return t;
    const want = relax && t.state === 'accepted' && t.origin !== 'baseline' && t.severity !== 'Critical';
    if (want && !t.advisory) {
      const u = { ...t, advisory: { reason: reason.slice(0, 400) } };
      changed.push(u);
      return u;
    }
    if (!want && t.advisory) {
      const { advisory: _a, ...rest } = t;
      changed.push(rest);
      return rest;
    }
    return t;
  });
  return { threats: out, changed };
}
