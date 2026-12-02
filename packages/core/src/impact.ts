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
 * Reads "Change impact: none — …" from the plain-text check the gap check writes before its JSON. Only the text before
 * the first "{" counts (the JSON carries quotes of untrusted design text), and only the first such line. Anything
 * unreadable is null, which never relaxes the gate.
 */
export function parseChangeImpact(text: string): ChangeImpact | null {
  const head = text.slice(0, Math.max(0, text.indexOf('{') >= 0 ? text.indexOf('{') : text.length)).slice(0, 4000);
  const m = /change impact:\s*\**\s*(none|security)\b\**\s*[—–:-]*\s*([^\n]*)/i.exec(head);
  if (!m) return null;
  const reason = (m[2] ?? '').replace(/\s+/g, ' ').trim().slice(0, 400);
  return { impact: m[1]!.toLowerCase() === 'none' ? 'none' : 'security', reason };
}

/**
 * Deterministic: what a "no security impact" judgement does (docs/REAL_EVAL.md). Threats stay listed and keep their
 * state, but become advisory, so the gate does not count them (suppressions.ts `gateThreats`) and they open no
 * requirement. Only when every run answered and nothing suspected injection (`rules`, as for the rule check), never for
 * a threat a champion triaged, and never for a Critical threat the verifier kept: that one still blocks. Anything else
 * (impact `security`, no answer) clears advisory marks an earlier judgement set.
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
    const live = t.state === 'accepted' || t.state === 'needs_human';
    const keptCritical = t.severity === 'Critical' && t.state === 'accepted' && t.verification?.keep === true;
    const want = relax && live && !keptCritical;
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
