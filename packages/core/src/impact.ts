import { severityRank, type Severity, type Threat } from '@threatline/shared';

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

/** The note on a threat of a change that touches no security surface (`applyChangeImpact`, surface check). */
export const NO_SURFACE_REASON =
  'This change touches no security surface (two independent checks of the whole design found none): listed for information, it does not block Done or merge. A champion can make it blocking.';

/** The note on a keyword-rule threat no answering AI run raised (`applyChangeImpact`, kind `rules`). */
export const RULE_ADVISORY_REASON =
  "Raised only by Threatline's keyword rules: the AI runs that read the design did not raise it, and the verifier did not confirm it.";

/** The note on a kept threat only one run raised (advisory kind `single_run`). */
export const SINGLE_RUN_ADVISORY_REASON =
  'Raised by one of the three AI runs and kept by the verifier: listed for information, it does not block Done or merge. A champion can make it blocking.';

/** The note on a kept threat only an attacker-lens read raised (advisory kind `lens`, core/lens.ts). */
export const LENS_ADVISORY_REASON =
  'Raised by an extra attacker-lens read and kept by the verifier: listed for information at any severity, it does not block Done or merge. A champion can make it blocking.';

/**
 * Deterministic: which threats are listed for information (advisory) instead of gating (docs/REAL_EVAL.md).
 *
 * - No security impact. When the gap check judged that the change adds or alters nothing an attacker could use, every
 *   run answered and nothing suspected injection (`rules`), an AI threat below Critical that the review stands behind
 *   (accepted), or that waits for a champion only because the verifier doubted it, stays listed but becomes advisory,
 *   so the gate does not count it (suppressions.ts `gateThreats`) and it opens no requirement. On the real-world eval
 *   none of the 10 doubted threats on such changes was real by a three-marker consensus (docs/REAL_EVAL.md, fix 10).
 * - Keyword rules alone. When a majority of the expected runs answered and nothing suspected injection (`quorum`), a
 *   rule-based threat below Critical that no AI threat covers and the verifier did not keep is advisory (kind `rules`).
 *   The rule-based floor exists for a failed or poisoned review; independent runs that read the design and did not
 *   raise it are a review that worked. On the real-world eval no such threat was marked real (0 of 20).
 *
 * - No security surface. When the security surface check (core/surface.ts: two independent calls that never see the
 *   threats) found that the change adds or alters no security surface, every run answered and nothing suspected
 *   injection, an AI threat below Critical that the review stands behind, or that waits for a champion only because the
 *   verifier doubted it, is advisory, corroborated or not: the runs are asked to find threats in any design, the surface
 *   check only whether this one is a security change, and on long security-neutral designs the corroborated threats
 *   were mostly the noise (docs/REAL_EVAL.md, fix 15).
 *
 * Never relaxed: a Critical threat, one waiting for a champion for any reason but the verifier's doubt (a flagged
 * source, weak quotes), a rule-based threat the verifier kept, one a champion triaged, and (by "no security impact") a
 * threat at or above the blocking level that every run raised and the verifier kept: one model's first line does not
 * override two independent judgements (on the real-world eval this costs one harmless ticket, by a noise threat).
 * - One run of three. A threat only one run raised (foundBy `single_run`) that the verifier kept, below Critical, is
 *   listed for information (kind `single_run`): it raises what the review finds without adding to what gates Done.
 *   On harmless tickets such threats were the one new kind of outright block (docs/REAL_EVAL.md).
 * - Attacker-lens reads. A threat only a lens read raised (foundBy `lens`, core/lens.ts) that the verifier kept is
 *   listed for information (kind `lens`) at any severity, like the full threat model: on the blind post2026c set
 *   7 of 109 kept lens threats matched a known risk, too few to gate on; a champion can make one blocking
 *   (docs/REAL_EVAL.md, fix 16).
 *
 * Anything else clears advisory marks an earlier judgement set.
 */
export function applyChangeImpact(
  threats: readonly Threat[],
  impact: ChangeImpact | null,
  opts: {
    rules: boolean;
    quorum?: boolean;
    injectionSuspected: boolean;
    triaged?: ReadonlySet<string>;
    /** Facts flagged for injection. */
    taintedFacts?: ReadonlySet<string>;
    /** The site's blocking level (default High): a corroborated threat at or above it is never relaxed. */
    blockAtOrAbove?: Severity;
    /** The security surface check's judgement (core/surface.ts); null or missing never relaxes anything. */
    surface?: { surface: 'none' | 'security' } | null;
  },
): { threats: Threat[]; changed: Threat[] } {
  const relax = impact?.impact === 'none' && opts.rules && !opts.injectionSuspected;
  const noSurface = opts.surface?.surface === 'none' && opts.rules && !opts.injectionSuspected;
  const quorum = (opts.quorum ?? opts.rules) && !opts.injectionSuspected;
  const reason = impact?.reason ? `No security impact found in this change: ${impact.reason}` : 'No security impact found in this change.';
  const changed: Threat[] = [];
  const out = threats.map((t) => {
    if (opts.triaged?.has(t.id) || t.foundBy === 'coverage') return t;
    const open = t.state === 'accepted' && t.severity !== 'Critical';
    // Waiting for a champion only because the verifier doubted it (not a flagged source or weak quotes): on a change with
    // no security impact, two independent judgements say it is not a risk here.
    // Defence in depth: its quotes were all found and none cites a flagged source (the verifier never runs then anyway).
    const doubted =
      t.state === 'needs_human' && t.verification?.keep === false && t.severity !== 'Critical' && t.grounding === 'supported' && !t.citations.some((c) => opts.taintedFacts?.has(c.factId));
    // Security: "no security impact" is one model's first line, and persuasive design text can steer it without tripping
    // the injection checks. A threat that would block, that every run raised and the verifier kept, has two independent
    // judgements that it is real here: one line does not override them (it stays gating).
    const corroborated =
      t.samples > 0 && t.votes >= t.samples && t.verification?.keep === true && severityRank(t.severity) >= severityRank(opts.blockAtOrAbove ?? 'High');
    const want: Threat['advisory'] =
      // Security: under a suspected injection nothing is relaxed, whatever raised it (the verifier does not run then).
      open && t.foundBy === 'single_run' && t.origin !== 'baseline' && !opts.injectionSuspected
        ? { reason: SINGLE_RUN_ADVISORY_REASON, kind: 'single_run' }
        : t.state === 'accepted' && t.foundBy === 'lens' && t.origin !== 'baseline' && !opts.injectionSuspected
        ? { reason: LENS_ADVISORY_REASON, kind: 'lens' }
        : open && t.origin === 'baseline' && quorum && t.verification?.keep !== true
        ? { reason: RULE_ADVISORY_REASON, kind: 'rules' }
        : (open || doubted) && t.origin !== 'baseline' && noSurface
          ? { reason: NO_SURFACE_REASON }
          : ((open && !corroborated) || doubted) && t.origin !== 'baseline' && relax
            ? { reason: reason.slice(0, 400) }
            : undefined;
    if (want && (t.advisory?.kind !== want.kind || !t.advisory)) {
      const u = { ...t, advisory: want };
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
