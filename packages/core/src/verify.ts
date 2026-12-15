import { severityRank, type Result, type Severity, type Threat } from '@threatline/shared';
import { FittedVerifySchema, MAX_LENS_SHOWN, verifyPrompt } from '@threatline/prompts';
import { appError, err, ok } from '@threatline/shared';
import { callStage, type PipelineDeps, type Usage } from './pipeline.js';
import { severityOf } from './threats/severity.js';

export interface Verdict4 {
  threatId: string;
  keep: boolean;
  reason: string;
  /** The threat (by id) this one repeats, when the verifier says so. */
  duplicateOf?: string;
  /** The severity the verifier says a kept threat deserves; only ever used to lower it (`calibrate`). */
  severity?: Severity;
}

const SEVERITY_BY_RANK: readonly Severity[] = ['Low', 'Medium', 'High', 'Critical'];

/**
 * Severity calibration (docs/REAL_EVAL.md): the verifier's severity for a threat it kept may LOWER the threat's
 * severity, by one level at most, and never raise it. An independent marking of 546 real-world threats found 54% rated
 * too high and none too low. A drop that would take the threat below the site's blocking level (so it stops gating
 * Done or merge) is allowed only when a majority of the expected runs answered and nothing suspected injection
 * (`quorum`, or `rules`: every run answered), the guard keyword-only threats use (core/impact.ts); otherwise the threat
 * stays at the blocking level. Fix 18 (docs/REAL_EVAL.md): this guard used to need every run, and of the marked threats
 * it kept at High in a review with one failed run, 9 of 10 were marked too high (none too low); the verifier read the
 * same quotes either way. Nothing resting on a flagged source is lowered. Likelihood and impact are lowered with it, so
 * a champion's later edit (which recomputes severity from them) does not silently undo it, and can raise it back.
 * Pure; idempotent (it starts from `calibration.from`).
 */
export function calibrate(t: Threat, proposed: Severity | undefined, opts: { rules: boolean; quorum?: boolean; blockAtOrAbove: Severity; tainted: boolean }): Threat {
  const { calibration: before, ...plain } = t;
  const base: Threat = before ? { ...plain, severity: before.from, likelihood: before.likelihood, impact: before.impact } : t;
  if (!proposed || opts.tainted || severityRank(proposed) >= severityRank(base.severity)) return base;
  let target = Math.max(severityRank(proposed), severityRank(base.severity) - 1);
  const block = severityRank(opts.blockAtOrAbove);
  if (severityRank(base.severity) >= block && target < block && !(opts.rules || opts.quorum === true)) target = block;
  if (target >= severityRank(base.severity)) return base;
  let { likelihood, impact } = base;
  while (severityRank(severityOf(likelihood, impact)) > target && (impact > 1 || likelihood > 1)) {
    if (impact > 1) impact--;
    else likelihood--;
  }
  return {
    ...base,
    likelihood,
    impact,
    severity: SEVERITY_BY_RANK[target]!,
    calibration: { from: base.severity, likelihood: base.likelihood, impact: base.impact, reason: (t.verification?.reason ?? '').slice(0, 300) },
  };
}

/**
 * A candidate still waiting for the verifier: a gap-check threat, a threat only one run raised or an attacker-lens read's, hidden (dismissed,
 * `unconfirmed`) and never verified.
 */
export const isGapCandidate = (t: Threat): boolean => (t.foundBy === 'gap_check' || t.foundBy === 'single_run' || t.foundBy === 'lens') && t.state === 'dismissed' && t.dismissReason === 'unconfirmed' && !t.verification;

/**
 * A rule-based threat no AI threat covers, checked only when the AI runs were complete and clean (`rules`): every
 * expected run answered, nothing suspected injection. Rules are the floor for a failed or poisoned review; when three
 * independent runs read the design and none raised it, the verifier decides whether the design creates it at all.
 */
export const isRuleCandidate = (t: Threat, rules: boolean): boolean => rules && t.origin === 'baseline' && t.state === 'accepted' && !t.verification;

/**
 * The threats the verifier sees: accepted AI threats, uncovered rule-based ones (only with `rules`), then gap-check
 * candidates (listed last, so a candidate that repeats a threat points back at it). Needs-human ones already wait.
 */
const verifiable = (t: Threat, rules = false) => (t.origin === 'agent' && t.state === 'accepted') || isRuleCandidate(t, rules) || isGapCandidate(t);
const candidatesLast = (a: Threat, b: Threat) => Number(isGapCandidate(a)) - Number(isGapCandidate(b));

/**
 * Threatline Engine stage 4: one call on a stronger model checks each accepted AI threat against the quotes it rests on.
 * Its answer is only a request; applyVerification decides what it does. Every id must get a verdict, or nothing changes.
 */
export async function engineVerify(deps: Pick<PipelineDeps, 'llm' | 'policy'>, threats: readonly Threat[], usage: Usage, nonce: string, opts: { rules?: boolean } = {}): Promise<Result<Verdict4[]>> {
  const rules = opts.rules === true;
  const items = threats.filter((t) => verifiable(t, rules)).sort(candidatesLast).slice(0, 80);
  if (items.length === 0) return ok([]);
  const ids = items.map((_, n) => `T${n + 1}`);
  const p = verifyPrompt(
    items.map((t, n) => ({ id: ids[n]!, stride: t.stride, severity: t.severity, title: t.title, scenario: t.scenario, component: t.component, quotes: t.citations.map((c) => c.quote), ...(isGapCandidate(t) ? { added: true } : {}), ...(t.origin === 'baseline' ? { rule: true } : {}) })),
    nonce,
  );
  const req = { ...p, purpose: 'verify' as const, tier: 'deep' as const, maxOutputTokens: 6000 };
  let r = await callStage(deps, usage, req, FittedVerifySchema, null);
  if (!r.ok) return r;
  let byId = new Map(r.value.verdicts.map((v) => [v.id, v]));
  const incomplete = () => byId.size !== ids.length || ids.some((id) => !byId.has(id)) || [...byId.keys()].some((id) => !ids.includes(id));
  if (incomplete()) {
    // A long list sometimes comes back short or with an unknown id: one repair names exactly what is missing.
    const missing = ids.filter((id) => !byId.has(id));
    const extra = [...byId.keys()].filter((id) => !ids.includes(id));
    const note = `Your previous answer did not give exactly one verdict per threat.${missing.length ? ` Missing: ${missing.join(', ')}.` : ''}${extra.length ? ` Not in the list: ${extra.slice(0, 10).join(', ')}.` : ''} Return the full JSON again with exactly one verdict for each of ${ids.join(', ')}.`;
    r = await callStage(deps, usage, { ...req, user: `${p.user}\n\n${note}` }, FittedVerifySchema, null);
    if (!r.ok) return r;
    byId = new Map(r.value.verdicts.map((v) => [v.id, v]));
    if (incomplete()) return err(appError('schema', 'verifier must give one verdict per threat'));
  }
  // The verifier refers to threats by its own ids ("repeats T1"): people see the threat's title instead.
  const named = (reason: string) => reason.replace(/\bT(\d{1,3})\b/g, (m, d: string) => {
    const t = items[Number(d) - 1];
    return t ? `“${t.title}”` : m;
  });
  return ok(
    items.map((t, n) => {
      const v = byId.get(ids[n]!)!;
      const dup = v.duplicateOf ? items[Number(v.duplicateOf.slice(1)) - 1] : undefined;
      return { threatId: t.id, keep: v.keep, reason: named(v.reason), ...(dup && dup.id !== t.id ? { duplicateOf: dup.id } : {}), ...(v.keep && v.severity ? { severity: v.severity } : {}) };
    }),
  );
}

/** Why a kept attacker-lens threat is not listed. */
export const LENS_CAP_NOTE = `Kept, but only the ${MAX_LENS_SHOWN} most severe attacker-lens threats are listed.`;
/** Why no kept attacker-lens threat is listed on a change the security surface check found touches no security surface. */
export const LENS_NO_SURFACE_NOTE = 'Kept, but not listed: two independent checks found no security surface in this change.';

/**
 * The attacker-lens candidates this verification may list: those kept on clean sources, at most `limit` of them
 * (MAX_LENS_SHOWN, or none on a change with no security surface), most severe first, in list order among equals; lens
 * threats already listed by an earlier verification count.
 */
function lensWithinCap(threats: readonly Threat[], byId: ReadonlyMap<string, Verdict4>, tainted: ReadonlySet<string> | undefined, limit: number): Set<string> {
  const listed = threats.filter((t) => t.foundBy === 'lens' && (t.state === 'accepted' || t.state === 'needs_human')).length;
  const kept = threats
    .map((t, n) => ({ t, n }))
    .filter(({ t }) => isGapCandidate(t) && t.foundBy === 'lens' && byId.get(t.id)?.keep === true && !t.citations.some((c) => tainted?.has(c.factId)))
    .sort((a, b) => severityRank(b.t.severity) - severityRank(a.t.severity) || a.n - b.n);
  return new Set(kept.slice(0, Math.max(0, limit - listed)).map(({ t }) => t.id));
}

/**
 * Deterministic: what the verifier's verdicts do. Kept threats are marked verified. A rejected AI threat below the site's
 * blocking threshold is dismissed (reason recorded); one at or above it goes to a security champion instead, so the
 * verifier (which reads untrusted quotes) can never remove an AI finding that gates Done or merge. With `rules` (the
 * runs were complete and clean), a rejected rule-based threat no run raised is dismissed at any severity.
 * A below-threshold threat the verifier calls a duplicate of a kept, at-least-as-severe threat stands back under it
 * (state `covered`); a blocking one still goes to a champion.
 * A threat covered by a threat that is no longer accepted is active again. Under suspected injection, or for
 * a threat that cites a flagged source, nothing is demoted: attacker text must not steer what is dropped.
 */
export function applyVerification(
  threats: readonly Threat[],
  verdicts: readonly Verdict4[],
  opts: {
    injectionSuspected: boolean;
    taintedFacts?: ReadonlySet<string>;
    blockAtOrAbove?: Severity;
    rules?: boolean;
    /** A majority of the expected runs answered (core/impact.ts): enough for calibration to lower a threat below the blocking level. */
    quorum?: boolean;
    /** The security surface check's judgement (core/surface.ts): on "none", no attacker-lens threat is listed. */
    surface?: { surface: 'none' | 'security' } | null;
  },
): { threats: Threat[]; changed: Threat[] } {
  if (opts.injectionSuspected) return { threats: [...threats], changed: [] };
  const rules = opts.rules === true;
  const byId = new Map(verdicts.map((v) => [v.threatId, v]));
  const changed = new Map<string, Threat>();
  // Two independent reads found no security surface: the attacker-lens threats (listed for information only) would be
  // noise by construction, so none is listed. On the harmless 2026 designs they were 3.6–3.9 per such design; no design
  // of a security set has been judged to touch no security surface (docs/REAL_EVAL.md, fix 17).
  const noSurface = opts.surface?.surface === 'none';
  const lensKept = lensWithinCap(threats, byId, opts.taintedFacts, noSurface ? 0 : MAX_LENS_SHOWN);
  const next = threats.map((t) => {
    const v = byId.get(t.id);
    if (!v || !verifiable(t, rules)) return t;
    const verification = { keep: v.keep, reason: v.reason.slice(0, 300) };
    let u: Threat;
    const cover = v.duplicateOf ? threats.find((x) => x.id === v.duplicateOf) : undefined;
    // A gap-check candidate becomes active only when kept and resting on clean sources; otherwise it stays hidden, now
    // with the verifier's reason. Activating one only ever adds to what gates Done.
    if (isGapCandidate(t)) {
      const { dismissReason: _r, ...rest } = t;
      const active = v.keep && !t.citations.some((c) => opts.taintedFacts?.has(c.factId));
      // Attacker-lens threats past the cap stay hidden, with the verifier's reason and why they are not listed.
      if (active && t.foundBy === 'lens' && !lensKept.has(t.id))
        u = { ...t, verification: { keep: true, reason: `${noSurface ? LENS_NO_SURFACE_NOTE : LENS_CAP_NOTE} ${verification.reason}`.slice(0, 300) } };
      else u = active ? { ...rest, state: 'accepted', verification } : { ...t, verification };
    } else if (v.keep) u = { ...t, verification };
    else if (t.citations.some((c) => opts.taintedFacts?.has(c.factId))) u = { ...t, verification };
    // A rule-based threat no clean, complete set of runs raised, and the verifier says the design does not create: it
    // stands back under the threat it repeats when that one is kept and in force, or is dismissed with the verifier's
    // reason (shown with the discarded threats; a champion can bring it back). This is what stops a keyword in on-screen
    // text or a test from blocking a change on its own.
    else if (isRuleCandidate(t, rules)) {
      u =
        cover && cover.id !== t.id && byId.get(cover.id)?.keep === true && cover.state === 'accepted'
          ? { ...t, state: 'covered', coveredBy: cover.id, verification }
          : { ...t, state: 'dismissed', dismissReason: 'false_positive', verification };
    }
    // Security: the verifier reads untrusted quotes, so it may never remove anything that would gate Done or merge,
    // not even by calling it a duplicate (fixing the cover might not fix it). A champion decides, seeing the reason.
    // The champion inbox groups it with the threat it repeats (`duplicateOf`), so both can be decided together.
    else if (severityRank(t.severity) >= severityRank(opts.blockAtOrAbove ?? 'High'))
      u = { ...t, state: 'needs_human', verification: { ...verification, ...(cover && cover.id !== t.id ? { duplicateOf: cover.id } : {}) } };
    // A below-threshold duplicate stands back under the threat it repeats, when that one was kept, is in force, is at
    // least as severe and rests on clean sources.
    else if (cover && byId.get(cover.id)?.keep === true && cover.state === 'accepted' && severityRank(cover.severity) >= severityRank(t.severity) && !cover.citations.some((c) => opts.taintedFacts?.has(c.factId)))
      u = { ...t, state: 'covered', coveredBy: cover.id, verification };
    else u = { ...t, state: 'dismissed', dismissReason: 'false_positive', verification };
    // A threat the verifier kept and that is in force may have its severity lowered (never raised).
    if (v.keep && u.state === 'accepted') {
      const tainted = u.citations.some((c) => opts.taintedFacts?.has(c.factId));
      u = calibrate(u, v.severity, { rules, quorum: opts.quorum === true, blockAtOrAbove: opts.blockAtOrAbove ?? 'High', tainted });
    }
    changed.set(u.id, u);
    return u;
  });
  // A threat sent to a person (needs_human) is still in force: it gates Done and stays visible, so what it covers stays
  // covered. Only a dismissed or covered cover brings the covered threat back.
  const active = new Set(next.filter((t) => t.state === 'accepted' || t.state === 'needs_human').map((t) => t.id));
  const out = next.map((t) => {
    if (t.state !== 'covered' || (t.coveredBy && active.has(t.coveredBy))) return t;
    const { coveredBy: _c, ...rest } = t;
    const back: Threat = { ...rest, state: 'accepted' };
    changed.set(back.id, back);
    return back;
  });
  return { threats: out, changed: [...changed.values()] };
}
