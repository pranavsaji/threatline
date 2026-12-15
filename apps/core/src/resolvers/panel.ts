import { pendingBreakGlass, type PendingBreakGlass } from '../services/acceptance-service.js';
import { verificationPending } from '../services/engine.js';
import { z } from 'zod';
import { ACCEPTANCE_EVENTS, rebuildAcceptances, reviewSignals, riskScore, threatDiff, whatIfScore, type DiscardedThreat, type Role } from '@threatline/core';
import { cweById, getAsvs, type ControlRef } from '@threatline/frameworks';
import { requirementControls, threatModelMarkdown, threatModelSarif, type HouseRuleResult } from '@threatline/core';
import { PROMPT_VERSION } from '@threatline/prompts';
import { verdictWords } from '@threatline/shared/verdict-words';
import { readHouseRuleResults } from '../services/house-rules.js';
import { DataClassSchema, ExposureSchema, severityRank, type SitePolicy, type Acceptance, type DataClass, type Exposure, type Severity, type ContextFact, type Requirement, type Review, type Threat, type Verdict } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';
import { isEpic, type JiraIssue } from '../adapters/jira.js';
import { log } from '../adapters/log.js';
import { RERUN_LABEL } from '../triggers/on-issue-change.js';
import { checkRerunLimit } from '../services/rate-limit.js';
import { rolesOf } from '../services/roles.js';
import { readVerdict, refreshVerdict, scopeRefusal, verdictKey, type StoredVerdict } from '../services/verdict-service.js';
import { newScopeCache, scopeForViewer, type ScopeCache } from '../services/viewer-scope.js';
import { PAGE_KEY } from '../services/confluence-page.js';
import { reopenedBy, type ReopenedBy } from '../services/incident-reopen.js';
import { buildDiagram, type DiagramDto } from '../services/diagram-service.js';
import type { ApiError } from './errors.js';
import { isLicensed, licenseRefusal } from '../services/license.js';
import type { DeliveryLinks, LinkedDeployment, LinkedPullRequest, LinkedVulnerability, VulnerabilitySeverity } from '../adapters/graph-delivery.js';
import { engineStage, scopeFirstLook, storedFirstLook, type FirstLookDto } from '../services/first-look.js';
import { readFixChecks } from '../services/fix-check-store.js';
import { scopeVerdict } from '../services/verdict-scope.js';
import { fixBrief, fixBriefMarkdown, fixHold, type FixHold } from '@threatline/core';
import type { FixCheckRecord } from '@threatline/shared';
import { DEMO_LABEL } from '../seeder/content/demo.js';

export const PAGE_SIZE = 50;
const HISTORY_REVISIONS = 5;

/** Who is asking and about which work item: both come from the Forge invocation context, never the payload. */
export interface Viewer {
  accountId: string;
  issueId: string;
}

export interface FactDto {
  id: string;
  sourceType: ContextFact['sourceType'];
  title: string;
  url: string;
  trust: ContextFact['trustLevel'];
  injectionSuspected: boolean;
  injectionReasons: ContextFact['injectionReasons'];
  origin: ContextFact['origin'];
}

export interface PanelDto {
  issueId: string;
  issueKey: string;
  verdict: (Verdict & { panelUrl?: string }) | null;
  review: Review | null;
  threats: Threat[];
  threatsCursor: number | null;
  threatsTotal: number;
  hiddenThreats: number;
  /** Rule-based threats a more specific AI threat covers: not listed on their own, named on the covering threat. */
  covered: Array<{ title: string; coveredBy: string }>;
  /** Listed only when the viewer can see every source of the review (discarded entries do not record their sources). */
  discarded: DiscardedThreat[];
  hiddenDiscarded: number;
  facts: FactDto[];
  requirements: Requirement[];
  /** Per shown requirement, the compliance controls its ASVS ids map to (indicative, not an audit opinion). */
  requirementControls?: Record<string, ControlRef[]>;
  hiddenRequirements: number;
  /** Risk acceptances for the requirements this viewer can see (RL-1). */
  acceptances: Acceptance[];
  /** Two-person break-glass requests waiting for a second person (docs/ROLES.md); a champion or another admin confirms. */
  breakGlassPending?: PendingBreakGlass[];
  /** The caller, so the panel can hide Approve on their own request (the server refuses it anyway). */
  viewerAccountId: string;
  /**
   * The site needs a second champion to confirm a champion's own verification (docs/VERIFICATION.md), so the panel
   * offers Confirm verified to the verifier's fellow champions only (the server refuses the verifier anyway).
   */
  requireSecondChampion?: true;
  /** What the accept-risk form needs to cap expiry and preview the approver (RL-2). */
  acceptancePolicy: { maxExpiryDays: { Critical: number; default: number }; techLeadMaxSeverity: Severity; championGroup: string; techLeadGroup: string };
  /** `reopenedBy`: an incident caused this revision (docs/INCIDENTS.md); its key is null for a viewer who cannot open it. */
  history: Array<{ revision: number; createdAt: string; riskScore: number; status: Review['status']; added: number; removed: number; reopenedBy?: ReopenedBy }>;
  samples: { received: number; expected: number };
  roles: Role[];
  /** The published Confluence threat-model page, if any (RQ-5). */
  threatModelPage: { url: string } | null;
  /** The data-flow diagram of the latest review, scoped to this viewer (absent before the first review). */
  diagram?: DiagramDto;
  /**
   * False when Threatline does not review this work item (its project is not turned on, or its work type is not
   * reviewed): the panel then offers no review. A work item reviewed before it was moved or re-typed keeps its review.
   */
  inScope?: boolean;
  /** Threatline Engine's verifier has still to run on this ready review: the panel keeps polling. */
  verifying?: boolean;
  /** Why it is out of scope, worded for the viewer (only when `inScope` is false). */
  scopeMessage?: string;
  /** The site's review mode, so the panel can say how long a review takes (Threatline Engine takes a few minutes). */
  reviewMode?: SitePolicy['reviewMode'];
  /** Paid via Atlassian: the site's license is inactive, so no new reviews start (docs/LICENSING.md). */
  licenseInactive?: true;
  /**
   * While the review runs: Threatline's rule-based threats from the gather, before any model call (docs/ENGINE.md).
   * Display only; absent once the review settles, and on reviews gathered before the first look existed.
   */
  firstLook?: FirstLookDto;
  /**
   * The site's house rules as this review checked them (docs/HOUSE_RULES.md): met, not met, not applicable or unclear,
   * with the design's words and a question for the author when unclear. Information only, never gating. For a viewer
   * who cannot open every source the review read, only each rule and its status (`detailsHidden`): the reasons and
   * questions were written by a model that read them all.
   */
  houseRules?: { results: HouseRuleResult[]; detailsHidden?: true };
  /**
   * The work item is part of Threatline's demo data (labelled `threatline-demo`): while its own review runs, the panel
   * offers a recorded, labelled finished review of the demo refund story, so a first-time viewer sees the end result
   * without waiting. Display only; it never reaches the gate, and the panel drops it once this item's review settles.
   */
  demoSample?: true;
  /** The latest fix check of a change for this work item (docs/FIX_CHECK.md), with findings for the shown requirements. */
  /** The work item's fix checks, one per repository, newest first (only those that concern a shown requirement). */
  fixChecks?: FixCheckDto[];
  /** The work item is an epic: the panel offers the threat model across its children (panel.epic, docs/EPIC.md). */
  isEpic?: true;
}

/**
 * A fix check as the panel shows it: no CI token id; `holds` says which shown requirements it holds, and why;
 * `fixBriefs` is the Markdown fix brief for each shown requirement the check holds as not (or partly) fixed.
 */
export type FixCheckDto = Omit<FixCheckRecord, 'by'> & { holds: Record<string, FixHold>; fixBriefs: Record<string, string> };

export function fixCheckDto(record: FixCheckRecord, shown: readonly Requirement[], now: Date): FixCheckDto {
  const ids = new Set(shown.map((r) => r.id));
  const { by: _by, ...rest } = record;
  const holds: Record<string, FixHold> = {};
  const fixBriefs: Record<string, string> = {};
  for (const r of shown) {
    const h = fixHold(record, r, now);
    if (h) holds[r.id] = h;
    const b = fixBrief(record, r, now);
    if (b) fixBriefs[r.id] = fixBriefMarkdown(b);
  }
  return {
    ...rest,
    findings: record.findings.filter((f) => ids.has(f.requirementId)),
    confirmations: record.confirmations.filter((c) => ids.has(c.requirementId)),
    ...(record.briefs ? { briefs: record.briefs.filter((b) => ids.has(b.requirementId)) } : {}),
    ...(record.covered ? { covered: record.covered.filter((id) => ids.has(id)) } : {}),
    holds,
    fixBriefs,
  };
}

/**
 * The fix check that speaks for one requirement: the one holding it (for a champion first), else the newest that judged
 * or confirmed it, else the newest still running.
 */
export function fixCheckFor(list: readonly FixCheckDto[] | undefined, requirementId: string): FixCheckDto | undefined {
  const all = list ?? [];
  return (
    all.find((f) => f.holds[requirementId]?.kind === 'unconfirmed') ??
    all.find((f) => f.holds[requirementId]) ??
    all.find((f) => f.findings.some((x) => x.requirementId === requirementId) || f.confirmations.some((c) => c.requirementId === requirementId)) ??
    all.find((f) => f.status === 'pending')
  );
}

type Denied = { error: 'not_found' | 'unavailable' | 'rate_limited'; message?: string };
type Refused = { error: 'validation' | 'conflict'; message: string };

const bySeverity = (a: Threat, b: Threat) => severityRank(b.severity) - severityRank(a.severity) || b.votes - a.votes || a.title.localeCompare(b.title);

const toFactDto = (f: ContextFact): FactDto => ({
  id: f.id,
  sourceType: f.sourceType,
  title: f.title,
  url: f.url,
  trust: f.trustLevel,
  injectionSuspected: f.injectionSuspected,
  injectionReasons: f.injectionReasons,
  origin: f.origin,
});

/** The work item exists and the viewer may browse (or edit) it. Every resolver starts here. */
export async function authorise(deps: CoreDeps, v: Viewer, need: 'browse' | 'edit'): Promise<{ issueKey: string; issue: JiraIssue } | Denied> {
  if (!v.accountId || !/^\d{1,18}$/.test(v.issueId)) return { error: 'not_found' };
  const issue = await deps.jira.issue(v.issueId);
  if (!issue.ok) return { error: issue.error.code === 'not_found' || issue.error.code === 'forbidden' ? 'not_found' : 'unavailable' };
  const allowed = need === 'browse' ? await deps.jira.canBrowse(v.accountId, v.issueId) : await deps.jira.canEdit(v.accountId, v.issueId);
  if (!allowed.ok) return { error: 'unavailable' };
  return allowed.value ? { issueKey: issue.value.key, issue: issue.value } : { error: 'not_found' };
}

/**
 * The threats the panel lists, in its order (most severe first). A covered rule-based threat is named on the threat
 * covering it, not listed. Every T-n ref (get-review, explain-threat, the panel) numbers this list: T-1 is its first.
 */
export const listedThreats = (sorted: readonly Threat[]): Threat[] => sorted.filter((t) => t.state !== 'covered');
export const threatRef = (index: number): string => `T-${index + 1}`;
/** A threat by id (any the viewer may see) or by T-n ref (into listedThreats). */
export function findThreat(sorted: readonly Threat[], idOrRef: string): Threat | undefined {
  const ref = /^T-(\d+)$/i.exec(idOrRef);
  if (ref) return listedThreats(sorted)[Number(ref[1]) - 1];
  return sorted.find((t) => t.id === idOrRef.toLowerCase());
}

/** Threats and facts the viewer may see, most severe first. */
export async function scopedReview(deps: CoreDeps, v: Viewer, reviewId: string, cache: ScopeCache = newScopeCache()) {
  const [facts, threats] = await Promise.all([deps.reviews.facts(reviewId), deps.reviews.threats(reviewId)]);
  if (!facts.ok || !threats.ok) return null;
  const scoped = await scopeForViewer(deps, v.accountId, v.issueId, facts.value, threats.value, cache);
  return { ...scoped, threats: [...scoped.threats].sort(bySeverity), allThreatIds: threats.value.map((t) => t.id) };
}

/**
 * Security: the risk score as this viewer may see it. The stored score counts every threat and data class, including
 * those from sources the viewer cannot open; when anything is hidden it is recomputed from what they can see (without
 * agent-run data classes, which carry no citations), exactly as panel.whatIf's `current`.
 */
export function viewerScore(stored: number, scoped: { threats: Threat[]; facts: ContextFact[]; hiddenFacts: number; hiddenThreats: number }): number {
  if (scoped.hiddenFacts === 0 && scoped.hiddenThreats === 0) return stored;
  return riskScore(scoped.threats, reviewSignals(scoped.facts, []));
}

/** The stored verdict carries the unscoped score (indexed for JQL): the panel's copy gets the viewer's score, or none. */
function viewerVerdict<V extends object>(verdict: V | null, score: number | undefined): V | null {
  if (!verdict || !('riskScore' in verdict)) return verdict;
  const { riskScore: _r, ...rest } = verdict as V & { riskScore: unknown };
  return (score === undefined ? rest : { ...rest, riskScore: score }) as V;
}

/**
 * The verdict this viewer is shown: the stored copy (computed once, which also stores it, when a reviewed item has no
 * KVS copy yet because it was reviewed before the mirror existed), with ancestors the viewer cannot browse anonymised.
 */
export async function shownVerdict(deps: CoreDeps, v: Viewer, review: Review | null, stored: StoredVerdict | undefined): Promise<StoredVerdict | null> {
  let verdict: StoredVerdict | null = stored ?? null;
  if (!verdict && review) {
    const fresh = await refreshVerdict(deps, v.issueId);
    if (fresh.ok) verdict = (await deps.state.get<StoredVerdict>(verdictKey(v.issueId)).catch(() => undefined)) ?? fresh.value;
  }
  return verdict ? scopeVerdict(deps, v.accountId, verdict) : null;
}

/**
 * The gate status the work item's context column shows (jira:issueContext): the verdict as this viewer sees it, with
 * its top reason only, and the review's status. No threats, history, requirements or diagram.
 */
export interface StatusDto {
  issueKey: string;
  verdict: Pick<Verdict, 'state' | 'blockingCount' | 'reasons' | 'overridden' | 'validUntil'> | null;
  review: Pick<Review, 'status' | 'failureReason'> | null;
  inScope?: boolean;
  scopeMessage?: string;
  licenseInactive?: true;
  /** While the review runs: how many rule-based risks its first look found (a count: no titles, no sources). */
  firstLook?: { risks: number };
}

/**
 * The same authorisation and verdict as panel.get at a fraction of its reads (no viewer scoping of threats, history or
 * requirements), because the context column loads it on every work item someone opens.
 */
export async function panelStatus(deps: CoreDeps, v: Viewer): Promise<StatusDto | Denied> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  const [latest, policy, stored, license] = await Promise.all([
    deps.reviews.latest(v.issueId),
    deps.config.site(),
    readVerdict(deps, v.issueId).then((r) => (r.ok ? r.value : undefined)),
    deps.license.state(),
  ]);
  if (!latest.ok || !policy.ok) return { error: 'unavailable' };
  const review = latest.value;
  // One extra read, and only while a review runs: the first look's count.
  const [verdict, firstLook] = await Promise.all([shownVerdict(deps, v, review, stored), review ? storedFirstLook(deps, review).catch(() => null) : null]);
  const outOfScope = scopeRefusal(auth.issue, policy.value);
  return {
    issueKey: auth.issueKey,
    verdict: verdict
      ? {
          state: verdict.state,
          blockingCount: verdict.blockingCount,
          reasons: verdict.reasons.slice(0, 1),
          ...(verdict.overridden ? { overridden: true } : {}),
          ...(verdict.validUntil ? { validUntil: verdict.validUntil } : {}),
        }
      : null,
    review: review ? { status: review.status, ...(review.failureReason ? { failureReason: review.failureReason } : {}) } : null,
    inScope: outOfScope === null,
    ...(outOfScope ? { scopeMessage: outOfScope } : {}),
    ...(isLicensed(license) ? {} : { licenseInactive: true as const }),
    ...(firstLook ? { firstLook: { risks: firstLook.length } } : {}),
  };
}

export async function panelGet(deps: CoreDeps, v: Viewer): Promise<PanelDto | Denied> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  const [latest, history, requirements, ledger, policy, stored] = await Promise.all([
    deps.reviews.latest(v.issueId),
    deps.reviews.history(v.issueId),
    deps.requirements.forIssue(v.issueId),
    deps.ledger.forIssues([...ACCEPTANCE_EVENTS, 'override.breakglass_requested', 'override.breakglass'], [v.issueId]),
    deps.config.site(),
    readVerdict(deps, v.issueId).then((r) => (r.ok ? r.value : undefined)),
  ]);
  const [page, license] = await Promise.all([deps.state.get<{ url?: unknown }>(PAGE_KEY(v.issueId)).catch(() => undefined), deps.license.state()]);
  if (!latest.ok || !history.ok || !requirements.ok || !ledger.ok || !policy.ok) return { error: 'unavailable' };
  const review = latest.value;
  const verdict = await shownVerdict(deps, v, review, stored);
  const roles = await rolesOf(deps, v.accountId, v.issueId, policy.value);

  const cache = newScopeCache();
  let threats: Threat[] = [];
  let facts: FactDto[] = [];
  let hiddenThreats = 0;
  let covered: PanelDto['covered'] = [];
  let discarded: DiscardedThreat[] = [];
  let hiddenDiscarded = 0;
  let score = review?.riskScore ?? 0;
  let sketchVisible = false;
  let firstLook: FirstLookDto | undefined;
  let houseRules: PanelDto['houseRules'];
  if (review) {
    const scoped = await scopedReview(deps, v, review.id, cache);
    if (!scoped) return { error: 'unavailable' };
    const first = await storedFirstLook(deps, review).catch(() => null);
    if (first) {
      const stage = await engineStage(deps, review).catch(() => undefined);
      firstLook = { ...scopeFirstLook(first, scoped.facts), ...(stage ? { stage } : {}) };
    }
    score = viewerScore(review.riskScore, scoped);
    threats = listedThreats(scoped.threats);
    covered = scoped.threats.flatMap((t) => (t.state === 'covered' && t.coveredBy ? [{ title: t.title, coveredBy: t.coveredBy }] : []));
    facts = scoped.facts.map(toFactDto);
    hiddenThreats = scoped.hiddenThreats;
    const d = await deps.reviews.discarded(review.id);
    const all = d.ok ? d.value : [];
    // Discarded entries carry no citations, so they are shown only to a viewer who can see every source.
    sketchVisible = scoped.hiddenFacts === 0;
    if (scoped.hiddenFacts === 0) discarded = all;
    else hiddenDiscarded = all.length;
    houseRules = await scopedHouseRules(deps, review.id, scoped);
  }

  // Added/removed per revision count only threats this viewer can see (each revision scoped with its own facts).
  const revisions = history.value.slice(-HISTORY_REVISIONS);
  const scopedRevisions = await Promise.all(revisions.map((r) => scopedReview(deps, v, r.id, cache)));
  if (scopedRevisions.some((x) => x === null)) return { error: 'unavailable' };
  const threatSets = scopedRevisions.map((x) => x!.threats);
  const causes = await reopenedBy(deps, v.accountId, revisions.map((r) => r.id));
  const hist = revisions.map((r, i) => {
    const cur = threatSets[i] ?? [];
    const prev = i > 0 ? (threatSets[i - 1] ?? []) : [];
    const d = threatDiff(prev, cur);
    const cause = causes[i];
    return { revision: r.revision, createdAt: r.createdAt, riskScore: viewerScore(r.riskScore, scopedRevisions[i]!), status: r.status, added: d.added.length, removed: d.removed.length, ...(cause ? { reopenedBy: cause } : {}) };
  });

  // Fail closed: a requirement is shown only when its threat is visible to this viewer in the latest review or in one
  // of the scoped history revisions; everything else (hidden sources, revisions too old to scope) is only counted.
  const visibleThreatIds = new Set([...threats.map((t) => t.id), ...threatSets.flat().map((t) => t.id)]);
  const latestIds = new Set(threats.map((t) => t.id));
  const shownRequirements = requirements.value.filter((r) => (r.status === 'Open' ? latestIds.has(r.threatId) : visibleThreatIds.has(r.threatId)));
  const existingThreatIds = new Set(scopedRevisions.flatMap((x) => x!.allThreatIds));
  const hiddenRequirements = requirements.value.filter((r) => existingThreatIds.has(r.threatId) && !visibleThreatIds.has(r.threatId)).length;
  // Only acceptances of requirements this viewer can see: the reason may describe a source they cannot open.
  const shownIds = new Set(shownRequirements.map((r) => r.id));
  const acceptances = rebuildAcceptances(ledger.value, deps.clock.now()).filter((a) => shownIds.has(a.requirementId));
  const pending = pendingBreakGlass(ledger.value, v.issueId, deps.clock.now());
  const p = policy.value;
  const diagram = review ? await buildDiagram(deps, review.id, { threats, requirements: requirements.value, sketchVisible }) : undefined;
  // Display only (the verdict reads it on its own): a fix check that cannot be read is left out here.
  const fix = await readFixChecks(deps, v.issueId);
  const fixChecks = fix.ok ? fix.value.map((r) => fixCheckDto(r, shownRequirements, deps.clock.now())) : [];
  const outOfScope = scopeRefusal(auth.issue, p);
  const verifying = review ? await verificationPending(deps, review).catch(() => false) : false;

  return {
    issueId: v.issueId,
    issueKey: auth.issueKey,
    verdict: viewerVerdict(verdict, review ? score : undefined),
    review: review ? { ...review, riskScore: score } : null,
    threats: threats.slice(0, PAGE_SIZE),
    threatsCursor: threats.length > PAGE_SIZE ? PAGE_SIZE : null,
    threatsTotal: threats.length,
    hiddenThreats,
    covered,
    discarded,
    hiddenDiscarded,
    facts,
    requirements: shownRequirements,
    requirementControls: Object.fromEntries(shownRequirements.map((r) => [r.id, requirementControls(r)])),
    hiddenRequirements,
    acceptances,
    ...(pending.length ? { breakGlassPending: pending } : {}),
    viewerAccountId: v.accountId,
    ...(p.requireSecondChampion === true ? { requireSecondChampion: true as const } : {}),
    acceptancePolicy: { maxExpiryDays: p.maxExpiryDays, techLeadMaxSeverity: p.techLeadMaxSeverity, championGroup: p.championGroup, techLeadGroup: p.techLeadGroup },
    history: hist,
    samples: { received: review?.samplesReceived ?? 0, expected: review?.samplesExpected ?? 0 },
    roles,
    threatModelPage: page && typeof page.url === 'string' ? { url: page.url } : null,
    ...(diagram ? { diagram } : {}),
    inScope: outOfScope === null,
    ...(outOfScope ? { scopeMessage: outOfScope } : {}),
    reviewMode: p.reviewMode,
    ...(verifying ? { verifying: true } : {}),
    ...(isLicensed(license) ? {} : { licenseInactive: true as const }),
    ...(firstLook ? { firstLook } : {}),
    ...(houseRules ? { houseRules } : {}),
    ...((auth.issue.labels ?? []).includes(DEMO_LABEL) ? { demoSample: true as const } : {}),
    ...(fixChecks.length > 0 ? { fixChecks } : {}),
    ...(isEpic(auth.issue) ? { isEpic: true as const } : {}),
  };
}

/**
 * A review's house-rules results as this viewer may see them (docs/HOUSE_RULES.md): all of it when they can open every
 * source the review read; otherwise only each rule and its status, since the reasons and questions were written by a
 * model that read them all. Undefined when the review checked none.
 */
async function scopedHouseRules(deps: CoreDeps, reviewId: string, scoped: { facts: ContextFact[]; hiddenFacts: number }): Promise<PanelDto['houseRules']> {
  const rules = await readHouseRuleResults(deps, reviewId).catch(() => null);
  if (!rules) return undefined;
  if (scoped.hiddenFacts > 0) return { results: rules.map((x) => ({ ruleId: x.ruleId, rule: x.rule, status: x.status, reason: '' })), detailsHidden: true };
  const visible = new Set(scoped.facts.map((f) => f.id));
  return { results: rules.map((x) => (x.factId && !visible.has(x.factId) ? { ruleId: x.ruleId, rule: x.rule, status: x.status, reason: x.reason } : x)) };
}

/**
 * `panel.export` (docs/EXPORT.md): the latest review's threat model as Markdown and SARIF 2.1.0, built from exactly what
 * this viewer may see (the panel's own scoping): threats citing a source they cannot open are left out and counted.
 */
export async function panelExport(deps: CoreDeps, v: Viewer): Promise<{ name: string; markdown: string; sarif: string; hiddenThreats: number } | Denied> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  const [latest, stored] = await Promise.all([deps.reviews.latest(v.issueId), readVerdict(deps, v.issueId).then((r) => (r.ok ? r.value : undefined))]);
  if (!latest.ok) return { error: 'unavailable' };
  const review = latest.value;
  if (!review) return { error: 'not_found' };
  const scoped = await scopedReview(deps, v, review.id);
  if (!scoped) return { error: 'unavailable' };
  const houseRules = await scopedHouseRules(deps, review.id, scoped);
  const verdict = await shownVerdict(deps, v, review, stored);
  const input = {
    issueKey: auth.issueKey,
    revision: review.revision,
    reviewedAt: review.updatedAt,
    riskScore: viewerScore(review.riskScore, scoped),
    ...(verdict ? { verdict: verdictWords(verdict).label } : {}),
    threats: listedThreats(scoped.threats),
    facts: scoped.facts.map((f) => ({ id: f.id, title: f.title, url: f.url })),
    houseRules: houseRules && !houseRules.detailsHidden ? houseRules.results : null,
    toolVersion: PROMPT_VERSION,
  };
  return { name: `threatline-${auth.issueKey}-r${review.revision}`, markdown: threatModelMarkdown(input), sarif: JSON.stringify(threatModelSarif(input), null, 2), hiddenThreats: scoped.hiddenThreats };
}

export async function panelThreats(deps: CoreDeps, v: Viewer, p: { cursor?: unknown }): Promise<{ threats: Threat[]; cursor: number | null } | Denied> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  const latest = await deps.reviews.latest(v.issueId);
  if (!latest.ok) return { error: 'unavailable' };
  if (!latest.value) return { threats: [], cursor: null };
  const scoped = await scopedReview(deps, v, latest.value.id);
  if (!scoped) return { error: 'unavailable' };
  const from = Number.isInteger(p.cursor) && (p.cursor as number) >= 0 ? (p.cursor as number) : 0;
  const listed = listedThreats(scoped.threats);
  const page = listed.slice(from, from + PAGE_SIZE);
  return { threats: page, cursor: from + PAGE_SIZE < listed.length ? from + PAGE_SIZE : null };
}

export const STILL_RUNNING_MESSAGE = 'A review of this work item is still running. Wait for it to finish (the panel updates by itself), then re-run it if you need to.';

/**
 * Queues the gather; in Rovo agent mode it also (re-)adds the threatline-review label, which starts the Automation
 * re-run rule. Threatline Engine and rule-based reviews need no rule, so they leave the work item's labels alone.
 * Refused, before any re-run is counted: a work item Threatline does not review (unless it was reviewed before it was
 * moved or re-typed, whose review still applies at the gate), and one whose latest review is still running (awaiting
 * its runs and younger than the agent timeout, after which the sweeper settles it).
 */
export async function panelRerun(deps: CoreDeps, v: Viewer): Promise<{ ok: true } | Denied | Refused> {
  const auth = await authorise(deps, v, 'edit');
  if ('error' in auth) return auth;
  // Paid via Atlassian: an inactive license starts no new reviews (docs/LICENSING.md); nothing is counted or labelled.
  if (!isLicensed(await deps.license.state())) return { error: 'validation', message: licenseRefusal('panel.rerun', { issueId: v.issueId }) };
  const [policy, latest] = await Promise.all([deps.config.site(), deps.reviews.latest(v.issueId)]);
  if (!latest.ok) return { error: 'unavailable' };
  if (policy.ok) {
    const outOfScope = scopeRefusal(auth.issue, policy.value);
    if (outOfScope && !latest.value) return { error: 'validation', message: outOfScope };
    const l = latest.value;
    const timeoutMs = policy.value.agentTimeoutMinutes * 60_000;
    // Only while something is actually running: Engine runs, or a Rovo run that has already reported. A Rovo review no
    // run has answered may mean the Automation rule never fired, and re-running (which re-adds the label) is the fix.
    const running = l && l.status === 'awaiting_agent' && (policy.value.reviewMode === 'engine' || l.samplesReceived > 0);
    // Counted from when the review started, like the sweeper's deadline (not from its last run).
    if (running && deps.clock.now().getTime() - Date.parse(l.createdAt) < timeoutMs) return { error: 'conflict', message: STILL_RUNNING_MESSAGE };
  }
  const limit = await checkRerunLimit(deps, v.accountId);
  if (!limit.ok) return { error: limit.error.code === 'budget' ? 'rate_limited' : 'unavailable' };
  // Unknown mode (policy unreadable): label as before, so an Automation rule that may exist still fires.
  const needsRule = !policy.ok || (policy.value.reviewMode !== 'engine' && policy.value.reviewMode !== 'rules_only');
  if (needsRule) await relabel(deps, v.issueId, auth.issue.labels);
  // The issue trigger ignores the app's own edits, so the gather is queued here as well.
  const pushed = await deps.queue.push([{ kind: 'gather', issueId: v.issueId, reason: 'rerun', actorAccountId: v.accountId }]);
  return pushed.ok ? { ok: true } : { error: 'unavailable', message: 'Threatline could not queue the review. Try again in a minute.' };
}

async function relabel(deps: CoreDeps, issueId: string, labels: readonly string[]): Promise<void> {
  // Automation's "Labels changed" trigger only fires on a change, so a label left over from the last re-run is removed first.
  if (labels.includes(RERUN_LABEL)) {
    const removed = await deps.jira.removeLabel(issueId, RERUN_LABEL);
    if (!removed.ok) log('panel.rerun.label_failed', { issueId, code: removed.error.code });
  }
  const label = await deps.jira.addLabel(issueId, RERUN_LABEL);
  if (!label.ok) log('panel.rerun.label_failed', { issueId, code: label.error.code });
}

export interface ThreatExplanation {
  story: string;
  fixes: string[];
  refs: Array<{ framework: string; id: string; title: string; url: string }>;
}

/** "Explain like I'm new": built from the threat's own text and the bundled framework data, no model call. */
export async function threatExplain(deps: CoreDeps, v: Viewer, p: { reviewId?: unknown; threatId?: unknown }): Promise<ThreatExplanation | Denied> {
  if (typeof p.reviewId !== 'string' || typeof p.threatId !== 'string') return { error: 'not_found' };
  const review = await deps.reviews.get(p.reviewId);
  if (!review.ok) return { error: 'unavailable' };
  if (!review.value || review.value.issueId !== v.issueId) return { error: 'not_found' };
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  const scoped = await scopedReview(deps, v, review.value.id);
  const t = scoped?.threats.find((x) => x.id === p.threatId);
  if (!t) return { error: 'not_found' };

  const refs: ThreatExplanation['refs'] = [];
  const fixes: string[] = [];
  for (const m of t.mappings) {
    if (m.framework === 'ASVS5') {
      const a = getAsvs(m.refId);
      refs.push({ framework: 'OWASP ASVS 5.0', id: m.refId, title: a?.text ?? m.refId, url: 'https://github.com/OWASP/ASVS/tree/master/5.0' });
      if (a) fixes.push(a.text);
    } else if (m.framework === 'CWE') {
      const n = m.refId.replace(/^CWE-/, '');
      refs.push({ framework: 'CWE', id: m.refId, title: cweById(m.refId)?.title ?? m.refId, url: `https://cwe.mitre.org/data/definitions/${n}.html` });
    } else {
      refs.push({ framework: m.framework === 'LLM10' ? 'OWASP Top 10 for LLM Applications' : 'OWASP Top 10 for Agentic Applications', id: m.refId, title: m.refId, url: 'https://genai.owasp.org/' });
    }
  }
  const sr = t.suggestedRequirement;
  if (sr) fixes.unshift(`${sr.title}: given ${sr.given}, when ${sr.when}, then ${sr.then}.`);
  return { story: [t.plainLanguage, t.scenario].filter(Boolean).join(' '), fixes: fixes.slice(0, 5), refs };
}

/**
 * Teamwork Graph enrichment, run as the viewer (graph is asUser only). The facts reflect what this viewer can see, so
 * they are returned to this viewer only and never stored in the shared review (another viewer may not see them).
 */
export async function panelEnrich(
  deps: CoreDeps,
  v: Viewer & { cloudId: string },
  enricher: { enrich(issueAri: string): Promise<import('@threatline/shared').Result<{ facts: ContextFact[]; partial: boolean; reasons: string[] }>> },
): Promise<{ added: number; partial: boolean; facts: FactDto[] } | Denied> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  const r = await enricher.enrich(`ari:cloud:jira:${v.cloudId}:issue/${v.issueId}`);
  if (!r.ok) return { added: 0, partial: true, facts: [] };
  const facts = r.value.facts.filter((f) => f.origin === 'graph').map(toFactDto);
  return { added: facts.length, partial: r.value.partial, facts };
}

export interface DeliveryDto {
  pullRequests: LinkedPullRequest[];
  deployments: LinkedDeployment[];
  /**
   * Successful production deployments while Threatline's gate is not passing: code reached users with security
   * requirements still open. The Done gate and merge checks cannot see this; Teamwork Graph can.
   */
  shippedWhileOpen: { deployments: LinkedDeployment[]; openRequirements: number; maxOpenSeverity: Severity | null; gate: 'block' | 'warn' } | null;
  /** Linked pull requests merged while the gate is not passing (e.g. a provider without Threatline's merge check). */
  mergedWhileOpen: number;
  /** Security vulnerabilities from connected scanners linked to this work item, open ones first. */
  vulnerabilities: LinkedVulnerability[];
  /**
   * Open vulnerabilities linked to this work item that are critical, high, or of a severity the tool did not report.
   * Shown whatever the verdict: the Done gate and merge checks run as the app and cannot read Teamwork Graph, so this
   * panel is the only place they surface. `severe` counts critical and high, `unrated` counts unknown severity.
   */
  openVulnerabilities: { severe: number; unrated: number; open: number; worst: VulnerabilitySeverity; providers: string[] } | null;
  partial: boolean;
}

const SEVERE = new Set<VulnerabilitySeverity>(['CRITICAL', 'HIGH']);

export function openVulnerabilityAlert(vulns: LinkedVulnerability[]): DeliveryDto['openVulnerabilities'] {
  const open = vulns.filter((x) => x.open);
  const severe = open.filter((x) => SEVERE.has(x.severity));
  // Teamwork Graph carries no severity field; when the tool's description does not say, the vulnerability may be
  // critical, so it is raised rather than hidden.
  const unrated = open.filter((x) => x.severity === 'UNKNOWN');
  if (severe.length === 0 && unrated.length === 0) return null;
  return {
    severe: severe.length,
    unrated: unrated.length,
    open: open.length,
    worst: severe.some((x) => x.severity === 'CRITICAL') ? 'CRITICAL' : severe.length > 0 ? 'HIGH' : 'UNKNOWN',
    providers: [...new Set([...severe, ...unrated].map((x) => x.provider))].slice(0, 3),
  };
}

/**
 * Delivery check from Teamwork Graph, run as the viewer (graph is asUser only). Returned to this viewer only and never
 * stored: the links reflect what this viewer can see in the connected tools.
 */
export async function panelDelivery(deps: CoreDeps, v: Viewer & { cloudId: string }, source: { links(issueAri: string): Promise<DeliveryLinks> }): Promise<DeliveryDto | Denied> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  let links: DeliveryLinks;
  try {
    links = await source.links(`ari:cloud:jira:${v.cloudId}:issue/${v.issueId}`);
  } catch {
    links = { pullRequests: [], deployments: [], vulnerabilities: [], partial: true, reasons: ['graph_unavailable'] };
  }
  if (links.reasons.length > 0) log('graph.delivery_partial', { issueId: v.issueId, reasons: links.reasons.slice(0, 4).join(',') });
  const verdict = await readVerdict(deps, v.issueId);
  const stored = verdict.ok ? verdict.value : undefined;
  const open = stored && !stored.notApplicable && (stored.state === 'block' || stored.state === 'warn') ? stored : undefined;
  const shipped = open ? links.deployments.filter((d) => d.environment.type === 'PRODUCTION' && d.state === 'SUCCESSFUL') : [];
  return {
    pullRequests: links.pullRequests,
    deployments: links.deployments,
    shippedWhileOpen:
      open && shipped.length > 0
        ? { deployments: shipped, openRequirements: open.blockingCount, maxOpenSeverity: open.maxOpenSeverity, gate: open.state as 'block' | 'warn' }
        : null,
    mergedWhileOpen: open ? links.pullRequests.filter((p) => p.status === 'MERGED').length : 0,
    vulnerabilities: links.vulnerabilities ?? [],
    openVulnerabilities: openVulnerabilityAlert(links.vulnerabilities ?? []),
    partial: links.partial,
  };
}

export interface ThreatBrief {
  id: string;
  title: string;
  stride: Threat['stride'];
  severity: Severity;
  state: Threat['state'];
  component: string;
}
export interface ThreatDiffDto {
  from: number;
  to: number;
  added: ThreatBrief[];
  removed: ThreatBrief[];
  changed: Array<{ before: ThreatBrief; after: ThreatBrief }>;
  unchanged: number;
  /** Threats in the newer revision this viewer cannot see (their sources are restricted); counted, never listed. */
  hidden: number;
  summary: string;
}

const brief = (t: Threat): ThreatBrief => ({ id: t.id, title: t.title, stride: t.stride, severity: t.severity, state: t.state, component: t.component });
const Rev = z.number().int().min(1).max(100_000);
const DiffSchema = z.object({ from: Rev.optional(), to: Rev.optional() }).strip();

function diffSummary(added: number, removed: number, from: number, to: number): string {
  const since = from === to - 1 ? 'since last review' : `since revision ${from}`;
  const head = added === 0 ? `No new threats ${since}` : `${added} new threat${added === 1 ? '' : 's'} ${since}`;
  return removed > 0 ? `${head}; ${removed} no longer raised` : head;
}

/** R7 `panel.diff`: what changed between two revisions of this work item's review (default: the last two), as the viewer may see it. */
export async function panelDiff(deps: CoreDeps, v: Viewer, payload: unknown): Promise<ThreatDiffDto | ApiError> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  const p = DiffSchema.safeParse(payload ?? {});
  if (!p.success) return { error: 'validation', message: 'Revisions are whole numbers.' };
  const history = await deps.reviews.history(v.issueId);
  if (!history.ok) return { error: 'unavailable' };
  const revs = history.value;
  const to = p.data.to ?? revs.at(-1)?.revision;
  const from = p.data.from ?? (to !== undefined ? revs.filter((r) => r.revision < to).at(-1)?.revision : undefined);
  if (from !== undefined && to !== undefined && from >= to) return { error: 'validation', message: 'Compare an earlier revision with a later one.' };
  const a = revs.find((r) => r.revision === from);
  const b = revs.find((r) => r.revision === to);
  if (!a || !b) return { error: 'not_found' };
  const cache = newScopeCache();
  const [sa, sb] = await Promise.all([scopedReview(deps, v, a.id, cache), scopedReview(deps, v, b.id, cache)]);
  if (!sa || !sb) return { error: 'unavailable' };
  const d = threatDiff(sa.threats, sb.threats);
  return {
    from: a.revision,
    to: b.revision,
    added: d.added.map(brief),
    removed: d.removed.map(brief),
    changed: d.changed.map((c) => ({ before: brief(c.before), after: brief(c.after) })),
    unchanged: d.unchanged.length,
    hidden: sb.hiddenThreats,
    summary: diffSummary(d.added.length, d.removed.length, a.revision, b.revision),
  };
}

const WhatIfSchema = z
  .object({
    exposure: ExposureSchema.optional(),
    dataClasses: z.array(DataClassSchema).max(10).optional(),
  })
  .strip();

export interface WhatIfDto {
  /** The score as this viewer sees the review now, and with the change. */
  current: number;
  riskScore: number;
  signals: { exposure: Exposure; dataClasses: DataClass[] };
  /** The review's own exposure and data classes, to start the controls from. */
  baseline: { exposure: Exposure; dataClasses: DataClass[] };
  /** True when sources this viewer cannot open were left out of the estimate. */
  partial: boolean;
}

/**
 * R12 `panel.whatIf`: re-scores the latest review with a different exposure or data classes. Nothing is saved. Scored
 * from what this viewer may see (threats and facts scoped to them), so it never reveals restricted sources.
 */
export async function panelWhatIf(deps: CoreDeps, v: Viewer, payload: unknown): Promise<WhatIfDto | ApiError> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  const p = WhatIfSchema.safeParse(payload ?? {});
  if (!p.success) return { error: 'validation', message: 'Exposure is internal, partner or public; data classes are pii, credentials, payment, health or secrets.' };
  const latest = await deps.reviews.latest(v.issueId);
  if (!latest.ok) return { error: 'unavailable' };
  if (!latest.value) return { error: 'not_found' };
  const [scoped, samples] = await Promise.all([scopedReview(deps, v, latest.value.id), deps.reviews.samples(latest.value.id)]);
  if (!scoped || !samples.ok) return { error: 'unavailable' };
  const s = reviewSignals(scoped.facts, scoped.hiddenFacts > 0 ? [] : samples.value);
  const baseline = { exposure: s.exposure, dataClasses: [...s.dataClasses] };
  const w = whatIfScore(scoped.threats, baseline, p.data);
  return { current: w.current, riskScore: w.riskScore, signals: w.signals, baseline, partial: scoped.hiddenFacts > 0 };
}
