import { cwesOf, epicTotals, groupEpicThreats, threatModelMarkdown, threatModelSarif, type EpicThreatEntry, type EpicThreatGroup } from '@threatline/core';
import { PROMPT_VERSION } from '@threatline/prompts';
import { verdictWords } from '@threatline/shared/verdict-words';
import type { BlockReason, Requirement, Review, Severity, Threat } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';
import { isEpic, ISSUE_FIELDS, type JiraIssue } from '../adapters/jira.js';
import { readVerdict, type StoredVerdict } from '../services/verdict-service.js';
import { newScopeCache, type ScopeCache } from '../services/viewer-scope.js';
import { authorise, listedThreats, scopedReview, shownVerdict, threatRef, viewerScore, type Viewer } from './panel.js';

/**
 * `panel.epic` and `panel.epicExport` (docs/EPIC.md): one threat model across an epic and its child work items, built
 * from the reviews Threatline already has. No model call, nothing stored, nothing gated: the gates still read each
 * work item's own verdict.
 *
 * Security: the children are read with a search run as the viewer (`parent = <epic>`), so Jira's own permissions decide
 * which they see; the others are counted, never named. Each child's review is scoped to the viewer exactly as its own
 * panel scopes it (threats citing a source they cannot open are counted, not listed).
 */

/** At most this many child work items are read; the panel says so when an epic has more. */
export const EPIC_CHILD_CAP = 100;
/** Children read at once (each is a few reads). */
const BATCH = 10;

export type EpicGate = 'block' | 'warn' | 'pass' | 'not_reviewed' | 'stale';

export interface EpicItemDto {
  issueId: string;
  issueKey: string;
  summary: string;
  issueType: string;
  /** The work item's Jira status. */
  status: string;
  /** The epic's own row (always first). */
  epic?: true;
  /** `stale`: the design or linked work changed since the review (it blocks Done until re-run). */
  gate: EpicGate;
  /** The gate blocks or warns only because of a parent (the epic): this work item's own review does not. */
  inherited?: true;
  reviewStatus: Review['status'] | null;
  /** As this viewer may see it (recomputed when sources are hidden); null before the first review. */
  riskScore: number | null;
  /** Requirements still open or in progress whose threat this viewer can see. */
  openRequirements: number;
  /** Open threats on this work item that this viewer can see. */
  openThreats: number;
  /** Threats on this work item citing a source this viewer cannot open: counted, not listed. */
  hiddenThreats: number;
}

export interface EpicThreatDto {
  /** The listed threat's id (the most severe of the group). */
  id: string;
  title: string;
  stride: Threat['stride'];
  /** The highest severity across the work items it stands on. */
  severity: Severity;
  component: string;
  plainLanguage: string;
  cwes: string[];
  /** On at least one work item it waits for a security champion. */
  waiting: boolean;
  /** The work items it stands on, with its T-n ref in each one's panel. */
  items: Array<{ issueKey: string; ref: string }>;
  /** Why these were taken as one threat (only when it stands on more than one work item). */
  reason?: string;
}

export interface EpicModelDto {
  issueId: string;
  issueKey: string;
  /** The epic first, then the children this viewer can see, in the order they were created. */
  items: EpicItemDto[];
  /** Open threats across the items, most severe first; the same threat on several items once. */
  threats: EpicThreatDto[];
  /** Open threats per severity, each counted once. */
  totals: Record<Severity, number>;
  /**
   * What stands between the epic and Done. Threatline's Done gate on the epic reads the epic's own review (`epic`);
   * `children` are the child work items whose own review still blocks their Done.
   */
  blockers: { epic: { gate: EpicGate; reasons: Array<Pick<BlockReason, 'code' | 'message'>> }; children: string[] };
  /** Child work items this viewer cannot open: counted, never named (at least this many when `capped`). */
  hiddenChildren: number;
  /** Threats across the items citing sources this viewer cannot open. */
  hiddenThreats: number;
  /** The epic has more children than `cap`: only the first `cap` (oldest first) were read. */
  capped: boolean;
  cap: number;
}

type Denied = { error: 'not_found' | 'unavailable' | 'rate_limited' | 'validation'; message?: string };

const OPEN_STATES: ReadonlySet<Threat['state']> = new Set(['accepted', 'needs_human', 'proposed']);
const OPEN_REQ: ReadonlySet<Requirement['status']> = new Set(['Open', 'InProgress']);
const PARENT_REASON = /^A parent work item you cannot open/;

/** Words for a gate, as the export writes them (the panel shows the same with a lozenge). */
export const EPIC_GATE_WORDS: Record<EpicGate, string> = {
  block: 'blocks Done',
  warn: 'warn only',
  pass: 'ready for Done',
  not_reviewed: 'not reviewed',
  stale: 'review stale (blocks Done)',
};

interface ItemRead {
  row: EpicItemDto;
  entries: EpicThreatEntry[];
  /** Each open threat's T-n ref on this work item's panel, by threat id. */
  refs: Map<string, string>;
  facts: Array<{ id: string; title: string; url: string }>;
  reviewedAt: string | null;
  revision: number;
  reasons: Array<Pick<BlockReason, 'code' | 'message'>>;
  verdict: StoredVerdict | null;
}

/** One work item as this viewer may see it: its gate, score, open requirements and open threats. Null when unreadable. */
async function readItem(deps: CoreDeps, accountId: string, issue: JiraIssue, cache: ScopeCache, epic: boolean): Promise<ItemRead | null> {
  const v: Viewer = { accountId, issueId: issue.id };
  const [latest, requirements, stored] = await Promise.all([
    deps.reviews.latest(issue.id),
    deps.requirements.forIssue(issue.id),
    readVerdict(deps, issue.id).then((r) => (r.ok ? r.value : undefined)),
  ]);
  if (!latest.ok || !requirements.ok) return null;
  const review = latest.value;
  const verdict = await shownVerdict(deps, v, review, stored);
  let listed: Threat[] = [];
  let hiddenThreats = 0;
  let score: number | null = null;
  let facts: ItemRead['facts'] = [];
  if (review) {
    const scoped = await scopedReview(deps, v, review.id, cache);
    if (!scoped) return null;
    listed = listedThreats(scoped.threats);
    hiddenThreats = scoped.hiddenThreats;
    score = viewerScore(review.riskScore, scoped);
    facts = scoped.facts.map((f) => ({ id: f.id, title: f.title, url: f.url }));
  }
  const shownIds = new Set(listed.map((t) => t.id));
  const reqOf = new Map(requirements.value.map((r) => [r.threatId, r]));
  const open = listed.filter((t) => {
    const r = reqOf.get(t.id);
    return OPEN_STATES.has(t.state) && !t.advisory && (!r || OPEN_REQ.has(r.status));
  });
  // Reasons the item's own review gives; an inherited one names its parent ("PAY-5: …") or is anonymised.
  const reasons = verdict?.reasons ?? [];
  const own = reasons.filter((r) => !PARENT_REASON.test(r.message) && !(verdict?.inheritedFrom ?? []).some((k) => r.message.startsWith(`${k}: `)));
  const gate: EpicGate = !review ? 'not_reviewed' : own.some((r) => r.code === 'review_stale') ? 'stale' : (verdict?.state ?? 'block');
  const row: EpicItemDto = {
    issueId: issue.id,
    issueKey: issue.key,
    summary: issue.summary,
    issueType: issue.issueType.name,
    status: issue.status.name,
    ...(epic ? { epic: true as const } : {}),
    gate,
    ...(verdict && verdict.state !== 'pass' && reasons.length > 0 && own.length === 0 ? { inherited: true as const } : {}),
    reviewStatus: review?.status ?? null,
    riskScore: score,
    openRequirements: requirements.value.filter((r) => OPEN_REQ.has(r.status) && shownIds.has(r.threatId)).length,
    openThreats: open.length,
    hiddenThreats,
  };
  return {
    row,
    entries: open.map((threat) => ({ issueKey: issue.key, threat })),
    refs: new Map(open.map((t) => [t.id, threatRef(listed.indexOf(t))])),
    facts,
    reviewedAt: review?.updatedAt ?? null,
    revision: review?.revision ?? 0,
    reasons: own.map((r) => ({ code: r.code, message: r.message })),
    verdict,
  };
}

/**
 * The epic's children as this viewer sees them, and how many they cannot see. The app's own search (every child, oldest
 * first) gives the count; the viewer's search (or, without a user transport, the app's list filtered by `browsable`)
 * gives what may be shown. The epic's own requirement work items (children Threatline created) are left out of both.
 */
async function childrenFor(deps: CoreDeps, accountId: string, epicId: string, requirementKeys: ReadonlySet<string>): Promise<{ visible: JiraIssue[]; hidden: number; capped: boolean } | null> {
  const all = await deps.jira.search(`parent = ${epicId} ORDER BY created ASC`, ISSUE_FIELDS, EPIC_CHILD_CAP + 1);
  if (!all.ok) return null;
  const read = all.value.slice(0, EPIC_CHILD_CAP);
  let seen: JiraIssue[];
  if (deps.jira.childrenAs) {
    const r = await deps.jira.childrenAs(accountId, epicId, EPIC_CHILD_CAP);
    if (!r.ok) return null;
    seen = r.value;
  } else {
    const b = await deps.jira.browsable(accountId, read.map((i) => i.id));
    if (!b.ok) return null;
    const ok = new Set(b.value);
    seen = read.filter((i) => ok.has(i.id));
  }
  const keep = (i: JiraIssue) => !requirementKeys.has(i.key) && i.id !== epicId;
  const visible = seen.filter(keep);
  const ids = new Set(seen.map((i) => i.id));
  // With the viewer's list full, children past its last one in the app's order may simply not have been read.
  const last = seen.length >= EPIC_CHILD_CAP ? read.findIndex((i) => i.id === seen.at(-1)!.id) : read.length - 1;
  const hidden = read.slice(0, last + 1).filter((i) => keep(i) && !ids.has(i.id)).length;
  return { visible, hidden, capped: all.value.length > EPIC_CHILD_CAP || seen.length >= EPIC_CHILD_CAP };
}

interface EpicModel {
  dto: EpicModelDto;
  groups: EpicThreatGroup[];
  reads: ItemRead[];
}

async function buildEpicModel(deps: CoreDeps, v: Viewer): Promise<EpicModel | Denied> {
  const auth = await authorise(deps, v, 'browse');
  if ('error' in auth) return auth;
  if (!isEpic(auth.issue)) return { error: 'validation', message: 'The epic threat model is shown on epics only.' };
  const reqs = await deps.requirements.forIssue(v.issueId);
  if (!reqs.ok) return { error: 'unavailable' };
  const children = await childrenFor(deps, v.accountId, v.issueId, new Set(reqs.value.flatMap((r) => (r.subtaskKey ? [r.subtaskKey] : []))));
  if (!children) return { error: 'unavailable' };

  const cache = newScopeCache();
  const issues = [auth.issue, ...children.visible];
  const reads: ItemRead[] = [];
  for (let i = 0; i < issues.length; i += BATCH) {
    const batch = await Promise.all(issues.slice(i, i + BATCH).map((issue, n) => readItem(deps, v.accountId, issue, cache, i + n === 0)));
    for (const r of batch) {
      if (!r) return { error: 'unavailable' };
      reads.push(r);
    }
  }

  const refOf = new Map(reads.map((r) => [r.row.issueKey, r.refs]));
  const groups = groupEpicThreats(reads.flatMap((r) => r.entries));
  const threats: EpicThreatDto[] = groups.map((g) => ({
    id: g.threat.id,
    title: g.threat.title,
    stride: g.threat.stride,
    severity: g.severity,
    component: g.threat.component,
    plainLanguage: g.threat.plainLanguage,
    cwes: cwesOf(g.threat).all,
    waiting: g.members.some((m) => m.threat.state === 'needs_human'),
    items: g.members.map((m) => ({ issueKey: m.issueKey, ref: refOf.get(m.issueKey)?.get(m.threat.id) ?? '' })),
    ...(g.members.length > 1 && g.reason ? { reason: g.reason } : {}),
  }));
  const epic = reads[0]!;
  const rows = reads.map((r) => r.row);
  return {
    groups,
    reads,
    dto: {
      issueId: v.issueId,
      issueKey: auth.issueKey,
      items: rows,
      threats,
      totals: epicTotals(groups),
      blockers: {
        epic: { gate: epic.row.gate, reasons: epic.reasons },
        children: rows.filter((r) => !r.epic && !r.inherited && (r.gate === 'block' || r.gate === 'stale')).map((r) => r.issueKey),
      },
      hiddenChildren: children.hidden,
      hiddenThreats: rows.reduce((n, r) => n + r.hiddenThreats, 0),
      capped: children.capped,
      cap: EPIC_CHILD_CAP,
    },
  };
}

/** `panel.epic`: the threat model across this epic and the children the viewer can see. */
export async function panelEpic(deps: CoreDeps, v: Viewer): Promise<EpicModelDto | Denied> {
  const m = await buildEpicModel(deps, v);
  return 'error' in m ? m : m.dto;
}

/** `panel.epicExport`: the same model as Markdown and SARIF 2.1.0 (docs/EXPORT.md's builders, with the work items). */
export async function panelEpicExport(
  deps: CoreDeps,
  v: Viewer,
): Promise<{ name: string; markdown: string; sarif: string; hiddenThreats: number; hiddenWorkItems: number } | Denied> {
  const m = await buildEpicModel(deps, v);
  if ('error' in m) return m;
  const { dto, groups, reads } = m;
  const facts = new Map(reads.flatMap((r) => r.facts.map((f) => [f.id, f] as const)));
  const dates = reads.flatMap((r) => (r.reviewedAt ? [r.reviewedAt] : [])).sort();
  const scores = dto.items.flatMap((r) => (r.riskScore === null ? [] : [r.riskScore]));
  const epicVerdict = reads[0]!.verdict;
  const input = {
    issueKey: dto.issueKey,
    revision: reads[0]!.revision,
    reviewedAt: dates.at(-1) ?? deps.clock.now().toISOString(),
    riskScore: scores.length ? Math.max(...scores) : 0,
    ...(epicVerdict && reads[0]!.reviewedAt ? { verdict: verdictWords(epicVerdict).label } : {}),
    threats: groups.map((g) => g.threat),
    facts: [...facts.values()],
    houseRules: null,
    toolVersion: PROMPT_VERSION,
    epic: {
      workItems: dto.items.map((r) => ({ key: r.issueKey, gate: EPIC_GATE_WORDS[r.gate], riskScore: r.riskScore })),
      threatItems: Object.fromEntries(groups.map((g) => [g.threat.id, g.members.map((x) => x.issueKey)])),
      hiddenWorkItems: dto.hiddenChildren,
    },
  };
  return {
    name: `threatline-${dto.issueKey}-epic`,
    markdown: threatModelMarkdown(input),
    sarif: JSON.stringify(threatModelSarif(input), null, 2),
    hiddenThreats: dto.hiddenThreats,
    hiddenWorkItems: dto.hiddenChildren,
  };
}
