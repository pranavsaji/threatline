import { severityRank, type Severity, type Threat } from '@threatline/shared';
import { matchPastThreat } from './memory.js';
import { normalizeText } from './threats/text.js';

/**
 * One threat model across an epic and its stories (docs/EPIC.md): the open threats of every work item the viewer can
 * see, with the same threat on several work items shown once and those work items listed. Deterministic, no model
 * call: two threats are the same when they share STRIDE category and normalised title, or when "Seen before"'s
 * matcher (matchPastThreat: a specific CWE, or the same STRIDE category and asset, with similar wording) says so.
 */

/** A threat as it stands on one work item of the epic. */
export interface EpicThreatEntry {
  issueKey: string;
  threat: Threat;
}

export interface EpicThreatGroup {
  /** The most severe member, whose title and text the group shows. */
  threat: Threat;
  /** The highest severity across the members. */
  severity: Severity;
  /** Each member: the work item and its own threat there, in work-item order. */
  members: EpicThreatEntry[];
  /** Why the members were put together (only when there is more than one). */
  reason?: string;
}

/** "PAY-6" before "PAY-10": keys compare by project, then number. */
export const byIssueKey = (a: string, b: string): number => a.localeCompare(b, undefined, { numeric: true });

const order = (a: EpicThreatEntry, b: EpicThreatEntry) =>
  severityRank(b.threat.severity) - severityRank(a.threat.severity) ||
  byIssueKey(a.issueKey, b.issueKey) ||
  a.threat.title.localeCompare(b.threat.title) ||
  a.threat.id.localeCompare(b.threat.id);

/** The reason two threats on different work items are the same one, or null. */
export function sameEpicThreat(a: Threat, b: Threat): string | null {
  if (a.stride === b.stride && normalizeText(a.title) === normalizeText(b.title)) return 'same title and STRIDE category';
  return matchPastThreat(a, b)?.reason ?? null;
}

/**
 * Groups the entries, most severe first. Each entry is compared with each group's first (most severe) member only,
 * in a fixed order, so the same input always gives the same groups. A group holds at most one threat per work item:
 * two threats a review kept apart stay apart.
 */
export function groupEpicThreats(entries: readonly EpicThreatEntry[]): EpicThreatGroup[] {
  const groups: EpicThreatGroup[] = [];
  for (const e of [...entries].sort(order)) {
    let joined = false;
    for (const g of groups) {
      if (g.members.some((m) => m.issueKey === e.issueKey)) continue;
      const why = sameEpicThreat(g.threat, e.threat);
      if (why === null) continue;
      g.members.push(e);
      g.reason ??= why;
      joined = true;
      break;
    }
    if (!joined) groups.push({ threat: e.threat, severity: e.threat.severity, members: [e] });
  }
  for (const g of groups) g.members.sort((a, b) => byIssueKey(a.issueKey, b.issueKey));
  return groups;
}

/** Open threats per severity, each group counted once. */
export function epicTotals(groups: readonly EpicThreatGroup[]): Record<Severity, number> {
  const out: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const g of groups) out[g.severity]++;
  return out;
}
