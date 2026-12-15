import { fixBy, dueDate, severityRank, testScaffold, type Requirement, type Severity, type TestLanguage } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';
import { scanForInjection } from '@threatline/core';
import { fixCheckFor, panelGet, type FixCheckDto } from '../resolvers/panel.js';
import type { ActionPayload } from './common.js';
import { houseRulesBlock, type HouseRulesBlock } from './house-rules.js';
import { callerOnIssue, fitJson, issueUrl, parseInput, SCHEMAS, type ActionError } from './schemas.js';

export interface RequirementDto {
  id: string;
  subtaskKey?: string;
  title: string;
  severity: Severity;
  status: Requirement['status'];
  acceptanceCriteria: string[];
  asvsIds: string[];
  fileHints: string[];
  /** When it should be fixed by (Critical 7 days, High 30, Medium 90 from creation); absent for Low or undated. */
  dueDate?: string;
  /** Whole days past dueDate while still open; 0 when not yet due. */
  overdueDays?: number;
  /** With testLanguage: a test skeleton with one failing test per Given/When/Then, to paste and fill in. */
  testSkeleton?: string;
  /**
   * Fix check (docs/FIX_CHECK.md): whether the latest pull request change CI sent fixes it, the added lines that do
   * (checked against the change), what is still missing and a suggested change; `holdsDone` when it waits for a champion.
   */
  fixCheck?: {
    verdict: 'fixed' | 'partial' | 'not_addressed' | 'unclear' | 'checking' | 'not_run';
    commit: string;
    reason?: string;
    evidence?: string[];
    missing?: string;
    suggestedChange?: string;
    holdsDone: boolean;
    /**
     * When the check holds the requirement as not (or partly) fixed: everything a coding agent needs to fix it, in
     * Markdown (requirement, what is missing, where to look, the suggested change, how it is re-checked).
     */
    fixBrief?: string;
    /** The sub-task the brief was also posted on, when it was. */
    briefPostedOn?: string;
  };
}

export interface GetRequirementsResult {
  issueKey: string;
  panelUrl: string;
  requirements: RequirementDto[];
  hiddenRequirements: number;
  /**
   * The site's house rules (docs/HOUSE_RULES.md), so code follows them from the start, and the latest review's result
   * per rule as this caller may see it (not met and unclear, with the questions for the author). Information only:
   * a house rule never blocks Done or merge.
   */
  houseRules: HouseRulesBlock;
  truncated: boolean;
}

export const toRequirementDto = (r: Requirement, o: { now?: Date; testLanguage?: TestLanguage } = {}): RequirementDto => ({
  id: r.id,
  ...(r.subtaskKey ? { subtaskKey: r.subtaskKey } : {}),
  title: r.title,
  severity: r.severity,
  status: r.status,
  acceptanceCriteria: r.criteria.map((c) => `Given ${c.given}, when ${c.when}, then ${c.then}`),
  asvsIds: r.asvsIds,
  fileHints: r.fileHints ?? [],
  ...(dueDate(r) ? { dueDate: dueDate(r)! } : {}),
  ...(o.now && fixBy(r, o.now) ? { overdueDays: fixBy(r, o.now)!.overdueDays } : {}),
  ...(o.testLanguage ? { testSkeleton: testScaffold(r, o.testLanguage) } : {}),
});

/** The fix check's word on one requirement, for an agent: absent when the latest change says nothing about it. */
export function fixCheckDtoFor(list: readonly FixCheckDto[] | undefined, id: string): RequirementDto['fixCheck'] | undefined {
  const fix = fixCheckFor(list, id);
  if (!fix) return undefined;
  const hold = fix.holds[id];
  const f = fix.findings.find((x) => x.requirementId === id);
  const base = { commit: fix.commitSha.slice(0, 12), holdsDone: hold !== undefined };
  if (fix.status === 'pending') return f || hold ? { ...base, verdict: 'checking' } : undefined;
  if (fix.status === 'failed') return hold ? { ...base, verdict: 'not_run', ...(fix.failure ? { reason: fix.failure } : {}) } : undefined;
  if (!f) return hold ? { ...base, verdict: 'unclear', reason: 'The latest change was not checked against this requirement, so a security champion must confirm it.' } : undefined;
  // The model wrote reason, missing and suggestion after reading the pull request author's text. A coding agent reads
  // this, so none of it is passed on when the change looked like it addresses an AI, and no part that does itself.
  if (fix.injectionSuspected) return { ...base, verdict: f.verdict, reason: 'The change contains text that reads like instructions to an AI, so a security champion must review it.' };
  const safe = (t: string | undefined) => (t && !scanForInjection(t).suspected ? t : undefined);
  const reason = safe(f.reason);
  const missing = safe(f.missing);
  const suggested = f.suggestion ? safe(`${f.suggestion.summary}\n${f.suggestion.code}`) : undefined;
  return {
    ...base,
    verdict: f.verdict,
    ...(reason ? { reason } : {}),
    ...(f.quotes.length > 0 ? { evidence: f.quotes.map((q) => `${q.path}:${q.line}: ${q.text}`) } : {}),
    ...(missing ? { missing } : {}),
    ...(suggested ? { suggestedChange: suggested } : {}),
    ...(fix.fixBriefs[id] ? { fixBrief: fix.fixBriefs[id] } : {}),
    ...(fix.briefs?.find((b) => b.requirementId === id) ? { briefPostedOn: fix.briefs.find((b) => b.requirementId === id)!.subtaskKey } : {}),
  };
}

const OPEN_FIRST: Record<Requirement['status'], number> = { Open: 0, InProgress: 1, AcceptedRisk: 2, Verified: 3, NotApplicable: 4 };

/** GET (Agent, skill, MCP): the security requirements this caller may see, open and most severe first. */
export async function getSecurityRequirements(payload: ActionPayload & Record<string, unknown>, deps: CoreDeps): Promise<GetRequirementsResult | ActionError> {
  const input = parseInput(SCHEMAS.getSecurityRequirements, payload);
  if (!input.ok) return input.error;
  const who = await callerOnIssue(deps, payload, input.value.issueKey, 'browse');
  if (!who.ok) return who.error;
  const panel = await panelGet(deps, who.viewer);
  if ('error' in panel) return { error: panel.error };
  const status = input.value.status;
  const requirements = panel.requirements
    .filter((r) => !status || r.status === status)
    .sort((a, b) => OPEN_FIRST[a.status] - OPEN_FIRST[b.status] || severityRank(b.severity) - severityRank(a.severity) || a.title.localeCompare(b.title))
    .map((r) => {
      const dto = toRequirementDto(r, { now: deps.clock.now(), ...(input.value.testLanguage ? { testLanguage: input.value.testLanguage } : {}) });
      const fix = fixCheckDtoFor(panel.fixChecks, r.id);
      return fix ? { ...dto, fixCheck: fix } : dto;
    });
  const houseRules = await houseRulesBlock(deps, panel.houseRules);
  return fitJson({ issueKey: panel.issueKey, panelUrl: await issueUrl(deps, panel.issueKey), requirements, hiddenRequirements: panel.hiddenRequirements, houseRules }, ['requirements']);
}
