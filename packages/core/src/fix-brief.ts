import type { FixCheckRecord, FixFinding, Requirement } from '@threatline/shared';
import { scanForInjection } from './context/injection.js';
import { fixHold } from './fix-check.js';

/**
 * Fix brief (docs/FIX_CHECK.md): what a developer, or a coding agent such as Rovo Dev, needs to fix a requirement the
 * pull request does not fix yet. Threatline never opens the pull request itself: that would need write access to the
 * repository or a call out of Atlassian. The brief goes where those agents already read: the requirement's sub-task,
 * the panel's copy button and the MCP tool.
 *
 * Built by code from the check's record. The parts the model wrote (reason, missing, suggestion) came from reading the
 * pull request author's text, so a brief is never built for a change that looks like it addresses an AI, and any part
 * that itself reads like instructions to an AI is left out.
 */
export interface FixBrief {
  requirementId: string;
  /** "Not fixed by the pull request", "Partly fixed by the pull request" or "The pull request does not show the fix". */
  headline: string;
  /** Plain-text lines, in order: what to do, the requirement, what the check found. */
  lines: string[];
  /** Added lines the check quoted, each found in the change (path:line). */
  evidence: Array<{ at: string; text: string }>;
  suggestion?: { summary: string; code: string };
  /** How the developer knows it worked. */
  doneWhen: string;
}

const clean = (s: string | undefined) => (s && !scanForInjection(s).suspected ? s.replace(/\s+/g, ' ').trim() : '');

/** The brief for one requirement, or null when the check does not hold it as not (or partly) fixed. */
export function fixBrief(record: FixCheckRecord, req: Requirement, now: Date): FixBrief | null {
  const hold = fixHold(record, req, now);
  const f: FixFinding | undefined = record.findings.find((x) => x.requirementId === req.id);
  if (!f || record.status !== 'done' || record.injectionSuspected || hold?.kind !== 'unconfirmed') return null;
  if (hold.why !== 'not_fixed' && hold.why !== 'partial' && hold.why !== 'unclear') return null;
  const at = `${record.repo} @ ${record.commitSha.slice(0, 12)}`;
  const c = req.criteria[0];
  const reason = clean(f.reason);
  const missing = clean(f.missing);
  const code = f.suggestion && !scanForInjection(`${f.suggestion.summary}\n${f.suggestion.code}`).suspected ? f.suggestion : undefined;
  const lines = [
    `Requirement (${req.severity}): ${req.title}`,
    ...(c ? [`Given ${c.given}, when ${c.when}, then ${c.then}.`] : []),
    `Checked: ${at}${record.prUrl ? ` (${record.prUrl})` : ''}.`,
    ...(reason ? [`What the check found: ${reason}`] : []),
    ...(missing ? [`Still needed: ${missing}`] : []),
    ...(req.fileHints && req.fileHints.length > 0 ? [`Where to look: ${req.fileHints.slice(0, 5).join(', ')}`] : []),
  ];
  return {
    requirementId: req.id,
    headline: hold.why === 'partial' ? 'Partly fixed by the pull request' : hold.why === 'unclear' ? 'The pull request does not show the fix' : 'Not fixed by the pull request',
    lines,
    evidence: f.quotes.map((q) => ({ at: `${q.path}:${q.line}`, text: q.text })),
    ...(code ? { suggestion: { summary: clean(code.summary), code: code.code } } : {}),
    doneWhen: `Push the fix to the same pull request. Threatline checks the new commit; the hold on ${req.issueKey} clears when the change shows the fix and the requirement's tests pass.`,
  };
}

/** The brief as Markdown, for the copy button and coding agents. */
export function fixBriefMarkdown(b: FixBrief): string {
  const out = [`## Threatline: ${b.headline.toLowerCase()}`, '', ...b.lines.map((l) => `- ${l}`)];
  if (b.evidence.length > 0) out.push('', 'Lines the check found in the change:', ...b.evidence.map((e) => `- \`${e.at}\` ${e.text}`));
  if (b.suggestion) {
    const fence = b.suggestion.code.includes('```') ? '~~~~' : '```';
    out.push('', `Suggested change${b.suggestion.summary ? `: ${b.suggestion.summary}` : ''} (written by Threatline Engine from the pull request; review it before applying):`, fence, b.suggestion.code, fence);
  }
  out.push('', `Done when: ${b.doneWhen}`);
  return out.join('\n');
}
