import type { Severity, Threat } from '@threatline/shared';
import type { HouseRuleResult } from '../house-rules.js';

/**
 * The threat model of one review, exported (docs/EXPORT.md): Markdown to paste or attach anywhere, and SARIF 2.1.0 for
 * tools that import security findings (DefectDojo, a SIEM, a GRC tool). Pure: the caller passes only what this viewer
 * may see, and the same input always gives the same output.
 */
export interface ThreatModelExportInput {
  issueKey: string;
  revision: number;
  reviewedAt: string;
  riskScore: number;
  /** The verdict's words, as the panel says them (for example "Blocks Done"). */
  verdict?: string;
  /** Listed threats this viewer may see; dismissed and covered ones are left out here. */
  threats: readonly Threat[];
  facts: ReadonlyArray<{ id: string; title: string; url: string }>;
  houseRules?: readonly HouseRuleResult[] | null;
  toolVersion: string;
  /**
   * An epic's model across its work items (docs/EPIC.md): the work items it reads (the epic first), and on which of
   * them each threat (by id) stands. `issueKey` is then the epic's, `revision` the epic's own review (0 when none), and
   * `riskScore` the highest across the work items. Only work items this viewer can see; the others are counted.
   */
  epic?: {
    workItems: ReadonlyArray<{ key: string; gate: string; riskScore: number | null }>;
    threatItems: Readonly<Record<string, readonly string[]>>;
    hiddenWorkItems: number;
  };
}

const EXPORTED: ReadonlySet<Threat['state']> = new Set(['accepted', 'needs_human', 'proposed']);
const ORDER: Severity[] = ['Critical', 'High', 'Medium', 'Low'];
/** GitHub's and DefectDojo's `security-severity` scale (0–10). */
const SCORE: Record<Severity, string> = { Critical: '9.5', High: '8.0', Medium: '5.5', Low: '2.5' };
const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { Critical: 'error', High: 'error', Medium: 'warning', Low: 'note' };

/** Model and page text as one Markdown-safe line: no raw HTML, no line breaks, no link or image syntax that executes. */
const md = (s: string) =>
  s
    .replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[\\`*_[\]<>|#!]/g, (c) => `\\${c}`);

const exported = (i: ThreatModelExportInput) =>
  i.threats.filter((t) => EXPORTED.has(t.state)).sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.votes - a.votes || a.title.localeCompare(b.title));

const gating = (t: Threat) => t.state === 'accepted' && !t.advisory;
const statusOf = (t: Threat) => (t.advisory ? 'For information' : t.state === 'needs_human' ? 'Waiting for a security champion' : 'Confirmed');
const cwes = (t: Threat) => t.mappings.filter((m) => m.framework === 'CWE').map((m) => m.refId.replace(/^CWE-/i, ''));

export function threatModelMarkdown(i: ThreatModelExportInput): string {
  const facts = new Map(i.facts.map((f) => [f.id, f]));
  const list = exported(i);
  const e = i.epic;
  const out: string[] = [
    `# Threat model: ${md(i.issueKey)}${e ? ' (epic)' : ''}`,
    '',
    e
      ? `Threatline epic threat model across ${e.workItems.length} work item${e.workItems.length === 1 ? '' : 's'}, ${i.reviewedAt.slice(0, 10)}. Highest risk score ${i.riskScore}${i.verdict ? `; the epic itself: ${md(i.verdict)}` : ''}.`
      : `Threatline review, revision ${i.revision}, ${i.reviewedAt.slice(0, 10)}. Risk score ${i.riskScore}${i.verdict ? `; ${md(i.verdict)}` : ''}.`,
    '',
    `${list.length} threat${list.length === 1 ? '' : 's'}: ${ORDER.flatMap((s) => {
      const n = list.filter((t) => t.severity === s).length;
      return n ? [`${n} ${s}`] : [];
    }).join(', ') || 'none'}.`,
  ];
  if (e) {
    out.push('', '## Work items', '');
    for (const w of e.workItems) out.push(`- ${md(w.key)}: ${md(w.gate)}${w.riskScore === null ? '' : `, risk score ${w.riskScore}`}`);
    if (e.hiddenWorkItems > 0) out.push(`- ${e.hiddenWorkItems} more you cannot open (not included)`);
  }
  list.forEach((t, n) => {
    out.push('', `## T${n + 1}. ${md(t.title)}`, '', `- Severity: ${t.severity} (likelihood ${t.likelihood}, impact ${t.impact}); STRIDE: ${t.stride}; ${statusOf(t)}`);
    if (e) out.push(`- Work items: ${(e.threatItems[t.id] ?? []).map(md).join(', ')}`);
    if (t.component) out.push(`- Component: ${md(t.component)}`);
    if (t.mappings.length) out.push(`- Mappings: ${t.mappings.map((m) => `${m.framework} ${md(m.refId)}`).join(', ')}`);
    out.push('', md(t.plainLanguage || t.scenario));
    if (t.plainLanguage && t.scenario && t.plainLanguage !== t.scenario) out.push('', `Scenario: ${md(t.scenario)}`);
    for (const c of t.citations) {
      const f = facts.get(c.factId);
      if (f && c.quote) out.push('', `> ${md(c.quote)}`, `> (${md(f.title)})`);
    }
  });
  const rules = i.houseRules ?? [];
  if (rules.length) {
    const label: Record<HouseRuleResult['status'], string> = { not_met: 'Not met', unclear: 'Unclear', met: 'Met', not_applicable: 'Not applicable' };
    out.push('', '## House rules', '');
    for (const r of rules) {
      out.push(`- **${label[r.status]}**, ${r.ruleId}: ${md(r.rule).replace(/[.!?]$/, '')}.${r.reason ? ` ${md(r.reason)}` : ''}`);
      if (r.quote) out.push(`  > ${md(r.quote)}`);
      if (r.question) out.push(`  Question for the author: ${md(r.question)}`);
    }
  }
  out.push('', '---', '', `Exported from Threatline ${md(i.toolVersion)}. Threats are AI-assisted findings checked by quotes and votes; severity is Threatline's.`, '');
  return out.join('\n');
}

/** SARIF 2.1.0: one rule and one result per threat; the work item and its sources as locations (no source files). */
export function threatModelSarif(i: ThreatModelExportInput): Record<string, unknown> {
  const facts = new Map(i.facts.map((f) => [f.id, f]));
  const list = exported(i);
  const id = (n: number) => `${i.issueKey}/T${n + 1}`;
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Threatline',
            version: i.toolVersion,
            informationUri: 'https://github.com/pranavsaji/threatline',
            rules: list.map((t, n) => ({
              id: id(n),
              name: t.stride,
              shortDescription: { text: t.title },
              fullDescription: { text: t.scenario },
              help: { text: t.plainLanguage || t.scenario },
              defaultConfiguration: { level: LEVEL[t.severity] },
              properties: { 'security-severity': SCORE[t.severity], tags: ['security', 'threat-model', t.stride, ...cwes(t).map((c) => `external/cwe/cwe-${c}`)] },
            })),
          },
        },
        automationDetails: { id: i.epic ? `threatline/${i.issueKey}/epic` : `threatline/${i.issueKey}/r${i.revision}` },
        results: list.map((t, n) => {
          const sources = t.citations.flatMap((c) => {
            const f = facts.get(c.factId);
            return f ? [{ f, quote: c.quote }] : [];
          });
          const items = i.epic?.threatItems[t.id];
          const where = (key: string) => ({ name: t.component || key, fullyQualifiedName: `${key}/${t.component || 'design'}`, kind: 'module' });
          return {
            ruleId: id(n),
            ruleIndex: n,
            level: LEVEL[t.severity],
            message: { text: `${t.title}: ${t.scenario}` },
            locations: [{ logicalLocations: items?.length ? items.map(where) : [where(i.issueKey)] }],
            ...(sources.length ? { relatedLocations: sources.map((s, k) => ({ id: k, physicalLocation: { artifactLocation: { uri: s.f.url } }, message: { text: s.quote } })) } : {}),
            partialFingerprints: { threatlineTitle: `${i.issueKey}:${t.title.toLowerCase()}` },
            properties: {
              severity: t.severity,
              likelihood: t.likelihood,
              impact: t.impact,
              status: statusOf(t),
              gating: gating(t),
              votes: t.votes,
              samples: t.samples,
              mappings: t.mappings.map((m) => `${m.framework}:${m.refId}`),
              ...(items ? { workItems: [...items] } : {}),
            },
          };
        }),
        properties: {
          issueKey: i.issueKey,
          revision: i.revision,
          reviewedAt: i.reviewedAt,
          riskScore: i.riskScore,
          ...(i.verdict ? { verdict: i.verdict } : {}),
          ...(i.epic ? { epic: { workItems: i.epic.workItems.map((w) => ({ ...w })), hiddenWorkItems: i.epic.hiddenWorkItems } } : {}),
          ...(i.houseRules?.length ? { houseRules: i.houseRules.map((r) => ({ id: r.ruleId, rule: r.rule, status: r.status, ...(r.question ? { question: r.question } : {}) })) } : {}),
        },
      },
    ],
  };
}
