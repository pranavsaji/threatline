import { severityRank, type Severity, type SitePolicy } from '@threatline/shared';
import type { Role } from './acceptance.js';

/**
 * Role-based access control (docs/ROLES.md): one map of what each role may do, the only place a capability is granted.
 * Roles come from Jira, never from Threatline's own storage: `viewer` can see the work item, `developer` can edit it,
 * `tech_lead` and `champion` are members of the site's (or the work item's project's) role groups, `admin` is a Jira
 * administrator. Every Custom UI resolver and every Rovo/MCP action is registered in ENDPOINTS against one capability;
 * the resolver table refuses a caller whose roles do not hold it before any other code runs, and tests fail when an
 * endpoint is missing from the map. Finer rules (a Critical risk needs a champion, an approver is never the requester)
 * stay where they are decided and only ever narrow what the map allows.
 */
export const ROLES: readonly Role[] = ['viewer', 'developer', 'tech_lead', 'champion', 'admin'];

export const ROLE_LABELS: Record<Role, string> = {
  viewer: 'Viewer (can see the work item)',
  developer: 'Developer (can edit the work item)',
  tech_lead: 'Tech lead (a tech lead group)',
  champion: 'Security champion (a champion group)',
  admin: 'Jira administrator',
};

/** How a refusal names who may do it ("This needs a security champion or a Jira administrator."). */
export const ROLE_PHRASES: Record<Role, string> = {
  viewer: 'anyone who can see the work item',
  developer: 'someone who can edit the work item',
  tech_lead: 'a tech lead',
  champion: 'a security champion',
  admin: 'a Jira administrator',
};

/** Who holds a capability, in words: "a tech lead, a security champion or a Jira administrator". */
export function whoMay(capability: CapabilityId): string {
  const p = (CAPABILITIES[capability].roles as readonly Role[]).map((r) => ROLE_PHRASES[r]);
  return p.length <= 1 ? (p[0] ?? '') : `${p.slice(0, -1).join(', ')} or ${p[p.length - 1]}`;
}

/** `work_item`: decided on one work item (its permissions, its project's role groups). `site`: no work item. */
export type Scope = 'work_item' | 'site';

export interface Capability {
  summary: string;
  scope: Scope;
  roles: readonly Role[];
  /** A finer rule applied where the action is decided, which can only narrow this. */
  narrower?: string;
}

const EVERYONE: readonly Role[] = ROLES;
const EDITORS: readonly Role[] = ['developer'];

export const CAPABILITIES = {
  'review.read': { summary: 'See the review, threats, requirements, history and what-if', scope: 'work_item', roles: EVERYONE },
  'review.run': { summary: 'Start or re-run a review', scope: 'work_item', roles: EDITORS },
  'requirement.manage': {
    summary: 'Create requirement sub-tasks, change a requirement’s status, publish the threat model, copy a merge attestation',
    scope: 'work_item',
    roles: EDITORS,
    narrower: 'Not applicable needs a security champion; a verification counts once a champion confirms it or the fix check shows the fix (docs/VERIFICATION.md).',
  },
  'requirement.confirm': { summary: 'Confirm a verification or a fix the fix check could not show', scope: 'work_item', roles: ['champion'] },
  'threat.triage': { summary: 'Accept, dismiss, edit or merge threats; confirm a review held for a champion; unhide a suppressed threat', scope: 'work_item', roles: ['champion'] },
  'risk.request': { summary: 'Request a risk acceptance', scope: 'work_item', roles: EDITORS },
  'risk.approve': {
    summary: 'Approve or reject a risk acceptance',
    scope: 'work_item',
    roles: ['tech_lead', 'champion', 'admin'],
    narrower: 'Who may approve each severity, and whether two approvers are needed, is the site’s approval rules (default: High and Critical need a champion or admin); never the requester.',
  },
  'risk.revoke': {
    summary: 'Revoke a risk acceptance',
    scope: 'work_item',
    roles: ['developer', 'tech_lead', 'champion', 'admin'],
    narrower: 'Only its requester or approver, a security champion or an admin.',
  },
  'override.request': { summary: 'Use a break-glass override (at most 72 hours, written reason)', scope: 'work_item', roles: ['admin'] },
  'override.confirm': {
    summary: 'Confirm another person’s break-glass override, where the site requires two people',
    scope: 'work_item',
    roles: ['champion', 'admin'],
    narrower: 'Never the person who requested it.',
  },
  'posture.read': { summary: 'See posture, release readiness and controls across projects', scope: 'site', roles: EVERYONE, narrower: 'Only work items the caller can see in Jira are counted or named.' },
  'inbox.read': { summary: 'Open the champion inbox', scope: 'site', roles: ['champion', 'admin'], narrower: 'A project champion sees only their projects’ items.' },
  'inbox.decide': { summary: 'Confirm or dismiss threats from the champion inbox', scope: 'site', roles: ['champion'], narrower: 'A project champion decides only their projects’ items.' },
  'suppression.manage': { summary: 'See, create and revoke suppression rules', scope: 'site', roles: ['champion', 'admin'], narrower: 'Site-wide groups only: a project champion does not manage site rules.' },
  'admin.manage': { summary: 'Site policy, roles, projects, budgets, keys, CI tokens, ledger export and verification, demo data', scope: 'site', roles: ['admin'] },
  'agent.submit': { summary: 'Submit an AI review run (Rovo agent)', scope: 'work_item', roles: EDITORS, narrower: 'Only with the review’s one-time submission token, and only the site’s review authors when set.' },
} as const satisfies Record<string, Capability>;

export type CapabilityId = keyof typeof CAPABILITIES;

/** Every entry point a person or agent can call: Custom UI resolvers (by key) and Rovo/MCP actions (by manifest key). */
export const ENDPOINTS = {
  resolver: {
    'panel.get': 'review.read',
    'panel.status': 'review.read',
    'panel.threats': 'review.read',
    'panel.enrich': 'review.read',
    'panel.delivery': 'review.read',
    'panel.memory': 'review.read',
    'panel.diff': 'review.read',
    'panel.whatIf': 'review.read',
    'panel.export': 'review.read',
    'panel.epic': 'review.read',
    'panel.epicExport': 'review.read',
    'threat.explain': 'review.read',
    'attestation.check': 'review.read',
    'panel.rerun': 'review.run',
    'requirements.create': 'requirement.manage',
    'requirements.setStatus': 'requirement.manage',
    'confluence.publish': 'requirement.manage',
    'attestation.copy': 'requirement.manage',
    'requirements.confirm': 'requirement.confirm',
    'fixCheck.confirm': 'requirement.confirm',
    'threats.triage': 'threat.triage',
    'review.confirm': 'threat.triage',
    'suppressions.unhide': 'threat.triage',
    'acceptance.request': 'risk.request',
    'acceptance.decide': 'risk.approve',
    'acceptance.revoke': 'risk.revoke',
    'override.breakglass': 'override.request',
    'override.confirm': 'override.confirm',
    'posture.get': 'posture.read',
    'posture.drill': 'posture.read',
    'release.report': 'posture.read',
    'posture.controls': 'posture.read',
    'posture.controlDrill': 'posture.read',
    'inbox.list': 'inbox.read',
    'inbox.decide': 'inbox.decide',
    'suppressions.list': 'suppression.manage',
    'suppressions.create': 'suppression.manage',
    'suppressions.revoke': 'suppression.manage',
    'admin.seed': 'admin.manage',
    'admin.setupStatus': 'admin.manage',
    'admin.championGroupStatus': 'admin.manage',
    'admin.getPolicy': 'admin.manage',
    'admin.setPolicy': 'admin.manage',
    'admin.roles': 'admin.manage',
    'admin.warnOnly': 'admin.manage',
    'admin.warnOnlyEnd': 'admin.manage',
    'admin.purgeProject': 'admin.manage',
    'admin.resumeReviews': 'admin.manage',
    'admin.runs': 'admin.manage',
    'admin.usage': 'admin.manage',
    'admin.setNotifications': 'admin.manage',
    'admin.getHouseRules': 'admin.manage',
    'admin.setHouseRules': 'admin.manage',
    'admin.installGate': 'admin.manage',
    'admin.projectStatuses': 'admin.manage',
    'ledger.verify': 'admin.manage',
    'ledger.export': 'admin.manage',
    'ledger.proof': 'admin.manage',
    'ledger.treeHead': 'admin.manage',
    'compliance.export': 'admin.manage',
    'keys.public': 'admin.manage',
    'keys.rotate': 'admin.manage',
    'keys.copied': 'admin.manage',
    'ci.tokens': 'admin.manage',
    'ci.createToken': 'admin.manage',
    'ci.revokeToken': 'admin.manage',
  },
  action: {
    'get-review': 'review.read',
    'get-security-requirements': 'review.read',
    'explain-threat': 'review.read',
    'check-change-risk': 'review.read',
    'release-readiness': 'posture.read',
    'posture-summary': 'posture.read',
    'get-review-context': 'review.read',
    'submit-threat-model': 'agent.submit',
    'start-review': 'review.run',
    'verify-requirement': 'requirement.manage',
    'get-merge-attestation': 'requirement.manage',
    'request-risk-acceptance': 'risk.request',
  },
} as const satisfies { resolver: Record<string, CapabilityId>; action: Record<string, CapabilityId> };

export type ResolverKey = keyof typeof ENDPOINTS.resolver;

/** Whether roles hold a capability (any one listed role is enough). */
export function can(roles: readonly Role[], capability: CapabilityId): boolean {
  const need = CAPABILITIES[capability].roles as readonly Role[];
  return roles.some((r) => need.includes(r));
}

/** The capability a resolver key needs, or undefined for a key the map does not know (which is refused). */
export const capabilityOfResolver = (key: string): CapabilityId | undefined => (ENDPOINTS.resolver as Record<string, CapabilityId>)[key];

/**
 * The Jira groups whose members hold `role` (tech_lead or champion): site-wide, or on one project's work items. A
 * project's groups add to the site's, so a central security team keeps its reach and a team's own champion gains
 * reach over that team's work only.
 */
export function roleGroups(policy: Pick<SitePolicy, 'techLeadGroup' | 'championGroup' | 'roleGroups'>, role: 'tech_lead' | 'champion', projectKey?: string): string[] {
  const base = role === 'champion' ? policy.championGroup : policy.techLeadGroup;
  const site = policy.roleGroups?.site?.[role] ?? [];
  const project = projectKey ? (policy.roleGroups?.projects?.[projectKey]?.[role] ?? []) : [];
  return [...new Set([base, ...site, ...project].filter((g) => g.trim().length > 0))];
}

/** Roles a Jira user's groups give them: site-wide, plus a project's own groups when `projectKey` is given. */
export function groupRoles(groups: readonly string[], policy: Pick<SitePolicy, 'techLeadGroup' | 'championGroup' | 'roleGroups'>, projectKey?: string): Role[] {
  const out: Role[] = [];
  if (roleGroups(policy, 'tech_lead', projectKey).some((g) => groups.includes(g))) out.push('tech_lead');
  if (roleGroups(policy, 'champion', projectKey).some((g) => groups.includes(g))) out.push('champion');
  return out;
}

/** The projects where a user's groups make them a champion through a project group only (not site-wide). */
export function projectChampionOf(groups: readonly string[], policy: Pick<SitePolicy, 'techLeadGroup' | 'championGroup' | 'roleGroups'>): string[] {
  if (roleGroups(policy, 'champion').some((g) => groups.includes(g))) return [];
  return Object.entries(policy.roleGroups?.projects ?? {})
    .filter(([, r]) => (r.champion ?? []).some((g) => groups.includes(g)))
    .map(([k]) => k)
    .sort();
}

export interface ApprovalRule {
  /** The least role that may approve; a champion or admin may always approve what a tech lead may. */
  approver: 'tech_lead' | 'champion';
  /** Different approvers needed, none of them the requester. */
  approvals: 1 | 2;
}

/**
 * Who approves a risk acceptance at this severity: the site's rule when it set one, else the default (a tech lead up
 * to `techLeadMaxSeverity` and below High, a security champion or admin above; one approval).
 */
export function approvalRuleFor(severity: Severity, policy: Pick<SitePolicy, 'techLeadMaxSeverity' | 'approvalRules'>): ApprovalRule {
  const set = policy.approvalRules?.[severity];
  if (set) return set;
  const champion = severityRank(severity) >= severityRank('High') || severityRank(severity) > severityRank(policy.techLeadMaxSeverity);
  return { approver: champion ? 'champion' : 'tech_lead', approvals: 1 };
}

/** Whether roles may approve under a rule: a champion or admin satisfies a tech-lead rule; only they satisfy a champion rule. */
export function satisfiesApprover(roles: readonly Role[], rule: ApprovalRule): boolean {
  if (roles.includes('champion') || roles.includes('admin')) return true;
  return rule.approver === 'tech_lead' && roles.includes('tech_lead');
}

/** docs/ROLES.md's permission table, generated from the map (a test keeps the document in step). */
export function permissionTableMarkdown(): string {
  const head = `| Capability | ${ROLES.map((r) => ROLE_LABELS[r].split(' (')[0]).join(' | ')} | Endpoints | Finer rule |`;
  const sep = `| --- | ${ROLES.map(() => ':---:').join(' | ')} | --- | --- |`;
  const rows = (Object.keys(CAPABILITIES) as CapabilityId[]).map((id) => {
    const c = CAPABILITIES[id] as Capability;
    const endpoints = [
      ...Object.entries(ENDPOINTS.resolver).filter(([, v]) => v === id).map(([k]) => `\`${k}\``),
      ...Object.entries(ENDPOINTS.action).filter(([, v]) => v === id).map(([k]) => `\`${k}\` (action)`),
    ].join(', ');
    return `| **${c.summary}** (\`${id}\`, ${c.scope === 'site' ? 'site' : 'work item'}) | ${ROLES.map((r) => (c.roles.includes(r) ? '✓' : '')).join(' | ')} | ${endpoints} | ${c.narrower ?? ''} |`;
  });
  return [head, sep, ...rows].join('\n');
}
