import { approvalRuleFor, CAPABILITIES, ENDPOINTS, ROLE_LABELS, ROLES, roleGroups, type ApprovalRule, type Capability, type CapabilityId, type Role } from '@threatline/core';
import { SEVERITIES, type Severity } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';
import { requireAdmin } from './admin.js';
import type { ApiError } from './errors.js';

export interface GroupDto {
  name: string;
  /** Where it applies: the whole site, or one project's work items. */
  scope: 'site' | { project: string };
  /** null when Jira could not list the members (the group may not exist, or the lookup was refused). */
  members: { total: number; sample: Array<{ accountId: string; displayName: string }> } | null;
}

export interface RolesDto {
  roles: Array<{ role: Role; label: string; source: string; groups: GroupDto[] }>;
  capabilities: Array<{ id: CapabilityId; summary: string; scope: 'site' | 'work_item'; roles: Role[]; narrower?: string; endpoints: string[] }>;
  approvals: Array<{ severity: Severity; rule: ApprovalRule; custom: boolean }>;
  breakGlassApprovals: 1 | 2;
  enabledProjects: string[];
}

const SOURCE: Record<Role, string> = {
  viewer: 'Jira: Browse projects permission on the work item',
  developer: 'Jira: Edit issues permission on the work item',
  tech_lead: 'Jira groups set in Threatline (site-wide or per project)',
  champion: 'Jira groups set in Threatline (site-wide or per project)',
  admin: 'Jira: Administer Jira global permission',
};

/**
 * `admin.roles` (docs/ROLES.md): who holds which role and what each role may do, for the admin page's Roles section.
 * Read-only; roles are changed by editing the groups in the site policy (`admin.setPolicy`, ledgered as policy.changed)
 * and group membership in Atlassian administration. Jira administrators only.
 */
export async function adminRoles(deps: CoreDeps, a: { accountId: string }): Promise<RolesDto | ApiError> {
  const denied = await requireAdmin(deps, a);
  if (denied) return denied;
  const policy = await deps.config.site();
  if (!policy.ok) return { error: 'unavailable' };
  const p = policy.value;
  const members = new Map<string, GroupDto['members']>();
  const lookup = async (name: string): Promise<GroupDto['members']> => {
    if (members.has(name)) return members.get(name)!;
    const r = deps.jira.groupMembers ? await deps.jira.groupMembers(name) : null;
    const out = r && r.ok ? { total: r.value.total, sample: r.value.members.slice(0, 20) } : null;
    members.set(name, out);
    return out;
  };
  const groupsOf = async (role: 'tech_lead' | 'champion'): Promise<GroupDto[]> => {
    const site = roleGroups(p, role);
    const projects = Object.entries(p.roleGroups?.projects ?? {}).flatMap(([project, r]) => (r[role] ?? []).map((name) => ({ name, project })));
    return [
      ...(await Promise.all(site.map(async (name) => ({ name, scope: 'site' as const, members: await lookup(name) })))),
      ...(await Promise.all(projects.map(async (g) => ({ name: g.name, scope: { project: g.project }, members: await lookup(g.name) })))),
    ];
  };
  const roles = await Promise.all(
    ROLES.map(async (role) => ({ role, label: ROLE_LABELS[role], source: SOURCE[role], groups: role === 'tech_lead' || role === 'champion' ? await groupsOf(role) : [] })),
  );
  const capabilities = (Object.keys(CAPABILITIES) as CapabilityId[]).map((id) => {
    const c = CAPABILITIES[id] as Capability;
    return {
      id,
      summary: c.summary,
      scope: c.scope,
      roles: [...c.roles],
      ...(c.narrower ? { narrower: c.narrower } : {}),
      endpoints: [...Object.entries(ENDPOINTS.resolver).filter(([, v]) => v === id).map(([k]) => k), ...Object.entries(ENDPOINTS.action).filter(([, v]) => v === id).map(([k]) => `${k} (Rovo/MCP)`)],
    };
  });
  const approvals = [...SEVERITIES].reverse().map((severity) => ({ severity, rule: approvalRuleFor(severity, p), custom: Boolean(p.approvalRules?.[severity]) }));
  return { roles, capabilities, approvals, breakGlassApprovals: p.breakGlassApprovals ?? 1, enabledProjects: p.enabledProjects };
}
