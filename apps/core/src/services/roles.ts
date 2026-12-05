import { groupRoles, projectChampionOf, type Role } from '@threatline/core';
import type { SitePolicy } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';

/** The project of a work item, read only when the site has project role groups (otherwise not needed). */
async function projectOf(deps: Pick<CoreDeps, 'jira'>, issueId: string, policy: SitePolicy): Promise<string | undefined> {
  if (!issueId || !policy.roleGroups?.projects || Object.keys(policy.roleGroups.projects).length === 0) return undefined;
  const issue = await deps.jira.issue(issueId);
  return issue.ok ? issue.value.project?.key : undefined;
}

/**
 * A caller's roles on one work item (docs/ROLES.md, core/rbac.ts): viewer always; developer = can edit it; tech_lead /
 * champion = member of a role group for the site or for this work item's project; admin = Jira administrator. Every
 * write re-checks on the server. Lookup failures grant nothing.
 */
export async function rolesOf(deps: Pick<CoreDeps, 'jira'>, accountId: string, issueId: string, policy: SitePolicy): Promise<Role[]> {
  const [edit, groups, admin, project] = await Promise.all([deps.jira.canEdit(accountId, issueId), deps.jira.groupsOf(accountId), deps.jira.isAdmin(accountId), projectOf(deps, issueId, policy)]);
  const roles: Role[] = ['viewer'];
  if (edit.ok && edit.value) roles.push('developer');
  roles.push(...groupRoles(groups.ok ? groups.value : [], policy, project));
  if (admin.ok && admin.value) roles.push('admin');
  return roles;
}

/** A caller's site-wide roles (no work item): the site's role groups and Jira admin; never developer. */
export async function siteRolesOf(deps: Pick<CoreDeps, 'jira'>, accountId: string, policy: SitePolicy): Promise<{ roles: Role[]; championProjects: string[] }> {
  if (!accountId) return { roles: ['viewer'], championProjects: [] };
  const [groups, admin] = await Promise.all([deps.jira.groupsOf(accountId), deps.jira.isAdmin(accountId)]);
  const g = groups.ok ? groups.value : [];
  const roles: Role[] = ['viewer', ...groupRoles(g, policy)];
  // A champion of some projects only is a champion on the site-wide surfaces that filter to those projects.
  const championProjects = projectChampionOf(g, policy);
  if (championProjects.length > 0 && !roles.includes('champion')) roles.push('champion');
  if (admin.ok && admin.value) roles.push('admin');
  return { roles, championProjects };
}

/**
 * Deciding threats that wait for a person is a security champion's job (separation of duties): admins are not enough.
 * With `issueId`, a champion of that work item's project counts too.
 */
export async function isChampion(deps: Pick<CoreDeps, 'jira'>, accountId: string, policy: SitePolicy, issueId?: string): Promise<boolean> {
  if (!accountId) return false;
  const [groups, project] = await Promise.all([deps.jira.groupsOf(accountId), issueId ? projectOf(deps, issueId, policy) : Promise.resolve(undefined)]);
  return groups.ok && groupRoles(groups.value, policy, project).includes('champion');
}

/**
 * Site-wide surfaces with no work item (the champion inbox): a champion (site-wide or of some project) or a Jira admin.
 * Lookup failures grant nothing.
 */
export async function isChampionOrAdmin(deps: Pick<CoreDeps, 'jira'>, accountId: string, policy: SitePolicy): Promise<boolean> {
  const { roles } = await siteRolesOf(deps, accountId, policy);
  return roles.includes('champion') || roles.includes('admin');
}
