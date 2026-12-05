import { describe, expect, it } from 'vitest';
import { approvalRuleFor, can, CAPABILITIES, DEFAULT_SITE_POLICY, ENDPOINTS, groupRoles, permissionTableMarkdown, projectChampionOf, ROLES, roleGroups, satisfiesApprover, whoMay, type CapabilityId } from '../src/index.js';

const policy = {
  ...DEFAULT_SITE_POLICY,
  techLeadGroup: 'leads',
  championGroup: 'appsec',
  roleGroups: { site: { champion: ['security-guild'] }, projects: { PAY: { champion: ['pay-champions'], tech_lead: ['pay-leads'] } } },
};

describe('role-based access control (core/rbac.ts, docs/ROLES.md)', () => {
  it('a role is held through the site groups everywhere, and a project group only on that project', () => {
    expect(roleGroups(policy, 'champion')).toEqual(['appsec', 'security-guild']);
    expect(roleGroups(policy, 'champion', 'PAY')).toEqual(['appsec', 'security-guild', 'pay-champions']);
    expect(groupRoles(['pay-champions'], policy, 'PAY')).toEqual(['champion']);
    expect(groupRoles(['pay-champions'], policy, 'OPS')).toEqual([]);
    expect(groupRoles(['pay-champions'], policy)).toEqual([]);
    expect(groupRoles(['security-guild', 'leads'], policy, 'OPS')).toEqual(['tech_lead', 'champion']);
    // A project champion is named with the projects; a site champion is not a "project" champion.
    expect(projectChampionOf(['pay-champions'], policy)).toEqual(['PAY']);
    expect(projectChampionOf(['appsec', 'pay-champions'], policy)).toEqual([]);
  });

  it('without extra groups, exactly the two policy groups', () => {
    expect(roleGroups(DEFAULT_SITE_POLICY, 'champion')).toEqual([DEFAULT_SITE_POLICY.championGroup]);
    expect(roleGroups({ ...DEFAULT_SITE_POLICY, championGroup: ' ' }, 'champion')).toEqual([]);
  });

  it('approval rules: the defaults are the long-standing ones, and a site can raise them (who, and two people)', () => {
    expect(approvalRuleFor('Low', DEFAULT_SITE_POLICY)).toEqual({ approver: 'tech_lead', approvals: 1 });
    expect(approvalRuleFor('High', DEFAULT_SITE_POLICY)).toEqual({ approver: 'champion', approvals: 1 });
    expect(approvalRuleFor('Medium', { ...DEFAULT_SITE_POLICY, techLeadMaxSeverity: 'Low' })).toEqual({ approver: 'champion', approvals: 1 });
    const strict = { ...DEFAULT_SITE_POLICY, approvalRules: { Critical: { approver: 'champion' as const, approvals: 2 as const }, Medium: { approver: 'champion' as const, approvals: 1 as const } } };
    expect(approvalRuleFor('Critical', strict)).toEqual({ approver: 'champion', approvals: 2 });
    expect(approvalRuleFor('Medium', strict).approver).toBe('champion');
    expect(satisfiesApprover(['viewer', 'tech_lead'], { approver: 'tech_lead', approvals: 1 })).toBe(true);
    expect(satisfiesApprover(['viewer', 'tech_lead'], { approver: 'champion', approvals: 1 })).toBe(false);
    expect(satisfiesApprover(['viewer', 'admin'], { approver: 'champion', approvals: 1 })).toBe(true);
  });

  it('can: any one listed role is enough; nothing grants a capability the map does not', () => {
    expect(can(['viewer'], 'review.read')).toBe(true);
    expect(can(['viewer'], 'review.run')).toBe(false);
    expect(can(['viewer', 'developer'], 'threat.triage')).toBe(false);
    expect(can(['viewer', 'champion'], 'threat.triage')).toBe(true);
    expect(can(['viewer', 'admin'], 'threat.triage')).toBe(false);
    expect(can(['viewer', 'champion'], 'admin.manage')).toBe(false);
    expect(whoMay('risk.approve')).toBe('a tech lead, a security champion or a Jira administrator');
    expect(whoMay('threat.triage')).toBe('a security champion');
  });

  it('every endpoint names a real capability, and every role in the map is a known role', () => {
    for (const cap of [...Object.values(ENDPOINTS.resolver), ...Object.values(ENDPOINTS.action)]) expect(CAPABILITIES[cap as CapabilityId], cap).toBeDefined();
    for (const c of Object.values(CAPABILITIES)) for (const r of c.roles) expect(ROLES).toContain(r);
    // Every capability is reachable from at least one endpoint (no dead grants).
    const used = new Set([...Object.values(ENDPOINTS.resolver), ...Object.values(ENDPOINTS.action)]);
    expect(Object.keys(CAPABILITIES).filter((c) => !used.has(c as CapabilityId))).toEqual([]);
  });

  it('the permission table lists every capability with its endpoints', () => {
    const t = permissionTableMarkdown();
    for (const id of Object.keys(CAPABILITIES)) expect(t).toContain(`\`${id}\``);
    expect(t).toContain('`override.confirm`');
  });
});
