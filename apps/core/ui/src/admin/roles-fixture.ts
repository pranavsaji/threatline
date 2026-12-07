import type { RolesDto } from '../types.js';

/** What `admin.roles` answers on a demo site: for the local preview and the UI tests (the live page reads the server). */
export const ROLES_FIXTURE: RolesDto = {
  roles: [
    { role: 'viewer', label: 'Viewer (can see the work item)', source: 'Jira: Browse projects permission on the work item', groups: [] },
    { role: 'developer', label: 'Developer (can edit the work item)', source: 'Jira: Edit issues permission on the work item', groups: [] },
    {
      role: 'tech_lead',
      label: 'Tech lead (a tech lead group)',
      source: 'Jira groups set in Threatline (site-wide or per project)',
      groups: [{ name: 'threatline-tech-leads', scope: 'site', members: { total: 2, sample: [{ accountId: 'acc-1', displayName: 'Priya Natarajan' }, { accountId: 'acc-2', displayName: 'Tomás Ruiz' }] } }],
    },
    {
      role: 'champion',
      label: 'Security champion (a champion group)',
      source: 'Jira groups set in Threatline (site-wide or per project)',
      groups: [
        { name: 'threatline-security-champions', scope: 'site', members: { total: 1, sample: [{ accountId: 'acc-3', displayName: 'Amara Okafor' }] } },
        { name: 'pay-champions', scope: { project: 'PAY' }, members: null },
      ],
    },
    { role: 'admin', label: 'Jira administrator', source: 'Jira: Administer Jira global permission', groups: [] },
  ],
  capabilities: [
    { id: 'review.read', summary: 'See the review, threats, requirements, history and what-if', scope: 'work_item', roles: ['viewer', 'developer', 'tech_lead', 'champion', 'admin'], endpoints: ['panel.get'] },
    { id: 'requirement.manage', summary: 'Create requirement sub-tasks, change a requirement’s status, publish the threat model, copy a merge attestation', scope: 'work_item', roles: ['developer'], narrower: 'Not applicable needs a security champion.', endpoints: ['requirements.setStatus'] },
    { id: 'threat.triage', summary: 'Accept, dismiss, edit or merge threats; confirm a review held for a champion', scope: 'work_item', roles: ['champion'], endpoints: ['threats.triage'] },
    { id: 'risk.approve', summary: 'Approve or reject a risk acceptance', scope: 'work_item', roles: ['tech_lead', 'champion', 'admin'], narrower: 'Per the approval rules; never the requester.', endpoints: ['acceptance.decide'] },
    { id: 'override.request', summary: 'Use a break-glass override (at most 72 hours, written reason)', scope: 'work_item', roles: ['admin'], endpoints: ['override.breakglass'] },
    { id: 'admin.manage', summary: 'Site policy, roles, projects, budgets, keys, CI tokens, ledger export and verification, demo data', scope: 'site', roles: ['admin'], endpoints: ['admin.setPolicy'] },
  ],
  approvals: [
    { severity: 'Critical', rule: { approver: 'champion', approvals: 2 }, custom: true },
    { severity: 'High', rule: { approver: 'champion', approvals: 1 }, custom: false },
    { severity: 'Medium', rule: { approver: 'tech_lead', approvals: 1 }, custom: false },
    { severity: 'Low', rule: { approver: 'tech_lead', approvals: 1 }, custom: false },
  ],
  breakGlassApprovals: 1,
  enabledProjects: ['PAY', 'SEC'],
};
