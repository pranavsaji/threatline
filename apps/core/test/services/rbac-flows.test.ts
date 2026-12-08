import { describe, expect, it } from 'vitest';
import { ok, type SitePolicy, type Verdict } from '@threatline/shared';
import { acceptanceDecide, acceptanceRequest, breakGlassOverride, overrideConfirm } from '../../src/resolvers/acceptances.js';
import { requirementsConfirm, requirementsSetStatus } from '../../src/resolvers/requirements.js';
import { adminSetPolicy } from '../../src/resolvers/admin.js';
import { adminRoles } from '../../src/resolvers/admin-roles.js';
import { suppressionsList } from '../../src/resolvers/suppressions.js';
import { inboxScope } from '../../src/resolvers/inbox.js';
import { panelGet } from '../../src/resolvers/panel.js';
import { rolesOf } from '../../src/services/roles.js';
import { jiraIssue, POLICY } from '../support/core-deps.js';
import { ADMIN, CHAMP, CHAMPIONS, DEV, ISSUE, LEADS, reviewed } from '../support/reviewed.js';

const CHAMP2 = 'acc-champ-2';
const ADMIN2 = 'acc-admin-2';
const PAYCHAMP = 'acc-pay-champ';
const as = (accountId: string, issueId = ISSUE) => ({ accountId, issueId });
const reason = 'Ship behind the feature flag; the HMAC check lands next sprint.';
const groups = { [DEV]: [LEADS], [CHAMP]: [CHAMPIONS], [CHAMP2]: [CHAMPIONS], [PAYCHAMP]: ['pay-champions'] };
async function setup(policy: Partial<SitePolicy> = {}) {
  const r = await reviewed({ groups });
  r.t.jira.isAdmin = async (id) => ok(id === ADMIN || id === ADMIN2);
  const base = (await r.t.deps.config.site()) as { ok: true; value: SitePolicy };
  await r.t.deps.config.setSite({ ...base.value, ...policy });
  const verdict = () => (r.t.verdicts._written.get(ISSUE) as Verdict).state;
  const ledger = async () => ((await r.t.deps.ledger.all()) as { ok: true; value: Array<{ eventType: string; actor: string; payload: Record<string, unknown> }> }).value;
  return { ...r, verdict, ledger };
}

describe('approval rules (docs/ROLES.md): who approves each severity, and two different approvers where the site asks', () => {
  it('with two approvers required, the first approval is recorded and waits; the same person cannot count twice; a second champion makes it take effect', async () => {
    const s = await setup({ approvalRules: { High: { approver: 'champion', approvals: 2 } } });
    const asked = await acceptanceRequest(s.t.deps, as(DEV), { requirementId: s.req.id, reason, controls: 'Feature flag off for EU merchants', expiryDays: 30 });
    if ('error' in asked) throw new Error(JSON.stringify(asked));
    expect(await acceptanceDecide(s.t.deps, as(CHAMP), { acceptanceId: asked.acceptanceId, decision: 'approve' })).toMatchObject({ state: 'pending' });
    expect(s.verdict()).toBe('block');
    expect(await acceptanceDecide(s.t.deps, as(CHAMP), { acceptanceId: asked.acceptanceId, decision: 'approve' })).toMatchObject({ error: 'conflict' });
    // A tech lead does not satisfy a champion rule, even as the second approver.
    expect(await acceptanceDecide(s.t.deps, as(DEV), { acceptanceId: asked.acceptanceId, decision: 'approve' })).toMatchObject({ error: 'forbidden' });
    expect(await acceptanceDecide(s.t.deps, as(CHAMP2), { acceptanceId: asked.acceptanceId, decision: 'approve' })).toMatchObject({ state: 'active' });
    expect(s.verdict()).toBe('pass');
    expect((await s.ledger()).filter((e) => e.eventType === 'acceptance.approved').map((e) => e.actor)).toEqual([CHAMP, CHAMP2]);
  });

  it('by default one champion approval still suffices (nothing changes for a site that sets no rules)', async () => {
    const s = await setup();
    const asked = await acceptanceRequest(s.t.deps, as(DEV), { requirementId: s.req.id, reason, controls: 'Feature flag off for EU merchants', expiryDays: 30 });
    if ('error' in asked) throw new Error('request');
    expect(await acceptanceDecide(s.t.deps, as(CHAMP), { acceptanceId: asked.acceptanceId, decision: 'approve' })).toMatchObject({ state: 'active' });
    expect(s.verdict()).toBe('pass');
  });

  it('security: a site cannot let a tech lead approve High or Critical; a role or approval change is ledgered with its old and new values', async () => {
    const s = await setup();
    const policy = ((await s.t.deps.config.site()) as { ok: true; value: SitePolicy }).value;
    expect(await adminSetPolicy(s.t.deps, { accountId: ADMIN }, { policy: { ...policy, approvalRules: { Critical: { approver: 'tech_lead', approvals: 1 } } } })).toMatchObject({
      error: 'validation',
      message: 'Critical risk acceptances always need a security champion.',
    });
    const next = { ...policy, roleGroups: { projects: { PAY: { champion: ['pay-champions'] } } } };
    expect(await adminSetPolicy(s.t.deps, { accountId: ADMIN }, { policy: next })).toMatchObject({ policy: { roleGroups: { projects: { PAY: { champion: ['pay-champions'] } } } } });
    const changed = (await s.ledger()).filter((e) => e.eventType === 'policy.changed').at(-1)!;
    expect(changed).toMatchObject({ actor: ADMIN, payload: { fields: ['roleGroups'], changes: { roleGroups: { from: null, to: { projects: { PAY: { champion: ['pay-champions'] } } } } } } });
  });

  it('security: a project’s own blocking level is ledgered with its old and new values (loosening a gate leaves a trail)', async () => {
    const s = await setup();
    const policy = ((await s.t.deps.config.site()) as { ok: true; value: SitePolicy }).value;
    expect(await adminSetPolicy(s.t.deps, { accountId: ADMIN }, { policy: { ...policy, projectBlockAt: { PAY: 'Critical' } } })).toMatchObject({ policy: { projectBlockAt: { PAY: 'Critical' } } });
    const changed = (await s.ledger()).filter((e) => e.eventType === 'policy.changed').at(-1)!;
    expect(changed).toMatchObject({ actor: ADMIN, payload: { fields: ['projectBlockAt'], changes: { projectBlockAt: { from: null, to: { PAY: 'Critical' } } } } });
    expect(await adminSetPolicy(s.t.deps, { accountId: ADMIN }, { policy: { ...policy, projectBlockAt: { pay: 'Low' } as never } })).toMatchObject({ error: 'validation' });
  });
});

describe('two-person break-glass (docs/ROLES.md)', () => {
  it('the admin’s override is a request until a different champion or admin confirms it; then it lifts the gate', async () => {
    const s = await setup({ breakGlassApprovals: 2 });
    const asked = await breakGlassOverride(s.t.deps, as(ADMIN), { reason: 'Payment outage fix must ship tonight; owner on call.', hours: 4 });
    expect(asked).toMatchObject({ pending: true, requestId: expect.stringMatching(/^bg_/) });
    if (!('requestId' in asked)) throw new Error('no request');
    expect(s.verdict()).toBe('block');
    const panel = await panelGet(s.t.deps, as(CHAMP));
    if ('error' in panel) throw new Error('panel');
    expect(panel.breakGlassPending).toEqual([expect.objectContaining({ requestId: asked.requestId, requestedBy: ADMIN, hours: 4 })]);
    // Not the requester, and not someone without the role.
    expect(await overrideConfirm(s.t.deps, as(ADMIN), { requestId: asked.requestId })).toMatchObject({ error: 'forbidden' });
    expect(await overrideConfirm(s.t.deps, as(DEV), { requestId: asked.requestId })).toMatchObject({ error: 'forbidden' });
    expect(await overrideConfirm(s.t.deps, as(CHAMP), { requestId: asked.requestId })).toMatchObject({ until: expect.any(String) });
    expect((await s.ledger()).find((e) => e.eventType === 'override.breakglass')).toMatchObject({ actor: CHAMP, payload: { requestedBy: ADMIN, requestId: asked.requestId } });
    // Confirmed once: nothing left to confirm.
    expect(await overrideConfirm(s.t.deps, as(ADMIN2), { requestId: asked.requestId })).toMatchObject({ error: 'not_found' });
  });

  it('a request nobody confirms within 24 hours lapses; with one person (the default) the override applies at once', async () => {
    const s = await setup({ breakGlassApprovals: 2 });
    const asked = await breakGlassOverride(s.t.deps, as(ADMIN), { reason: 'Payment outage fix must ship tonight; owner on call.', hours: 4 });
    if (!('requestId' in asked)) throw new Error('no request');
    s.t.clock.advance(25 * 3_600_000);
    expect(await overrideConfirm(s.t.deps, as(CHAMP), { requestId: asked.requestId })).toMatchObject({ error: 'not_found' });
    const one = await setup();
    expect(await breakGlassOverride(one.t.deps, as(ADMIN), { reason: 'Payment outage fix must ship tonight; owner on call.', hours: 4 })).toMatchObject({ until: expect.any(String) });
  });
});

describe('roles per project (docs/ROLES.md)', () => {
  it("a project's own champion is a champion on that project's work items only", async () => {
    const s = await setup({ roleGroups: { projects: { PAY: { champion: ['pay-champions'] } } } });
    const policy = ((await s.t.deps.config.site()) as { ok: true; value: SitePolicy }).value;
    expect(await rolesOf(s.t.deps, PAYCHAMP, ISSUE, policy)).toContain('champion');
    s.t.jira.issue = async (id) => ok(jiraIssue({ id, key: 'OPS-3', project: { id: '9', key: 'OPS' } }));
    expect(await rolesOf(s.t.deps, PAYCHAMP, ISSUE, policy)).not.toContain('champion');
  });

  it('a PAY champion confirms a developer’s verification on PAY, as a site champion would', async () => {
    const s = await setup({ roleGroups: { projects: { PAY: { champion: ['pay-champions'] } } }, independentVerification: true });
    (s.t.deps.clock as unknown as { set(iso: string): void }).set('2026-12-05T12:00:00Z');
    await requirementsSetStatus(s.t.deps, as(DEV), { requirementId: s.req.id, status: 'Verified', evidence: { kind: 'pr', ref: 'https://bitbucket.org/acme/payments/pull-requests/7' } });
    expect(await requirementsConfirm(s.t.deps, as(PAYCHAMP), { requirementId: s.req.id })).toMatchObject({ status: 'Verified', confirmedBy: { accountId: PAYCHAMP } });
  });

  it('security: a project champion manages no site-wide suppression rule, and decides no other project’s inbox item', async () => {
    const s = await setup({ roleGroups: { projects: { PAY: { champion: ['pay-champions'] } } } });
    expect(await suppressionsList(s.t.deps, { accountId: PAYCHAMP })).toMatchObject({ error: 'forbidden' });
    expect(await suppressionsList(s.t.deps, { accountId: CHAMP })).not.toMatchObject({ error: 'forbidden' });
    // The inbox's scope: a PAY champion sees and decides PAY only; a site champion every Threatline project; a Jira
    // admin sees everything but decides nothing (separation of duties).
    const policy = ((await s.t.deps.config.site()) as { ok: true; value: SitePolicy }).value;
    await s.t.deps.config.setSite({ ...policy, enabledProjects: ['PAY', 'OPS'] });
    expect(await inboxScope(s.t.deps, { accountId: PAYCHAMP }, true)).toEqual({ enabledProjects: ['PAY'], projects: ['PAY'] });
    expect(await inboxScope(s.t.deps, { accountId: PAYCHAMP })).toEqual({ enabledProjects: ['PAY'], projects: ['PAY'] });
    expect(await inboxScope(s.t.deps, { accountId: CHAMP }, true)).toEqual({ enabledProjects: ['PAY', 'OPS'] });
    expect(await inboxScope(s.t.deps, { accountId: ADMIN })).toEqual({ enabledProjects: ['PAY', 'OPS'] });
    expect(await inboxScope(s.t.deps, { accountId: ADMIN }, true)).toMatchObject({ error: 'forbidden' });
    expect(await inboxScope(s.t.deps, { accountId: DEV })).toMatchObject({ error: 'forbidden' });
  });

  it('the admin roles view lists each role’s groups (site and project) with their members, every capability and the approval rules', async () => {
    const s = await setup({ roleGroups: { projects: { PAY: { champion: ['pay-champions'] } } }, approvalRules: { Critical: { approver: 'champion', approvals: 2 } } });
    s.t.jira.groupMembers = async (name) => ok({ total: 1, members: [{ accountId: `m-${name}`, displayName: `Member of ${name}` }] });
    const r = await adminRoles(s.t.deps, { accountId: ADMIN });
    if ('error' in r) throw new Error('roles');
    const champion = r.roles.find((x) => x.role === 'champion')!;
    expect(champion.groups).toEqual([
      { name: POLICY.championGroup, scope: 'site', members: { total: 1, sample: [{ accountId: `m-${POLICY.championGroup}`, displayName: `Member of ${POLICY.championGroup}` }] } },
      { name: 'pay-champions', scope: { project: 'PAY' }, members: { total: 1, sample: [{ accountId: 'm-pay-champions', displayName: 'Member of pay-champions' }] } },
    ]);
    expect(r.approvals.find((a) => a.severity === 'Critical')).toEqual({ severity: 'Critical', rule: { approver: 'champion', approvals: 2 }, custom: true });
    expect(r.capabilities.find((c) => c.id === 'threat.triage')).toMatchObject({ roles: ['champion'], endpoints: expect.arrayContaining(['threats.triage']) });
    expect(await adminRoles(s.t.deps, { accountId: CHAMP })).toMatchObject({ error: 'forbidden' });
  });
});
