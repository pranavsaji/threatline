// @vitest-environment jsdom
import './setup-dom.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEventLib from '@testing-library/user-event';
import axe from 'axe-core';
import { IssuePanel } from '../src/panel/IssuePanel.js';
import { AdminPage } from '../src/admin/AdminPage.js';
import { mockAdminApi, mockApi } from '../src/mock-bridge.js';
import { FIXTURES } from '../src/fixtures.js';
import type { PanelApi } from '../src/bridge.js';
import type { PanelDto } from '../src/types.js';

afterEach(cleanup);
const userEvent = userEventLib.setup({ delay: null });
const noContrast = { rules: { 'color-contrast': { enabled: false } } };

async function openAcceptances(api: PanelApi) {
  const r = render(<IssuePanel api={api} />);
  await waitFor(() => expect(screen.queryByText(/Loading the security review/)).toBeNull());
  await userEvent.click(screen.getByRole('tab', { name: /Acceptances/ }));
  return r;
}

describe('panel: two-person break-glass and two approvers (docs/ROLES.md)', () => {
  it('a waiting override shows its reason and lets a champion confirm it; a refusal is shown', async () => {
    const confirmOverride = vi.fn(async () => ({ entryHash: 'b'.repeat(64), until: '2026-12-05T22:20:00.000Z' }));
    const { container } = await openAcceptances({ ...mockApi('breakGlassPending'), confirmOverride });
    const box = screen.getByTestId('breakglass-pending');
    expect(box.textContent).toContain('waiting for a second person');
    expect(box.textContent).toContain('Payment outage fix must ship tonight');
    await userEvent.click(within(box).getByRole('button', { name: 'Confirm override' }));
    expect(confirmOverride).toHaveBeenCalledWith('bg_00000000-0000-4000-8000-000000000001');
    await waitFor(() => expect(within(box).getByText(/Confirmed\. The gate is overridden until 2026-12-05 22:20 UTC/)).toBeTruthy());
    expect((await axe.run(container, noContrast)).violations.map((v) => v.id)).toEqual([]);

    cleanup();
    await openAcceptances({ ...mockApi('breakGlassPending'), confirmOverride: async () => ({ error: 'forbidden', message: 'A second person must confirm a break-glass override: not the one who asked for it.' }) });
    await userEvent.click(within(screen.getByTestId('breakglass-pending')).getByRole('button', { name: 'Confirm override' }));
    await waitFor(() => expect(screen.getByRole('alert').textContent).toMatch(/not the one who asked for it/));
  });

  it('the requester, or someone without the role, sees the request but no Confirm button', async () => {
    const dto = { ...structuredClone(FIXTURES.breakGlassPending!), viewerAccountId: 'acc-admin', roles: ['viewer', 'admin'] as PanelDto['roles'] };
    await openAcceptances({ ...mockApi('breakGlassPending'), get: async () => dto });
    expect(screen.getByTestId('breakglass-pending').textContent).toContain('by you');
    expect(screen.queryByRole('button', { name: 'Confirm override' })).toBeNull();
  });

  it('an acceptance needing two approvers says how many it has, and a second approval reports that it still waits when it does', async () => {
    const decideAcceptance = vi.fn(async () => ({ state: 'active' as const, entryHash: 'c'.repeat(64) }));
    await openAcceptances({ ...mockApi('twoApprovals'), decideAcceptance });
    expect(screen.getByText(/1 of 2 approvals/)).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(decideAcceptance).toHaveBeenCalledWith('acc_two', 'approve', undefined);
    // The one who already approved does not get the button again.
    cleanup();
    const mine = { ...structuredClone(FIXTURES.twoApprovals!), viewerAccountId: 'acc-champ' };
    await openAcceptances({ ...mockApi('twoApprovals'), get: async () => mine });
    expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull();
  });
});

describe('admin: who can do what (docs/ROLES.md)', () => {
  async function section() {
    const api = mockAdminApi();
    const setPolicy = vi.fn(api.setPolicy);
    const r = render(<AdminPage section="roles" api={{ ...api, setPolicy }} />);
    await screen.findByRole('list', { name: 'Roles and their groups' });
    return { ...r, setPolicy };
  }

  it('lists each role’s groups with their members, and the permission table', async () => {
    const { container } = await section();
    const roles = screen.getByRole('list', { name: 'Roles and their groups' });
    expect(roles.textContent).toContain('threatline-security-champions (whole site): 1 member: Amara Okafor');
    expect(roles.textContent).toContain('pay-champions (project PAY): members could not be listed');
    const table = screen.getByRole('region', { name: /Who can do what/ });
    const row = within(table).getByRole('rowheader', { name: /Accept, dismiss, edit or merge threats/ }).closest('tr')!;
    expect(within(row).getAllByLabelText('yes')).toHaveLength(1);
    expect((await axe.run(container, noContrast)).violations.map((v) => v.id)).toEqual([]);
  });

  it('saves a project’s own champions, and approval rules (High and Critical can only be champions; two people; two-person break-glass)', async () => {
    const { setPolicy } = await section();
    const groups = screen.getByRole('form', { name: 'More role groups' });
    const pay = within(groups).getByRole('textbox', { name: /^PAY: security champion groups/ });
    await userEvent.type(pay, 'pay-champions, pay-security');
    await userEvent.click(within(groups).getByRole('button', { name: 'Save role groups' }));
    await waitFor(() => expect(setPolicy).toHaveBeenCalledWith(expect.objectContaining({ roleGroups: { projects: { PAY: { champion: ['pay-champions', 'pay-security'] } } } })));

    const rules = screen.getByRole('form', { name: 'Approval rules' });
    const critical = within(rules).getByRole('combobox', { name: 'Critical: approved by' }) as HTMLSelectElement;
    expect([...critical.options].map((o) => o.value)).toEqual(['champion']);
    expect([...(within(rules).getByRole('combobox', { name: 'Low: approved by' }) as HTMLSelectElement).options].map((o) => o.value)).toEqual(['tech_lead', 'champion']);
    await userEvent.selectOptions(within(rules).getByRole('combobox', { name: 'Critical: approvals needed' }), '2');
    await userEvent.selectOptions(within(rules).getByRole('combobox', { name: 'Break-glass overrides' }), '2');
    await userEvent.click(within(rules).getByRole('button', { name: 'Save approval rules' }));
    await waitFor(() => expect(setPolicy).toHaveBeenLastCalledWith(expect.objectContaining({ approvalRules: { Critical: { approver: 'champion', approvals: 2 } }, breakGlassApprovals: 2 })));
  });

  it('a project can block at its own level; choosing the site’s level stores nothing for it', async () => {
    const { setPolicy } = await section();
    const form = screen.getByRole('form', { name: 'Severity policy' });
    const pay = within(form).getByRole('combobox', { name: 'PAY: block at or above' }) as HTMLSelectElement;
    expect(pay.value).toBe('');
    await userEvent.selectOptions(pay, 'Critical');
    await userEvent.click(within(form).getByRole('button', { name: 'Save severity policy' }));
    await waitFor(() => expect(setPolicy).toHaveBeenLastCalledWith(expect.objectContaining({ projectBlockAt: { PAY: 'Critical' } })));
    await userEvent.selectOptions(pay, '');
    await userEvent.click(within(form).getByRole('button', { name: 'Save severity policy' }));
    await waitFor(() => expect(setPolicy).toHaveBeenLastCalledWith(expect.objectContaining({ projectBlockAt: undefined })));
  });
});
