// @vitest-environment jsdom
import './setup-dom.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEventLib from '@testing-library/user-event';
import axe from 'axe-core';
import { IssuePanel } from '../src/panel/IssuePanel.js';
import { mockAdminApi, mockApi } from '../src/mock-bridge.js';
import { AdminPage } from '../src/admin/AdminPage.js';
import { FIXTURES } from '../src/fixtures.js';
import type { PanelApi } from '../src/bridge.js';
import type { PanelDto } from '../src/types.js';

afterEach(cleanup);
const userEvent = userEventLib.setup({ delay: null });

const held = FIXTURES.verificationHeld!;
const reqId = held.requirements[0]!.id;
const withRoles = (roles: PanelDto['roles'], over: Partial<PanelApi> = {}): PanelApi => ({ ...mockApi('verificationHeld'), get: async () => ({ ...structuredClone(held), roles }), ...over });
async function open(api: PanelApi) {
  const r = render(<IssuePanel api={api} />);
  await waitFor(() => expect(screen.queryByText(/Loading the security review/)).toBeNull());
  await userEvent.click(screen.getByRole('tab', { name: /Requirements/ }));
  return r;
}

describe('separation of duties in the Requirements tab (docs/VERIFICATION.md)', () => {
  it('a requirement a developer verified says it waits for a champion; only a champion sees Confirm verified', async () => {
    await open(withRoles(['viewer', 'developer']));
    const line = screen.getByTestId(`verification-${reqId}`);
    expect(line.textContent).toContain('Waits for a champion');
    expect(line.textContent).toContain('counts towards Done once a security champion confirms it');
    expect(screen.queryByRole('button', { name: 'Confirm verified' })).toBeNull();
  });

  it('a champion confirms it in one click, and the panel says it now counts', async () => {
    const confirmVerification = vi.fn(async (id: string) => ({ ...held.requirements[0]!, id, confirmedBy: { accountId: 'champ', at: '2026-12-03T00:00:00.000Z' } }));
    const { container } = await open(withRoles(['viewer', 'developer', 'champion'], { confirmVerification }));
    await userEvent.click(screen.getByRole('button', { name: 'Confirm verified' }));
    expect(confirmVerification).toHaveBeenCalledWith(reqId);
    await waitFor(() => expect(screen.getByText('Confirmed. It now counts towards Done and merge.')).toBeTruthy());
    const results = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } });
    expect(results.violations.map((v) => v.id)).toEqual([]);
  });

  it('a confirmed requirement says so, and one with no hold shows nothing extra', async () => {
    const confirmed = { ...structuredClone(held), verdict: { ...held.verdict!, reasons: held.verdict!.reasons.filter((x) => x.code !== 'verification_unconfirmed') }, requirements: held.requirements.map((r, n) => (n === 0 ? { ...r, confirmedBy: { accountId: 'champ', at: '2026-12-03T00:00:00.000Z' } } : r)) };
    await open({ ...mockApi('verificationHeld'), get: async () => confirmed });
    expect(screen.queryByTestId(`verification-${reqId}`)).toBeNull();
    expect(screen.getByText('Confirmed by a security champion.')).toBeTruthy();
  });
});

describe('admin: who can clear the gate (separation of duties)', () => {
  it('on by default; an admin can turn it off, and the page says what that allows', async () => {
    const api = mockAdminApi();
    const setPolicy = vi.fn(api.setPolicy);
    render(<AdminPage section="roles" api={{ ...api, setPolicy }} />);
    const form = await screen.findByRole('form', { name: 'Who can clear the gate' });
    const box = within(form).getByRole('checkbox', { name: /counts only once a security champion confirms it/ }) as HTMLInputElement;
    expect(box.checked).toBe(true);
    expect(within(form).getByText(/including the developer it holds, or their coding agent/)).toBeTruthy();
    await userEvent.click(box);
    await userEvent.click(within(form).getByRole('button', { name: 'Save who can clear the gate' }));
    expect(setPolicy).toHaveBeenCalledWith(expect.objectContaining({ independentVerification: false }));
  });
});
