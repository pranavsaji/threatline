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

describe('a champion who verified and confirmed their own requirement (docs/VERIFICATION.md)', () => {
  const at = '2026-12-05T00:00:00.000Z';
  const noHold = { ...held.verdict!, reasons: held.verdict!.reasons.filter((x) => x.code !== 'verification_unconfirmed') };
  const verifiedBy = (who: string, over: Partial<PanelDto> = {}): PanelDto => ({
    ...structuredClone(held),
    roles: ['viewer', 'developer', 'champion'],
    viewerAccountId: 'acc-champ',
    requirements: held.requirements.map((r, n) => (n === 0 ? { ...r, verifiedBy: who, confirmedBy: { accountId: 'acc-champ', at } } : r)),
    verdict: noHold,
    ...over,
  });

  it('says so in plain words, instead of the usual confirmed line', async () => {
    await open({ ...mockApi('verificationHeld'), get: async () => verifiedBy('acc-champ') });
    expect(screen.getByText('Verified and confirmed by the same champion.')).toBeTruthy();
    expect(screen.queryByText('Confirmed by a security champion.')).toBeNull();
  });

  it('a different champion confirming a developer keeps the usual line', async () => {
    await open({ ...mockApi('verificationHeld'), get: async () => verifiedBy('acc-dev') });
    expect(screen.getByText('Confirmed by a security champion.')).toBeTruthy();
    expect(screen.queryByText(/same champion/)).toBeNull();
  });

  it('with a second champion required, the verifier is not offered Confirm verified, and the line says why it waits', async () => {
    const own = verifiedBy('acc-champ', { verdict: held.verdict, requireSecondChampion: true });
    const { container } = await open({ ...mockApi('verificationHeld'), get: async () => own });
    const line = screen.getByTestId(`verification-${reqId}`);
    expect(line.textContent).toContain('Waits for a champion');
    expect(line.textContent).toContain('This site needs a second champion');
    expect(line.textContent).toContain('Verified and confirmed by the same champion, which this site does not count.');
    expect(screen.queryByRole('button', { name: 'Confirm verified' })).toBeNull();
    const results = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } });
    expect(results.violations.map((v) => v.id)).toEqual([]);
  });

  it('with a second champion required, another champion is offered Confirm verified', async () => {
    const other = verifiedBy('acc-champ', { verdict: held.verdict, requireSecondChampion: true, viewerAccountId: 'acc-champ-2' });
    await open({ ...mockApi('verificationHeld'), get: async () => other });
    expect(screen.getByRole('button', { name: 'Confirm verified' })).toBeTruthy();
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

  it("a champion's own verification needing a second champion is off by default, and an admin can turn it on", async () => {
    const api = mockAdminApi();
    const setPolicy = vi.fn(api.setPolicy);
    render(<AdminPage section="roles" api={{ ...api, setPolicy }} />);
    const form = await screen.findByRole('form', { name: 'Who can clear the gate' });
    const box = within(form).getByRole('checkbox', { name: "A champion's own verification needs a second champion" }) as HTMLInputElement;
    expect(box.checked).toBe(false);
    await userEvent.click(box);
    await userEvent.click(within(form).getByRole('button', { name: 'Save who can clear the gate' }));
    expect(setPolicy).toHaveBeenCalledWith(expect.objectContaining({ independentVerification: true, requireSecondChampion: true }));
  });
});
