// @vitest-environment jsdom
import './setup-dom.js';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEventLib from '@testing-library/user-event';
import axe from 'axe-core';
import { HouseRules } from '../src/panel/HouseRules.js';
import type { PanelDto } from '../src/types.js';

afterEach(cleanup);
const userEvent = userEventLib.setup({ delay: null });

const results: NonNullable<PanelDto['houseRules']>['results'] = [
  { ruleId: 'R1', rule: 'Every new service authenticates its callers.', status: 'met', quote: 'The agent service authenticates users with the existing session token.', factId: 'f2', reason: 'Uses the session token.' },
  { ruleId: 'R2', rule: 'Refunds above $50 need a second human approval.', status: 'not_met', quote: 'The agent can issue refunds up to $200 through the Stripe payment API.', factId: 'f2', reason: 'The agent refunds up to $200 alone.' },
  { ruleId: 'R3', rule: 'Mobile apps never store secrets on the device.', status: 'unclear', reason: 'Device storage is not described.', question: 'Does the mobile app keep any token on the device?' },
  { ruleId: 'R4', rule: 'Batch jobs run under a named service account.', status: 'not_applicable', reason: 'No batch job.' },
];

describe('house rules in the panel (docs/HOUSE_RULES.md)', () => {
  it('opens when a rule needs attention: not met and unclear first, with the quote, the reason and the question; information only', async () => {
    const { container } = render(<HouseRules houseRules={{ results }} />);
    const section = screen.getByRole('region', { name: 'House rules' });
    expect(within(section).getByText('1 not met, 1 unclear, 1 met, 1 not applicable')).toBeTruthy();
    expect(within(section).getByText(/they do not block Done or merge/)).toBeTruthy();
    const items = within(section).getAllByRole('listitem');
    expect(items.map((i) => i.textContent?.slice(0, 20))).toEqual(['Not metR2: Refunds a', 'UnclearR3: Mobile ap', 'MetR1: Every new ser', 'Not applicableR4: Ba']);
    expect(items[0]!.textContent).toContain('“The agent can issue refunds up to $200 through the Stripe payment API.”');
    expect(items[1]!.textContent).toContain('Question for the author: Does the mobile app keep any token on the device?');
    expect((await axe.run(container)).violations).toEqual([]);
    await userEvent.click(within(section).getByRole('button', { name: 'Hide' }));
    expect(within(section).queryAllByRole('listitem')).toHaveLength(0);
  });

  it('starts closed when every rule is met or not applicable; a viewer who cannot open every source sees only rules and results', async () => {
    render(<HouseRules houseRules={{ results: [{ ruleId: 'R1', rule: 'Every new service authenticates its callers.', status: 'met', reason: '' }], detailsHidden: true }} />);
    const section = screen.getByRole('region', { name: 'House rules' });
    expect(within(section).queryAllByRole('listitem')).toHaveLength(0);
    await userEvent.click(within(section).getByRole('button', { name: 'Show' }));
    expect(within(section).getByText(/only each rule and its result are shown/)).toBeTruthy();
  });

  it('nothing at all when the review checked no house rules', () => {
    const { container } = render(<HouseRules houseRules={undefined} />);
    expect(container.textContent).toBe('');
  });
});

describe('house rules on the admin page', () => {
  it('lists the saved rules one per line, saves an edit, and says what the next reviews will check', async () => {
    const { AdminPage } = await import('../src/admin/AdminPage.js');
    const { mockAdminApi } = await import('../src/mock-bridge.js');
    const api = mockAdminApi();
    const calls: string[][] = [];
    const setHouseRules = async (rules: string[]) => (calls.push(rules), api.setHouseRules!(rules));
    const { container } = render(<AdminPage section="house-rules" api={{ ...api, setHouseRules }} />);
    const box = (await screen.findByLabelText(/Rules, one per line \(2 of 20\)/)) as HTMLTextAreaElement;
    expect(box.value).toBe('Every new endpoint authenticates its callers.\nRefunds above $50 need a second human approval.');
    await userEvent.type(box, '\nSecrets live only in the vault.');
    await userEvent.click(screen.getByRole('button', { name: 'Save house rules' }));
    expect(await screen.findByText('Saved 3 house rules. The next review of each work item checks them.')).toBeTruthy();
    expect(calls).toEqual([['Every new endpoint authenticates its callers.', 'Refunds above $50 need a second human approval.', 'Secrets live only in the vault.']]);
    expect((await axe.run(container.querySelector('section[aria-labelledby]')!)).violations).toEqual([]);
  });
});
