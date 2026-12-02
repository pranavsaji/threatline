// @vitest-environment jsdom
import './setup-dom.js';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import { IssuePanel } from '../src/panel/IssuePanel.js';
import { ShippedWhileOpen } from '../src/panel/DeliveryTab.js';
import { mockApi } from '../src/mock-bridge.js';
import { FIXTURES } from '../src/fixtures.js';
import type { DeliveryDto } from '../src/types.js';

afterEach(cleanup);

describe('the header names what stands between the work item and Done', () => {
  it('when only open requirements block, counts them in the headline and names each, most severe first', async () => {
    render(<IssuePanel api={mockApi('ready')} />);
    const headline = await screen.findByTestId('threatline-headline');
    expect(headline.textContent).toBe('2 security requirements stand between this work item and Done:');
    const list = screen.getByRole('list', { name: 'Open security requirements' });
    const items = within(list).getAllByRole('listitem').map((li) => li.textContent);
    expect(items).toEqual(['Critical Re-authenticate before changing the account email', 'High Magic links expire after 15 minutes']);
    // The summary reason is not repeated as a bullet of its own.
    expect(screen.queryByText('2 open security requirements at High or above.')).toBeNull();
  });

  it('with other reasons too, keeps the counted headline and lists the requirements under their reason', async () => {
    render(<IssuePanel api={mockApi('stale')} />);
    await waitFor(() => expect(screen.getByTestId('threatline-headline').textContent).toBe('2 things stand between this work item and Done:'));
    const next = screen.getByRole('list', { name: 'What to do next' });
    expect(within(next).getByText(/2 open security requirements at High or above/)).toBeTruthy();
    expect(within(next).getByRole('list', { name: 'Open security requirements' })).toBeTruthy();
  });

  it('a passing verdict lists nothing to do', async () => {
    render(<IssuePanel api={mockApi('pass')} />);
    await waitFor(() => expect(screen.getByTestId('threatline-headline').textContent).toBe('Nothing stands between this work item and Done or merge.'));
    expect(screen.queryByRole('list', { name: 'Open security requirements' })).toBeNull();
  });
});

describe('shipped to production while the gate was closed', () => {
  const deployment = { id: 'd', name: 'payments-service #128', url: 'https://bitbucket.org/acme/payments-service/deployments', state: 'SUCCESSFUL' as const, environment: { name: 'Production', type: 'PRODUCTION' as const }, at: '2026-11-21T09:12:00.000Z' };
  const dto = (openRequirements: number): DeliveryDto =>
    ({ pullRequests: [], deployments: [deployment], shippedWhileOpen: { deployments: [deployment], openRequirements, maxOpenSeverity: openRequirements ? 'High' : null, gate: 'block' }, mergedWhileOpen: 0, vulnerabilities: [], openVulnerabilities: null, partial: false }) as DeliveryDto;

  it('names the open requirements when there are some', () => {
    render(<ShippedWhileOpen delivery={dto(2)} />);
    expect(screen.getByText('Shipped to production with security requirements open')).toBeTruthy();
    expect(screen.getByText(/2 security requirements were still open \(highest: High\)/)).toBeTruthy();
  });

  it('never says "0 security requirements were still open": a gate closed for another reason says so', () => {
    render(<ShippedWhileOpen delivery={dto(0)} />);
    expect(screen.getByText('Shipped to production before the security gate cleared')).toBeTruthy();
    expect(screen.queryByText(/0 security requirements/)).toBeNull();
    expect(screen.getByText(/gate still blocked this work item/)).toBeTruthy();
  });
});

it('fixtures keep the shape these tests rely on', () => {
  expect(FIXTURES.ready!.verdict!.reasons.map((r) => r.code)).toEqual(['open_requirement']);
});

describe('a severity the verifier lowered', () => {
  it('shows the new severity and says what it was and why', async () => {
    render(<IssuePanel api={mockApi('calibrated')} />);
    const note = await screen.findByTestId('threat-calibrated');
    expect(note.textContent).toBe('Severity lowered from Medium by the verifier: Only says whether an address has an account; the reset page sends nothing else, so the harm is small.');
  });
});
