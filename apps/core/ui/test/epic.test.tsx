// @vitest-environment jsdom
import './setup-dom.js';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEventLib from '@testing-library/user-event';
import axe from 'axe-core';
import { IssuePanel } from '../src/panel/IssuePanel.js';
import { EpicModel } from '../src/panel/EpicModel.js';
import { mockApi } from '../src/mock-bridge.js';
import { EPIC_MODEL_FIXTURE } from '../src/fixtures.js';
import type { PanelApi } from '../src/bridge.js';
import type { EpicModelDto } from '../src/types.js';

afterEach(cleanup);
const userEvent = userEventLib.setup({ delay: null });

const panel = async (state: string, api: PanelApi = mockApi(state)) => {
  const r = render(<IssuePanel api={api} />);
  await waitFor(() => expect(screen.queryByText(/Loading the security review/)).toBeNull());
  return r;
};

const open = async () => {
  const section = screen.getByRole('region', { name: 'Epic threat model' });
  await userEvent.click(within(section).getByRole('button', { name: 'Show' }));
  await within(section).findByRole('list', { name: 'Open threats across the epic' });
  return section;
};

describe('the epic threat model in the issue panel (docs/EPIC.md)', () => {
  it('offered on an epic only, and loaded only when opened', async () => {
    let calls = 0;
    const api = mockApi('epic');
    await panel('epic', { ...api, epic: async () => (calls++, api.epic!()) });
    const section = screen.getByRole('region', { name: 'Epic threat model' });
    expect(calls).toBe(0);
    expect(within(section).getByRole('button', { name: 'Show' }).getAttribute('aria-expanded')).toBe('false');
    cleanup();
    await panel('ready');
    expect(screen.queryByRole('region', { name: 'Epic threat model' })).toBeNull();
  });

  it('each work item with its gate, risk and open requirements; the same threat on two stories once, with both listed; what blocks the epic', async () => {
    const { container } = await panel('epic');
    const section = await open();
    expect(within(section).getByText('4 open threats across this epic and 3 child work items: 1 Critical, 1 High, 1 Medium, 1 Low.')).toBeTruthy();

    const table = within(section).getByRole('table');
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getAllByRole('cell').map((c) => c.textContent))).toEqual([
      ['Ready for Done', '38', '0', '0'],
      ['Blocks Done', '72', '2', '4'],
      ['Review stale', '64', '1', '21 more hidden'],
      ['Not reviewed', '—', '0', '0'],
    ]);
    expect(within(rows[0]!).getByRole('rowheader').textContent).toBe('PAY-5 Customer account security (this epic)');

    const threats = within(section).getAllByRole('listitem').filter((li) => li.closest('ul')?.getAttribute('aria-label') === 'Open threats across the epic');
    expect(threats).toHaveLength(4);
    const takeover = threats[0]!;
    expect(takeover.textContent).toContain('Account takeover by changing the email after sign-in');
    expect(within(takeover).getAllByRole('link').map((a) => a.textContent)).toEqual(['PAY-6', 'PAY-7']);
    expect(takeover.textContent).toContain('On PAY-6 (T-1), PAY-7 (T-1)');
    expect(takeover.textContent).toContain('Shown once: same CWE-620');
    expect(threats[3]!.textContent).toContain('Waiting for a champion');

    const blockers = within(section).getByRole('group', { name: 'What stands between this epic and Done' });
    expect(blockers.textContent).toContain('The epic itself:Ready for Done');
    expect(within(blockers).getAllByRole('link').map((a) => a.textContent)).toEqual(['PAY-6', 'PAY-7']);
    // Counted, never named.
    expect(section.textContent).toContain('1 child work item is not shown: you cannot open it.');
    expect(section.textContent).toContain('1 threat on these work items cites a source you cannot open and is not shown.');
    expect(section.textContent).not.toContain('PAY-9');

    for (const mode of ['light', 'dark']) {
      document.documentElement.setAttribute('data-color-mode', mode);
      expect((await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })).violations).toEqual([]);
    }
    document.documentElement.removeAttribute('data-color-mode');
  });

  it('exports the epic model as Markdown and SARIF and says what was left out', async () => {
    await panel('epic');
    const section = await open();
    await userEvent.click(within(section).getByRole('button', { name: 'Export epic threat model' }));
    const md = await within(section).findByRole('link', { name: 'Markdown' });
    expect(md.getAttribute('download')).toBe('threatline-PAY-5-epic.md');
    expect(decodeURIComponent(md.getAttribute('href')!)).toContain('# Threat model: PAY-5 (epic)');
    expect(within(section).getByRole('link', { name: 'SARIF' }).getAttribute('download')).toBe('threatline-PAY-5-epic.sarif');
    expect(within(section).getByRole('status').textContent).toBe('Ready. 1 work item and 1 threat you cannot open are left out.');
  });

  it('says when the epic has more children than are read, and shows an error it can retry', async () => {
    const capped: EpicModelDto = { ...structuredClone(EPIC_MODEL_FIXTURE), capped: true, hiddenChildren: 0 };
    let fail = true;
    render(<EpicModel api={{ ...mockApi('epic'), epic: async () => (fail ? { error: 'unavailable' as const } : capped) }} />);
    const section = screen.getByRole('region', { name: 'Epic threat model' });
    await userEvent.click(within(section).getByRole('button', { name: 'Show' }));
    expect((await within(section).findByRole('alert')).textContent).toMatch(/could not reach Jira/);
    fail = false;
    await userEvent.click(within(section).getByRole('button', { name: 'Try again' }));
    expect(await within(section).findByText('This epic has more than 100 child work items; only the first 100 (oldest first) are included.')).toBeTruthy();
    expect(within(section).queryByRole('alert')).toBeNull();
  });

  it('nothing at all in an API built without the epic call', () => {
    const { epic: _e, ...api } = mockApi('epic');
    const { container } = render(<EpicModel api={api} />);
    expect(container.textContent).toBe('');
  });
});
