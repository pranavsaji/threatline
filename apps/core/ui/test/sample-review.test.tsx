// @vitest-environment jsdom
import './setup-dom.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEventLib from '@testing-library/user-event';
import axe from 'axe-core';
import { FIXTURES } from '../src/fixtures.js';
import { mockApi } from '../src/mock-bridge.js';
import { IssuePanel } from '../src/panel/IssuePanel.js';
import { SAMPLE_LABEL } from '../src/panel/SampleReview.js';
import { SAMPLE_REVIEW } from '../src/panel/sample-review.js';
import type { PanelDto } from '../src/types.js';

afterEach(cleanup);
const userEvent = userEventLib.setup({ delay: null });

const panelWith = async (dto: PanelDto) => {
  const api = mockApi('reviewing');
  vi.spyOn(api, 'get').mockResolvedValue(dto);
  const r = render(<IssuePanel api={api} />);
  await waitFor(() => expect(screen.queryByText(/Loading the security review/)).toBeNull());
  return r;
};
const reviewing = FIXTURES.reviewing!;

describe('the recorded sample review on demo work items', () => {
  it('while a demo item is reviewed: collapsed, labelled as a recording that is not this item’s review, and the gate still blocks', async () => {
    const { container } = await panelWith({ ...structuredClone(reviewing), demoSample: true });
    const section = screen.getByTestId('threatline-sample-review');
    expect(within(section).getByText('Recorded sample')).toBeTruthy();
    expect(within(section).getByText(SAMPLE_LABEL)).toBeTruthy();
    expect(SAMPLE_LABEL).toContain("not this work item's review");
    expect(SAMPLE_LABEL).toContain('Done and merge stay blocked');
    expect(within(section).queryByText(SAMPLE_REVIEW.top[0].plain)).toBeNull();
    expect(screen.getByText('Blocks Done and merge')).toBeTruthy();
    // The first look still shows alongside it.
    expect(screen.getByTestId('threatline-first-look')).toBeTruthy();
    const r = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } });
    expect(r.violations.map((v) => v.id)).toEqual([]);
  });

  it('opens to the recorded verdict, its top threats and the quoted evidence, and closes again', async () => {
    const { container } = await panelWith({ ...structuredClone(reviewing), demoSample: true });
    const section = screen.getByTestId('threatline-sample-review');
    const toggle = within(section).getByRole('button', { name: 'See a finished review' });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    await userEvent.click(toggle);
    expect(within(section).getByRole('button', { name: 'Hide the sample' }).getAttribute('aria-expanded')).toBe('true');
    expect(section.textContent).toContain('Risk 100 of 100 · Blocks Done and merge.');
    const items = within(within(section).getByRole('list', { name: 'Top threats in the sample' })).getAllByRole('listitem');
    expect(items).toHaveLength(3);
    expect(items[0]!.textContent).toContain(SAMPLE_REVIEW.top[0].plain);
    expect(items[0]!.textContent).toContain('“Public endpoint POST /api/chat, unauthenticated, behind the CDN; no per-IP limit today.”');
    expect(section.textContent).toContain(`The recorded review listed ${SAMPLE_REVIEW.threats - 3} more threats.`);
    // Display only: nothing in it can be triaged or confirmed.
    expect(within(section).getAllByRole('button')).toHaveLength(1);
    const r = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } });
    expect(r.violations.map((v) => v.id)).toEqual([]);
    await userEvent.click(within(section).getByRole('button', { name: 'Hide the sample' }));
    expect(within(section).queryByRole('list', { name: 'Top threats in the sample' })).toBeNull();
  });

  it('gone once the review settles, and never on a work item outside the demo', async () => {
    await panelWith({ ...structuredClone(reviewing), demoSample: true, review: { ...reviewing.review!, status: 'ready' } });
    expect(screen.queryByTestId('threatline-sample-review')).toBeNull();
    cleanup();
    await panelWith(structuredClone(reviewing));
    expect(screen.queryByTestId('threatline-sample-review')).toBeNull();
  });

  it('its evidence quotes are words of the demo design, so the recording matches the content the demo loads', async () => {
    const { designPageText } = await import('../../src/seeder/content/demo.js');
    // Confluence joins a table row's cells without the colon the plain-text export adds.
    const norm = (x: string) => x.replace(/[:\s]+/g, ' ');
    const design = norm(designPageText().join('\n'));
    const quotes = SAMPLE_REVIEW.top.flatMap((t) => ('evidence' in t ? t.evidence : []));
    expect(quotes.length).toBeGreaterThan(0);
    for (const q of quotes) expect(design).toContain(norm(q));
  });
});
