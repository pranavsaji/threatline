// @vitest-environment jsdom
import './setup-dom.js';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import axe from 'axe-core';
import { DemoBanner } from '../src/demo-banner.js';

afterEach(cleanup);

describe('the static demo banner', () => {
  it('says the data is sample data, that nothing gates, and where the live app is', () => {
    render(<DemoBanner search="?demo&state=ready" />);
    const banner = screen.getByRole('complementary', { name: 'About this demo' });
    expect(banner.textContent).toContain('Sample data.');
    expect(banner.textContent).toContain('no Jira site, no AI call, and nothing here gates anything');
    expect(within(banner).getByRole('link', { name: 'four steps' }).getAttribute('href')).toBe('https://github.com/pranavsaji/threatline#try-it-in-four-steps');
  });

  it('links every other view and marks the current one', async () => {
    render(<DemoBanner search="?demo&view=admin" />);
    const nav = screen.getByRole('navigation', { name: 'Demo views' });
    expect(within(nav).getAllByRole('link')).toHaveLength(5);
    expect(within(nav).getByText('Admin').getAttribute('aria-current')).toBe('page');
    expect(within(nav).getByRole('link', { name: 'Issue panel: a finished review' }).getAttribute('href')).toBe('?demo&state=ready');
    expect((await axe.run(document.body)).violations).toEqual([]);
  });
});
