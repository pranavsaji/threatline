// @vitest-environment jsdom
import './setup-dom.js';
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEventLib from '@testing-library/user-event';
import axe from 'axe-core';
import { parse } from 'yaml';
import { VerdictSchema } from '@threatline/shared';
import { AdminPage } from '../src/admin/AdminPage.js';
import { mockAdminApi } from '../src/mock-bridge.js';
import { ALERT_MARKER, ALERT_MESSAGE, blockedJql, clearedJql, DIGEST_MESSAGE, SLACK_DOCS_URL } from '../src/admin/slack-recipe.js';

afterEach(cleanup);
const userEvent = userEventLib.setup({ delay: null });

/** Repository files, relative to the root vitest runs from. */
const read = (path: string) => readFileSync(path, 'utf8');
type Manifest = { modules: Record<string, Array<Record<string, unknown>>>; permissions: Record<string, unknown> };
const manifest = parse(read('apps/core/manifest.yml')) as Manifest;
const index = manifest.modules['jira:entityProperty']?.find((e) => e.key === 'threatline-verdict-index') as { propertyKey: string; values: Array<{ path: string; searchAlias: string }> };
const aliases = new Set(index.values.map((v) => v.searchAlias));
const DOCS = ['docs/SLACK.md', 'docs/automation/slack-blocked-digest.md', 'docs/automation/slack-block-alert.md'];
const fenced = (md: string) => [...md.matchAll(/```\n([\s\S]*?)```/g)].map((m) => m[1]!.trim());
const jqlOf = (md: string) => fenced(md).filter((b) => /\bthreatline[A-Z]/.test(b) && !b.includes('{{'));

/** Every `threatline…` JQL field a query names, and every value it compares `threatlineState` with. */
function fieldsAndStates(jql: string) {
  const fields = [...jql.matchAll(/\bthreatline[A-Z]\w*/g)].map((m) => m[0]);
  const states = [...jql.matchAll(/threatlineState\s*(?:!?=)\s*(\w+)|threatlineState\s+(?:not\s+)?in\s*\(([^)]*)\)/gi)].flatMap((m) => (m[1] ?? m[2]!).split(',').map((s) => s.trim()));
  return { fields, states: states.filter((s) => s.toUpperCase() !== 'EMPTY') };
}

describe('Slack recipes (docs/SLACK.md): the JQL cannot drift from the manifest', () => {
  const queries = [blockedJql(), clearedJql(), blockedJql(['PAY', 'WEB']), ...DOCS.flatMap((d) => jqlOf(read(d)))];

  it('names only fields the threatline-verdict-index indexes, and only states a verdict can have', () => {
    expect(index.propertyKey).toBe('threatline.verdict');
    expect(queries.length).toBeGreaterThanOrEqual(6);
    const states = new Set<string>(VerdictSchema.shape.state.options);
    for (const q of queries) {
      const { fields, states: used } = fieldsAndStates(q);
      expect(fields.length, q).toBeGreaterThan(0);
      for (const f of fields) expect(aliases.has(f), `${f} in ${q}`).toBe(true);
      for (const s of used) expect(states.has(s), `${s} in ${q}`).toBe(true);
    }
  });

  it('the docs quote the admin page JQL and messages word for word, and document every indexed field', () => {
    const digest = read('docs/automation/slack-blocked-digest.md');
    const alert = read('docs/automation/slack-block-alert.md');
    const slack = read('docs/SLACK.md');
    expect(fenced(digest)).toEqual([blockedJql(), DIGEST_MESSAGE]);
    expect(fenced(alert)).toEqual([blockedJql(), ALERT_MESSAGE, clearedJql()]);
    expect(fenced(slack)).toEqual([blockedJql()]);
    expect(alert).toContain(`\`{{issue.properties.${ALERT_MARKER}}}\``);
    for (const v of index.values) expect(slack).toContain(`| \`${v.searchAlias}\` | \`${v.path}\` |`);
  });

  it('messages carry key, summary, link and state only, with the summary escaped for Slack', () => {
    for (const m of [DIGEST_MESSAGE, ALERT_MESSAGE]) {
      const values = [...m.matchAll(/\{\{([#/]?\w*(?:\.(?!replace)\w+)*)/g)].map((x) => x[1]);
      expect(values.every((v) => /^(#?lookupIssues(\.size)?|\/|url|key|summary|issue\.(url|key|summary))$/.test(v!)), m).toBe(true);
      expect(m).toContain('.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")');
    }
  });

  it('Threatline itself still declares no egress', () => {
    expect(manifest.permissions.external).toBeUndefined();
    expect(read('apps/core/manifest.yml')).not.toMatch(/hooks\.slack\.com|slack\.com/);
  });

  it('scopes to the enabled projects, quoted, and drops anything that is not a project key character', () => {
    expect(blockedJql(['PAY', 'AND'])).toBe('project in ("PAY", "AND") AND threatlineState = block AND statusCategory != Done ORDER BY created ASC');
    expect(blockedJql(['P") OR (x'])).toMatch(/^project in \("PORx"\) AND /);
    expect(clearedJql(['PAY'])).toMatch(/^project in \("PAY"\) AND \(\(threatlineState in \(pass, warn\)/);
  });
});

describe('Admin: Send to Slack under Notifications', () => {
  it('shows the JQL scoped to the enabled projects, the message and the steps, copies them, and links the docs', async () => {
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const { container } = render(<AdminPage section="notifications" api={mockAdminApi()} />);
    const block = await screen.findByRole('region', { name: 'Send to Slack' });
    expect(within(block).getByText(blockedJql(['PAY']))).toBeTruthy();
    expect(within(block).getByText('JQL: open work items Threatline blocks in PAY')).toBeTruthy();
    expect(block.textContent).toContain('private security channel');
    expect(within(block).getAllByRole('listitem')).toHaveLength(4);
    await userEvent.click(within(block).getByRole('button', { name: 'Copy JQL' }));
    expect(writeText).toHaveBeenLastCalledWith(blockedJql(['PAY']));
    expect(within(block).getByRole('status').textContent).toBe('Copied the JQL. Paste it into the Automation rule.');
    await userEvent.click(within(block).getByRole('button', { name: 'Copy Slack message' }));
    expect(writeText).toHaveBeenLastCalledWith(DIGEST_MESSAGE);
    const link = within(block).getByRole('link', { name: /Full recipe/ });
    expect(link.getAttribute('href')).toBe(SLACK_DOCS_URL);
    expect(link.getAttribute('target')).toBe('_blank');
    expect((await axe.run(container.querySelector('section[aria-labelledby]')!)).violations).toEqual([]);
  });

  it('says how to copy by hand when the browser blocks the clipboard', async () => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: vi.fn(async () => Promise.reject(new Error('denied'))) }, configurable: true });
    render(<AdminPage section="notifications" api={mockAdminApi()} />);
    const block = await screen.findByRole('region', { name: 'Send to Slack' });
    await userEvent.click(within(block).getByRole('button', { name: 'Copy JQL' }));
    expect(within(block).getByRole('status').textContent).toBe('Your browser blocked copying. Select the text above and copy it.');
  });
});
