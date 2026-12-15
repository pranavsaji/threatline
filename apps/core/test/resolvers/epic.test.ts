import { describe, expect, it } from 'vitest';
import { contextHash, normalizeFact } from '@threatline/core';
import { ok, type AgentThreatModel, type Requirement } from '@threatline/shared';
import { handleJob } from '../../src/consumers/review-consumer.js';
import { EPIC_CHILD_CAP, panelEpic, panelEpicExport, type EpicModelDto } from '../../src/resolvers/epic.js';
import { panelGet } from '../../src/resolvers/panel.js';
import { contextKey } from '../../src/services/verdict-service.js';
import { coreDeps, jiraIssue } from '../support/core-deps.js';

const EPIC = '10040';
const DEV = 'acc-dev';
const V = { accountId: DEV, issueId: EPIC };
const EPIC_TYPE = { id: '10000', name: 'Epic', subtask: false };
const child = (id: string, key: string, summary: string) => jiraIssue({ id, key, summary, parent: { id: EPIC, key: 'PAY-5' } });

const TEXT = 'Public webhook that receives refund events. The agent looks up any order by the number the customer types.';
const forged = { stride: 'Spoofing' as const, title: 'Forged refund webhooks', scenario: 'An attacker posts a fake refund event.', component: 'webhook endpoint', likelihood: 4, impact: 4, evidence: [{ quote: 'Public webhook that receives refund events' }] };
const lookup = { stride: 'InformationDisclosure' as const, title: 'Order lookup returns another customer’s order', scenario: 'A customer types someone else’s order number.', component: 'order lookup tool', likelihood: 4, impact: 5, evidence: [{ quote: 'looks up any order by the number the customer types' }] };
const secret = { stride: 'Tampering' as const, title: 'Planted files in the partner SFTP drop', scenario: 'A stolen partner key plants refund files.', component: 'sftp import', likelihood: 4, impact: 4, evidence: [{ quote: 'Public webhook that receives refund events' }] };

type T = ReturnType<typeof coreDeps>;

/** Gathers and assembles a review of one work item from three identical agent runs. */
async function review(t: T, issueId: string, threats: AgentThreatModel['threats']) {
  t.gatherer.texts[issueId] = TEXT;
  await handleJob(t.deps, { kind: 'gather', issueId, reason: 'created' });
  const rev = (await t.deps.reviews.latest(issueId)) as { ok: true; value: { id: string } };
  const model: AgentThreatModel = { schema: 'threatline.threatmodel.v1', issueKey: `PAY-${issueId}`, threats };
  for (let n = 1; n <= 3; n++) {
    await t.deps.reviews.saveSample(rev.value.id, n, model);
    await handleJob(t.deps, { kind: 'assemble', reviewId: rev.value.id });
  }
}

const reqs = async (t: T, issueId: string) => ((await t.deps.requirements.forIssue(issueId)) as { ok: true; value: Requirement[] }).value;

/** Marks every requirement of a work item Verified, so its own review no longer blocks. */
async function verifyAll(t: T, issueId: string) {
  for (const r of await reqs(t, issueId)) await t.deps.requirements.upsert({ ...r, status: 'Verified', verifiedBy: 'acc-x', evidence: { kind: 'manual', ref: 'checked', attester: 'acc-x' } });
  await handleJob(t.deps, { kind: 'verdict', issueId });
}

/**
 * The demo's shape: epic PAY-5 with stories PAY-6 (lookup and forged webhooks), PAY-7 (forged webhooks), PAY-8 (which
 * the viewer cannot open; its threat must never show) and PAY-9 (not reviewed). The epic itself is reviewed and passes.
 */
async function epicWithStories() {
  const t = coreDeps({
    issues: [
      jiraIssue({ id: EPIC, key: 'PAY-5', summary: 'Add AI support agent', issueType: EPIC_TYPE }),
      child('10041', 'PAY-6', 'Agent can look up order status'),
      child('10042', 'PAY-7', 'Agent can issue refunds'),
      child('10043', 'PAY-8', 'Partner refund import'),
      child('10044', 'PAY-9', 'Agent hands over to a human'),
    ],
  });
  t.jira.canBrowse = async (_acc, id) => ok(id !== '10043' && id !== 'PAY-8');
  await review(t, EPIC, [forged]);
  await verifyAll(t, EPIC);
  await review(t, '10041', [lookup, forged]);
  await review(t, '10042', [forged]);
  await review(t, '10043', [secret]);
  t.pushed.length = 0;
  return t;
}

const model = async (t: T, v = V): Promise<EpicModelDto> => {
  const r = await panelEpic(t.deps, v);
  if ('error' in r) throw new Error(`${r.error}: ${r.message ?? ''}`);
  return r;
};

describe('panel.epic: one threat model across an epic and its stories (docs/EPIC.md)', () => {
  it('lists the epic and each child the viewer can see with its gate, score and open requirements; the same threat on two stories shows once', async () => {
    const t = await epicWithStories();
    const m = await model(t);
    expect(m.issueKey).toBe('PAY-5');
    expect(m.items.map((i) => [i.issueKey, i.gate, i.epic ?? false])).toEqual([
      ['PAY-5', 'pass', true],
      ['PAY-6', 'block', false],
      ['PAY-7', 'block', false],
      ['PAY-9', 'not_reviewed', false],
    ]);
    const pay6 = m.items.find((i) => i.issueKey === 'PAY-6')!;
    expect(pay6.riskScore).toBeGreaterThan(0);
    expect(pay6.openRequirements).toBe((await reqs(t, '10041')).filter((r) => r.status === 'Open').length);
    expect(m.items.find((i) => i.issueKey === 'PAY-9')).toMatchObject({ riskScore: null, openRequirements: 0, openThreats: 0, reviewStatus: null });

    const webhooks = m.threats.filter((x) => x.title === forged.title);
    expect(webhooks).toHaveLength(1);
    // The epic's own forged-webhook requirement is verified, so there it is no longer open.
    expect(webhooks[0]!.items.map((i) => i.issueKey)).toEqual(['PAY-6', 'PAY-7']);
    expect(webhooks[0]!.items.every((i) => /^T-\d+$/.test(i.ref))).toBe(true);
    expect(webhooks[0]!.reason).toBe('same title and STRIDE category');
    expect(m.threats.find((x) => x.title === lookup.title)?.items.map((i) => i.issueKey)).toEqual(['PAY-6']);
    // Totals count each listed threat once, by its highest severity.
    const n = (s: string) => m.threats.filter((x) => x.severity === s).length;
    expect(m.totals).toEqual({ Critical: n('Critical'), High: n('High'), Medium: n('Medium'), Low: n('Low') });
    expect(m.blockers).toEqual({ epic: { gate: 'pass', reasons: [] }, children: ['PAY-6', 'PAY-7'] });
    expect(m.capped).toBe(false);
    expect(m.cap).toBe(EPIC_CHILD_CAP);
  });

  it('a child the viewer cannot open is counted, never named: not its key, summary or threats', async () => {
    const t = await epicWithStories();
    const m = await model(t);
    expect(m.hiddenChildren).toBe(1);
    const json = JSON.stringify(m);
    for (const s of ['PAY-8', '10043', 'Partner refund import', secret.title, 'SFTP']) expect(json).not.toContain(s);
    // Someone who can open every child sees it, and nothing is hidden.
    t.jira.canBrowse = async () => ok(true);
    const all = await model(t);
    expect(all.hiddenChildren).toBe(0);
    expect(all.threats.some((x) => x.title === secret.title && x.items[0]!.issueKey === 'PAY-8')).toBe(true);
  });

  it('with a user transport, the children come from the viewer’s own search; the app’s search only counts the rest', async () => {
    const t = await epicWithStories();
    t.jira.canBrowse = async () => ok(true);
    const asked: string[] = [];
    t.jira.childrenAs = async (accountId, issueId, max) => {
      asked.push(`${accountId}:${issueId}:${max}`);
      const r = await t.jira.search(`parent = ${issueId}`, [], max);
      return r.ok ? ok(r.value.filter((i) => i.key !== 'PAY-7')) : r;
    };
    const m = await model(t);
    expect(asked).toEqual([`${DEV}:${EPIC}:${EPIC_CHILD_CAP}`]);
    expect(m.items.map((i) => i.issueKey)).toEqual(['PAY-5', 'PAY-6', 'PAY-8', 'PAY-9']);
    expect(m.hiddenChildren).toBe(1);
    expect(JSON.stringify(m)).not.toContain('Agent can issue refunds');
  });

  it('a threat citing a source the viewer cannot open is counted on its work item, not listed', async () => {
    const t = await epicWithStories();
    const page = normalizeFact({ sourceAri: 'ari:cloud:confluence::page/777', sourceType: 'confluence_page', title: 'Restricted design', url: '', text: 'Refund files arrive on a partner SFTP drop every night.', version: '1', trusted: false, origin: 'rest' });
    const own = normalizeFact({ sourceAri: 'ari:t:issue/10042', sourceType: 'jira_issue', title: 'Item', url: '', text: TEXT, version: TEXT, trusted: false, origin: 'rest' });
    const facts = [own, page];
    const gather = t.deps.gatherer.gather.bind(t.deps.gatherer);
    t.deps.gatherer = {
      gather: async (issueId, o) =>
        issueId === '10042' ? ok({ issueId, issueKey: 'PAY-7', facts, partial: false, partialReasons: [], contextHash: contextHash(facts), gatheredAt: '2026-11-15T12:00:00.000Z', components: ['payments'] }) : gather(issueId, o),
    };
    t.deps.confluence = { canRead: async () => ok(false) } as unknown as T['deps']['confluence'];
    await handleJob(t.deps, { kind: 'gather', issueId: '10042', reason: 'rerun' });
    const rev = (await t.deps.reviews.latest('10042')) as { ok: true; value: { id: string } };
    const sftp = { ...secret, evidence: [{ quote: 'Refund files arrive on a partner SFTP drop every night.' }] };
    for (let n = 1; n <= 3; n++) {
      await t.deps.reviews.saveSample(rev.value.id, n, { schema: 'threatline.threatmodel.v1', issueKey: 'PAY-7', threats: [forged, sftp] });
      await handleJob(t.deps, { kind: 'assemble', reviewId: rev.value.id });
    }
    const m = await model(t);
    expect(m.items.find((i) => i.issueKey === 'PAY-7')!.hiddenThreats).toBe(1);
    expect(m.hiddenThreats).toBe(1);
    expect(JSON.stringify(m)).not.toContain('SFTP');
    expect(m.threats.find((x) => x.title === forged.title)?.items.map((i) => i.issueKey)).toEqual(['PAY-6', 'PAY-7']);
  });

  it('gates: a stale review says so; a story blocked only by its epic is marked inherited and not listed as a blocker', async () => {
    const t = await epicWithStories();
    await t.deps.state.set(contextKey('10042'), 'changed-since');
    await handleJob(t.deps, { kind: 'verdict', issueId: '10042' });
    // The epic now blocks (its requirement reopened); PAY-6's own requirements are all verified.
    for (const r of await reqs(t, EPIC)) await t.deps.requirements.upsert({ ...r, status: 'Open' });
    await handleJob(t.deps, { kind: 'verdict', issueId: EPIC });
    await verifyAll(t, '10041');
    const m = await model(t);
    expect(m.items.find((i) => i.issueKey === 'PAY-7')!.gate).toBe('stale');
    expect(m.items.find((i) => i.issueKey === 'PAY-6')).toMatchObject({ gate: 'block', inherited: true, openRequirements: 0, openThreats: 0 });
    expect(m.blockers.epic.gate).toBe('block');
    expect(m.blockers.epic.reasons.map((r) => r.code)).toContain('open_requirement');
    expect(m.blockers.children).toEqual(['PAY-7']);
  });

  it('the epic’s own requirement work items (children Threatline created) are not listed as stories', async () => {
    const t = await epicWithStories();
    const [r] = await reqs(t, EPIC);
    await t.deps.requirements.upsert({ ...r!, subtaskKey: 'PAY-20' });
    const issues = [child('10050', 'PAY-20', 'Verify webhook signatures')];
    const search = t.jira.search;
    t.jira.search = async (jql, f, max) => {
      const base = await search(jql, f, max);
      return base.ok ? ok([...base.value, ...issues]) : base;
    };
    const m = await model(t);
    expect(m.items.map((i) => i.issueKey)).not.toContain('PAY-20');
    expect(m.hiddenChildren).toBe(1);
  });

  it(`reads at most ${EPIC_CHILD_CAP} children and says so`, async () => {
    const kids = Array.from({ length: EPIC_CHILD_CAP + 5 }, (_, n) => child(String(20000 + n), `PAY-${100 + n}`, `Story ${n}`));
    const t = coreDeps({ issues: [jiraIssue({ id: EPIC, key: 'PAY-5', issueType: EPIC_TYPE }), ...kids] });
    const m = await model(t);
    expect(m.capped).toBe(true);
    expect(m.items).toHaveLength(1 + EPIC_CHILD_CAP);
    expect(m.items.at(-1)!.issueKey).toBe(`PAY-${100 + EPIC_CHILD_CAP - 1}`);
    expect(m.hiddenChildren).toBe(0);
  });

  it('refused on a work item that is not an epic, and to a viewer who cannot open the epic', async () => {
    const t = await epicWithStories();
    expect(await panelEpic(t.deps, { accountId: DEV, issueId: '10041' })).toMatchObject({ error: 'validation' });
    t.jira.canBrowse = async () => ok(false);
    expect(await panelEpic(t.deps, V)).toEqual({ error: 'not_found' });
    expect(await panelEpicExport(t.deps, V)).toEqual({ error: 'not_found' });
  });

  it('panel.get says the work item is an epic, so the panel offers the epic model', async () => {
    const t = await epicWithStories();
    const epic = await panelGet(t.deps, V);
    const story = await panelGet(t.deps, { accountId: DEV, issueId: '10041' });
    expect('isEpic' in epic && epic.isEpic).toBe(true);
    expect('isEpic' in story).toBe(false);
  });
});

describe('panel.epicExport (docs/EPIC.md, docs/EXPORT.md)', () => {
  it('Markdown and SARIF of the epic model: the work items, each threat once with the work items it stands on; nothing the viewer cannot open', async () => {
    const t = await epicWithStories();
    const r = await panelEpicExport(t.deps, V);
    if ('error' in r) throw new Error(r.error);
    expect(r.name).toBe('threatline-PAY-5-epic');
    expect(r.hiddenWorkItems).toBe(1);
    expect(r.markdown.startsWith('# Threat model: PAY-5 (epic)\n\nThreatline epic threat model across 4 work items')).toBe(true);
    expect(r.markdown).toContain('## Work items\n\n- PAY-5: ready for Done');
    expect(r.markdown).toContain('- PAY-9: not reviewed');
    expect(r.markdown).toContain('- 1 more you cannot open (not included)');
    expect(r.markdown.match(/## T\d+\. Forged refund webhooks/g)).toHaveLength(1);
    expect(r.markdown).toContain('- Work items: PAY-6, PAY-7');
    for (const s of ['PAY-8', secret.title]) {
      expect(r.markdown).not.toContain(s);
      expect(r.sarif).not.toContain(s);
    }
    const sarif = JSON.parse(r.sarif) as { runs: Array<{ automationDetails: { id: string }; results: Array<{ message: { text: string }; locations: Array<{ logicalLocations: Array<{ fullyQualifiedName: string }> }>; properties: { workItems?: string[] } }>; properties: { epic?: { hiddenWorkItems: number } } }> };
    const run = sarif.runs[0]!;
    expect(run.automationDetails.id).toBe('threatline/PAY-5/epic');
    const res = run.results.find((x) => x.message.text.startsWith(forged.title))!;
    expect(res.properties.workItems).toEqual(['PAY-6', 'PAY-7']);
    expect(res.locations[0]!.logicalLocations.map((l) => l.fullyQualifiedName)).toEqual(['PAY-6/webhook endpoint', 'PAY-7/webhook endpoint']);
    expect(run.properties.epic?.hiddenWorkItems).toBe(1);
    // The same epic gives the same files.
    const again = await panelEpicExport(t.deps, V);
    expect(again).toEqual(r);
  });
});
