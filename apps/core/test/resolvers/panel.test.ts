import { describe, expect, it } from 'vitest';
import { ok, type Threat } from '@threatline/shared';
import { normalizeFact } from '@threatline/core';
import { panelDelivery, panelEnrich, panelGet, panelRerun, panelStatus, panelThreats, STILL_RUNNING_MESSAGE, threatExplain } from '../../src/resolvers/panel.js';
import { handleJob } from '../../src/consumers/review-consumer.js';
import { coreDeps, jiraIssue, POLICY } from '../support/core-deps.js';
import { verdictKey } from '../../src/services/verdict-service.js';
import type { DeliveryLinks, LinkedDeployment, LinkedVulnerability } from '../../src/adapters/graph-delivery.js';

const ISSUE = '10042';
const viewer = (accountId = 'acc-1') => ({ accountId, issueId: ISSUE });

async function reviewed(over: { canBrowse?: boolean; canEdit?: boolean } = {}) {
  const t = coreDeps({ issues: [jiraIssue({ id: ISSUE, key: 'PAY-7' })] });
  t.jira.canBrowse = async () => ok(over.canBrowse ?? true);
  t.jira.canEdit = async () => ok(over.canEdit ?? true);
  await handleJob(t.deps, { kind: 'gather', issueId: ISSUE, reason: 'created' });
  t.pushed.length = 0;
  const rev = (await t.deps.reviews.latest(ISSUE)) as { ok: true; value: { id: string } };
  return { t, reviewId: rev.value.id };
}

const threat = (reviewId: string, i: number, factId: string, severity: Threat['severity'] = 'Medium'): Threat => ({
  id: `thr_${i}`, reviewId, stride: 'Tampering', title: `Threat ${i}`, scenario: 's', component: 'c', likelihood: 3, impact: 3, severity, votes: 2, samples: 3,
  grounding: 'supported', confidence: 0.7, state: 'accepted', origin: 'agent', citations: [{ factId, quote: 'q' }], mappings: [{ framework: 'ASVS5', refId: 'V2.1.1' }], plainLanguage: `Plain ${i}`,
});

describe('panel.get', () => {
  it('a viewer without browse permission gets not_found and no data', async () => {
    const { t } = await reviewed({ canBrowse: false });
    expect(await panelGet(t.deps, viewer())).toEqual({ error: 'not_found' });
  });

  it('a caller with no account gets not_found', async () => {
    const { t } = await reviewed();
    expect(await panelGet(t.deps, { accountId: '', issueId: ISSUE })).toEqual({ error: 'not_found' });
  });

  it('returns verdict, review, threats, facts, samples and history for a reviewed item', async () => {
    const { t } = await reviewed();
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.issueKey).toBe('PAY-7');
    expect(dto.verdict?.state).toBe('block');
    expect(dto.review).toMatchObject({ revision: 1, status: 'awaiting_agent' });
    expect(dto.samples).toEqual({ received: 0, expected: 3 });
    expect(dto.threats.length).toBeGreaterThan(0);
    expect(dto.facts[0]).toEqual(expect.objectContaining({ id: expect.any(String), trust: expect.any(String), sourceType: 'jira_issue' }));
    expect(dto.facts[0]).not.toHaveProperty('excerpt');
    expect(dto.history).toEqual([expect.objectContaining({ revision: 1, added: dto.threats.length, removed: 0 })]);
    expect(dto.roles).toContain('developer');
    expect(dto.threatModelPage).toBeNull();
    t.kv.data.set('page:10042', { pageId: '900', parentId: '500', url: 'https://x/wiki/pages/900' });
    const again = await panelGet(t.deps, viewer());
    expect(!('error' in again) && again.threatModelPage).toEqual({ url: 'https://x/wiki/pages/900' });
  });

  it('computes and stores the verdict when the KVS copy is missing (items reviewed before the mirror existed)', async () => {
    const { t } = await reviewed();
    t.kv.data.delete('verdict:10042');
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.verdict?.state).toBe('block');
    expect(t.kv.data.has('verdict:10042')).toBe(true);
  });

  it('a never-reviewed item returns review null and no threats', async () => {
    const t = coreDeps({ issues: [jiraIssue({ id: ISSUE, key: 'PAY-7' })] });
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto).toMatchObject({ review: null, threats: [], verdict: null, history: [] });
  });

  it('for 120 threats returns the 50 most severe and a cursor; panel.threats pages on', async () => {
    const { t, reviewId } = await reviewed();
    const facts = await t.deps.reviews.facts(reviewId);
    const fid = (facts as { ok: true; value: Array<{ id: string }> }).value[0]!.id;
    const many = Array.from({ length: 120 }, (_, i) => threat(reviewId, i, fid, i === 119 ? 'Critical' : 'Medium'));
    await t.deps.reviews.saveThreats(reviewId, many, []);
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.threats).toHaveLength(50);
    expect(dto.threats[0]!.id).toBe('thr_119');
    expect(dto.threatsCursor).toBe(50);
    expect(dto.threatsTotal).toBe(120);
    const next = await panelThreats(t.deps, viewer(), { cursor: 100 });
    if ('error' in next) throw new Error(next.error);
    expect(next.threats).toHaveLength(20);
    expect(next.cursor).toBeNull();
  });

  it('hides facts and threats the viewer cannot read (viewer scope)', async () => {
    const { t, reviewId } = await reviewed();
    const secret = normalizeFact({ sourceAri: 'ari:cloud:confluence:c:page/77', sourceType: 'confluence_page', title: 'Restricted design', url: '', text: 'secret', version: '1', trusted: false, origin: 'rest' });
    const facts = (await t.deps.reviews.facts(reviewId)) as { ok: true; value: never[] };
    await t.deps.reviews.saveFacts(reviewId, [...facts.value, secret]);
    await t.deps.reviews.saveThreats(reviewId, [threat(reviewId, 1, secret.id)], []);
    t.deps.confluence = { canRead: async () => ok(false) } as never;
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.facts.some((f) => f.title === 'Restricted design')).toBe(false);
    expect(dto.threats).toEqual([]);
    expect(dto.hiddenThreats).toBe(1);
  });
});

describe('panel.get security: discarded threats and history are viewer-scoped', () => {
  async function withSecretPage() {
    const { t, reviewId } = await reviewed();
    const secret = normalizeFact({ sourceAri: 'ari:cloud:confluence:c:page/77', sourceType: 'confluence_page', title: 'Restricted design', url: '', text: 'secret', version: '1', trusted: false, origin: 'rest' });
    const facts = (await t.deps.reviews.facts(reviewId)) as { ok: true; value: never[] };
    await t.deps.reviews.saveFacts(reviewId, [...facts.value, secret]);
    return { t, reviewId, secret, visibleFactId: (facts.value[0] as unknown as { id: string }).id };
  }

  it('discarded threats are withheld (count only) when the viewer cannot see every source', async () => {
    const { t, reviewId, secret } = await withSecretPage();
    await t.deps.reviews.saveThreats(reviewId, [threat(reviewId, 1, secret.id)], [{ title: 'Secret-derived idea', stride: 'Tampering', reason: 'low_votes' }]);
    t.deps.confluence = { canRead: async () => ok(false) } as never;
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.discarded).toEqual([]);
    expect(dto.hiddenDiscarded).toBe(1);
    expect(JSON.stringify(dto)).not.toContain('Secret-derived idea');
  });

  it('a viewer who can see every source gets the discarded list', async () => {
    const { t, reviewId, secret } = await withSecretPage();
    await t.deps.reviews.saveThreats(reviewId, [threat(reviewId, 1, secret.id)], [{ title: 'Secret-derived idea', stride: 'Tampering', reason: 'low_votes' }]);
    t.deps.confluence = { canRead: async () => ok(true) } as never;
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.discarded.map((d) => d.title)).toEqual(['Secret-derived idea']);
    expect(dto.hiddenDiscarded).toBe(0);
  });

  it('requirements derived from threats the viewer cannot see are withheld', async () => {
    const { t, reviewId, secret } = await withSecretPage();
    await t.deps.reviews.saveThreats(reviewId, [threat(reviewId, 1, secret.id)], []);
    await t.deps.requirements.upsert({ id: 'req_secret', threatId: 'thr_1', issueId: ISSUE, issueKey: 'PAY-7', title: 'Secret-derived requirement', criteria: [{ given: 'g', when: 'w', then: 't' }], asvsIds: [], severity: 'High', status: 'Open' });
    t.deps.confluence = { canRead: async () => ok(false) } as never;
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.requirements.map((r) => r.title)).not.toContain('Secret-derived requirement');
    expect(dto.hiddenRequirements).toBe(1);
  });

  it('a verified requirement from an older revision whose threat the viewer cannot see stays hidden (fail closed)', async () => {
    const { t, reviewId, secret } = await withSecretPage();
    await t.deps.reviews.saveThreats(reviewId, [threat(reviewId, 9, secret.id)], []);
    await handleJob(t.deps, { kind: 'gather', issueId: ISSUE, reason: 'rerun' });
    await t.deps.requirements.upsert({ id: 'req_old_secret', threatId: 'thr_9', issueId: ISSUE, issueKey: 'PAY-7', title: 'Old secret-derived requirement', criteria: [{ given: 'g', when: 'w', then: 't' }], asvsIds: [], severity: 'High', status: 'Verified' });
    t.deps.confluence = { canRead: async () => ok(false) } as never;
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.requirements.map((r) => r.title)).not.toContain('Old secret-derived requirement');
  });

  it('a failed threat lookup makes panel.get unavailable rather than showing unscoped requirements', async () => {
    const { t } = await reviewed();
    t.deps.reviews.threats = async () => ({ ok: false, error: { code: 'upstream', message: 'sql down' } });
    expect(await panelGet(t.deps, viewer())).toEqual({ error: 'unavailable' });
  });

  it('history added/removed counts only threats the viewer can see', async () => {
    const { t, reviewId, secret, visibleFactId } = await withSecretPage();
    await t.deps.reviews.saveThreats(reviewId, [threat(reviewId, 1, secret.id), threat(reviewId, 2, visibleFactId)], []);
    t.deps.confluence = { canRead: async () => ok(false) } as never;
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.history).toEqual([expect.objectContaining({ revision: 1, added: 1, removed: 0 })]);
  });

  it('the risk score (latest and history) counts only the threats this viewer can see', async () => {
    const { t, reviewId, secret, visibleFactId } = await withSecretPage();
    await t.deps.reviews.saveThreats(reviewId, [threat(reviewId, 1, secret.id, 'Critical'), threat(reviewId, 2, visibleFactId, 'Low')], []);
    await t.deps.reviews.update(reviewId, { riskScore: 97 });
    t.deps.confluence = { canRead: async () => ok(false) } as never;
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(dto.review?.riskScore).toBeLessThan(97);
    expect(dto.history[0]!.riskScore).toBe(dto.review?.riskScore);
    // The stored verdict (which carries the unscoped score for JQL) must not leak it either.
    t.kv.data.set('verdict:10042', { ...(t.kv.data.get('verdict:10042') as object), riskScore: 97 });
    const again = await panelGet(t.deps, viewer());
    if ('error' in again) throw new Error(again.error);
    expect(JSON.stringify(again.verdict)).not.toContain('"riskScore":97');
    expect((again.verdict as { riskScore?: number } | null)?.riskScore).toBe(again.review?.riskScore);
    // A viewer who can see every source gets the stored score.
    t.deps.confluence = { canRead: async () => ok(true) } as never;
    const full = await panelGet(t.deps, viewer());
    if ('error' in full) throw new Error(full.error);
    expect(full.review?.riskScore).toBe(97);
    expect(full.history[0]!.riskScore).toBe(97);
  });

  it('an inherited reason from a parent the viewer cannot browse names "a parent work item", not its key', async () => {
    const { t } = await reviewed();
    t.kv.data.set('verdict:10042', {
      state: 'block', blockingCount: 2, maxOpenSeverity: 'High', inheritedFrom: ['SEC-9', 'PAY-1'], updatedAt: '2026-11-15T12:00:00Z', message: 'Threatline blocks Done: SEC-9: 1 open security requirement: SEC-10.',
      reasons: [
        { code: 'open_requirement', message: 'SEC-9: 1 open security requirement at High or above: SEC-10.', requirementIds: ['req_sec'], action: { label: 'Open SEC-9', href: 'https://x/browse/SEC-9' } },
        { code: 'open_requirement', message: 'PAY-1: 1 open security requirement at High or above.' },
      ],
    });
    t.jira.canBrowse = async (_a, id) => ok(id !== 'SEC-9');
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    expect(JSON.stringify(dto.verdict)).not.toMatch(/SEC-9|SEC-10|req_sec/);
    expect(dto.verdict?.reasons[0]!.message).toMatch(/^A parent work item/);
    expect(dto.verdict?.reasons[1]!.message).toBe('PAY-1: 1 open security requirement at High or above.');
    expect(dto.verdict?.inheritedFrom).toEqual(['a parent work item', 'PAY-1']);
  });
});

describe('panel.get requirements', () => {
  it('lists requirements for the current threats plus any with progress, not orphans from earlier assemblies', async () => {
    const { t } = await reviewed();
    const base = { issueId: ISSUE, issueKey: 'PAY-7', criteria: [{ given: 'g', when: 'w', then: 't' }], asvsIds: [], severity: 'High' as const };
    await t.deps.requirements.upsert({ ...base, id: 'req_orphan', threatId: 'thr_gone', title: 'Orphan', status: 'Open' });
    const dto0 = await panelGet(t.deps, viewer());
    if ('error' in dto0) throw new Error(dto0.error);
    const visibleThreat = dto0.threats[0]!.id;
    await t.deps.requirements.upsert({ ...base, id: 'req_done', threatId: visibleThreat, title: 'Verified earlier', status: 'Verified' });
    const dto = await panelGet(t.deps, viewer());
    if ('error' in dto) throw new Error(dto.error);
    const titles = dto.requirements.map((r) => r.title);
    expect(titles).not.toContain('Orphan');
    expect(titles).toContain('Verified earlier');
  });
});

describe('panel.rerun', () => {
  it('adds the threatline-review label and queues a gather, rate-limited per account', async () => {
    const { t, reviewId } = await reviewed();
    await t.deps.reviews.update(reviewId, { status: 'ready' });
    expect(await panelRerun(t.deps, viewer())).toEqual({ ok: true });
    expect(t.jira.labels).toEqual(['+threatline-review']);
    expect(t.pushed).toEqual([{ kind: 'gather', issueId: ISSUE, reason: 'rerun', actorAccountId: 'acc-1' }]);
    for (let i = 0; i < 9; i++) await panelRerun(t.deps, viewer());
    expect(await panelRerun(t.deps, viewer())).toEqual({ error: 'rate_limited' });
  });

  it('when the label is already there it is removed and added again, so the Automation re-run rule fires every time', async () => {
    const t = coreDeps({ issues: [jiraIssue({ id: ISSUE, key: 'PAY-7', labels: ['threatline-review'] })] });
    expect(await panelRerun(t.deps, viewer())).toEqual({ ok: true });
    expect(t.jira.labels).toEqual(['-threatline-review', '+threatline-review']);
  });

  it('needs edit permission', async () => {
    const { t } = await reviewed({ canEdit: false });
    expect(await panelRerun(t.deps, viewer())).toEqual({ error: 'not_found' });
    expect(t.pushed).toEqual([]);
  });

  it('a Rovo review no run has answered can be re-run at once: the Automation rule may never have fired', async () => {
    const { t } = await reviewed();
    const latest = await t.deps.reviews.latest(ISSUE);
    if (!latest.ok || !latest.value) throw new Error('review');
    await t.deps.reviews.update(latest.value.id, { status: 'awaiting_agent', samplesReceived: 0, updatedAt: t.clock.now().toISOString() });
    expect(await panelRerun(t.deps, viewer())).toEqual({ ok: true });
  });

  it('is refused while the latest review is still running, without counting a re-run; allowed once it passes the agent timeout', async () => {
    const { t } = await reviewed();
    const latest = await t.deps.reviews.latest(ISSUE);
    if (!latest.ok || !latest.value) throw new Error('review');
    await t.deps.reviews.update(latest.value.id, { status: 'awaiting_agent', samplesReceived: 1, createdAt: t.clock.now().toISOString(), updatedAt: t.clock.now().toISOString() });
    expect(await panelRerun(t.deps, viewer())).toEqual({ error: 'conflict', message: STILL_RUNNING_MESSAGE });
    expect(t.pushed).toEqual([]);
    expect(t.jira.labels).toEqual([]);
    // A run arriving later does not extend the deadline: it counts from when the review started.
    t.clock.advance(POLICY.agentTimeoutMinutes * 30_000);
    await t.deps.reviews.update(latest.value.id, { samplesReceived: 2, updatedAt: t.clock.now().toISOString() });
    expect(await panelRerun(t.deps, viewer())).toEqual({ error: 'conflict', message: STILL_RUNNING_MESSAGE });
    t.clock.advance(POLICY.agentTimeoutMinutes * 30_000);
    expect(await panelRerun(t.deps, viewer())).toEqual({ ok: true });
    expect(t.pushed).toHaveLength(1);
  });

  it('is refused on a never-reviewed work item in a project Threatline is not on for, or of a work type it does not review', async () => {
    const t = coreDeps({ issues: [jiraIssue({ id: ISSUE, key: 'OPS-7', project: { id: '1', key: 'OPS' } })] });
    expect(await panelRerun(t.deps, viewer())).toEqual({ error: 'validation', message: expect.stringContaining('not turned on for project OPS') });
    const bug = coreDeps({ issues: [jiraIssue({ id: ISSUE, key: 'PAY-7', issueType: { id: '1', name: 'Bug', subtask: false } })] });
    expect(await panelRerun(bug.deps, viewer())).toEqual({ error: 'validation', message: expect.stringContaining('does not review Bug work items') });
    expect([...t.pushed, ...bug.pushed]).toEqual([]);
    expect(bug.jira.labels).toEqual([]);
  });

  it('a work item reviewed before it was moved out of scope can still be re-run (the gate still judges it on that review)', async () => {
    const { t, reviewId } = await reviewed();
    await t.deps.reviews.update(reviewId, { status: 'ready' });
    const moved = await t.jira.issue(ISSUE);
    if (!moved.ok) throw new Error('setup');
    t.jira.issue = async () => ok({ ...moved.value, key: 'OPS-7', project: { id: '1', key: 'OPS' } });
    expect(await panelRerun(t.deps, viewer())).toEqual({ ok: true });
  });
});

describe('panel.get scope', () => {
  it('says whether Threatline reviews the work item, and the review mode', async () => {
    const { t } = await reviewed();
    expect(await panelGet(t.deps, viewer())).toMatchObject({ inScope: true, reviewMode: 'agent' });
    const out = coreDeps({ issues: [jiraIssue({ id: ISSUE, key: 'OPS-7', project: { id: '1', key: 'OPS' } })] });
    const dto = await panelGet(out.deps, viewer());
    expect(dto).toMatchObject({ inScope: false, review: null, scopeMessage: expect.stringContaining('OPS') });
    // Never reviewed and out of scope: nothing is written for it (no KVS verdict, no issue property).
    expect(out.verdicts._written.size).toBe(0);
    expect(out.kv.data.has(verdictKey(ISSUE))).toBe(false);
  });
});

describe('panel.status (the context column: the gate status alone)', () => {
  it('refuses a viewer without browse permission, or with no account, exactly like panel.get', async () => {
    const { t } = await reviewed({ canBrowse: false });
    expect(await panelStatus(t.deps, viewer())).toEqual({ error: 'not_found' });
    const ok2 = await reviewed();
    expect(await panelStatus(ok2.t.deps, { accountId: '', issueId: ISSUE })).toEqual({ error: 'not_found' });
  });

  it('returns the same verdict as panel.get with its top reason only, the review status, and nothing else', async () => {
    const { t } = await reviewed();
    t.kv.data.set('verdict:10042', {
      state: 'block', blockingCount: 2, maxOpenSeverity: 'High', inheritedFrom: [], updatedAt: '2026-11-15T12:00:00Z', message: 'gate message',
      reasons: [{ code: 'open_requirement', message: '2 open security requirements at High or above.', requirementIds: ['req_a', 'req_b'] }, { code: 'review_stale', message: 'The design or linked work changed since the last review.' }],
    });
    const full = await panelGet(t.deps, viewer());
    const s = await panelStatus(t.deps, viewer());
    if ('error' in s || 'error' in full) throw new Error('unexpected error');
    expect(s).toEqual({
      issueKey: 'PAY-7',
      verdict: { state: full.verdict!.state, blockingCount: 2, reasons: [full.verdict!.reasons[0]] },
      review: { status: 'awaiting_agent' },
      inScope: true,
      // The first look's count only: no titles, quotes or sources.
      firstLook: { risks: full.firstLook!.risks },
    });
    expect(full.firstLook!.risks).toBeGreaterThan(0);
    expect(JSON.stringify(s)).not.toMatch(/gate message|thr_|riskScore|quote/);
  });

  it('a never-reviewed item in scope: no verdict and no review', async () => {
    const t = coreDeps({ issues: [jiraIssue({ id: ISSUE, key: 'PAY-7' })] });
    expect(await panelStatus(t.deps, viewer())).toEqual({ issueKey: 'PAY-7', verdict: null, review: null, inScope: true });
  });

  it('out of scope: says why, and writes nothing', async () => {
    const out = coreDeps({ issues: [jiraIssue({ id: ISSUE, key: 'OPS-7', project: { id: '1', key: 'OPS' } })] });
    expect(await panelStatus(out.deps, viewer())).toMatchObject({ inScope: false, review: null, verdict: null, scopeMessage: expect.stringContaining('OPS') });
    expect(out.verdicts._written.size).toBe(0);
    expect(out.kv.data.has(verdictKey(ISSUE))).toBe(false);
  });

  it('computes and stores the verdict when the KVS copy is missing, like panel.get', async () => {
    const { t } = await reviewed();
    t.kv.data.delete('verdict:10042');
    const s = await panelStatus(t.deps, viewer());
    expect(!('error' in s) && s.verdict?.state).toBe('block');
    expect(t.kv.data.has('verdict:10042')).toBe(true);
  });

  it('an inherited top reason from a parent the viewer cannot browse does not name it', async () => {
    const { t } = await reviewed();
    t.kv.data.set('verdict:10042', {
      state: 'block', blockingCount: 1, maxOpenSeverity: 'High', inheritedFrom: ['SEC-9'], updatedAt: '2026-11-15T12:00:00Z',
      reasons: [{ code: 'open_requirement', message: 'SEC-9: 1 open security requirement at High or above: SEC-10.', requirementIds: ['req_sec'] }],
    });
    t.jira.canBrowse = async (_a, id) => ok(id !== 'SEC-9');
    const s = await panelStatus(t.deps, viewer());
    if ('error' in s) throw new Error(s.error);
    expect(JSON.stringify(s)).not.toMatch(/SEC-9|SEC-10|req_sec/);
    expect(s.verdict?.reasons[0]!.message).toMatch(/^A parent work item/);
  });

  it('flags an inactive license, as panel.get does', async () => {
    const { t } = await reviewed();
    t.setLicense('unlicensed');
    expect(await panelStatus(t.deps, viewer())).toMatchObject({ licenseInactive: true });
    t.setLicense('licensed');
    expect(await panelStatus(t.deps, viewer())).not.toHaveProperty('licenseInactive');
  });
});

describe('threat.explain', () => {
  it('is deterministic: plain language story, fixes and framework references', async () => {
    const { t, reviewId } = await reviewed();
    const facts = (await t.deps.reviews.facts(reviewId)) as { ok: true; value: Array<{ id: string }> };
    await t.deps.reviews.saveThreats(reviewId, [{ ...threat(reviewId, 1, facts.value[0]!.id), mappings: [{ framework: 'ASVS5', refId: 'V2.1.1' }, { framework: 'CWE', refId: 'CWE-841' }] }], []);
    const r = await threatExplain(t.deps, viewer(), { reviewId, threatId: 'thr_1' });
    if ('error' in r) throw new Error(r.error);
    expect(r.story).toContain('Plain 1');
    expect(r.refs.map((x) => x.id)).toEqual(['V2.1.1', 'CWE-841']);
    expect(r.refs[1]!.url).toBe('https://cwe.mitre.org/data/definitions/841.html');
    expect(r.fixes.length).toBeGreaterThan(0);
  });

  it('a threat from another work item is not_found', async () => {
    const { t, reviewId } = await reviewed();
    expect(await threatExplain(t.deps, { accountId: 'acc-1', issueId: '99999' }, { reviewId, threatId: 'thr_1' })).toEqual({ error: 'not_found' });
  });
});

describe('panel.enrich (security: graph facts are per viewer)', () => {
  it('returns new graph facts to the asking viewer only and never stores them in the shared review', async () => {
    const { t, reviewId } = await reviewed();
    const graphFact = normalizeFact({ sourceAri: 'ari:cloud:graph::commit/abc', sourceType: 'commit', title: 'Linked commit abc', url: '', text: '', version: 'graph', trusted: true, origin: 'graph' });
    const enricher = { enrich: async () => ok({ facts: [graphFact], partial: true, reasons: ['scope_or_empty:issueTeam'] }) };
    const r = await panelEnrich(t.deps, { ...viewer(), cloudId: 'c' }, enricher);
    expect(r).toEqual({ added: 1, partial: true, facts: [expect.objectContaining({ id: graphFact.id, origin: 'graph', sourceType: 'commit' })] });
    const facts = (await t.deps.reviews.facts(reviewId)) as { ok: true; value: Array<{ origin: string }> };
    expect(facts.value.some((f) => f.origin === 'graph')).toBe(false);
  });
});

describe('panel.delivery (Teamwork Graph: shipped while security requirements are open)', () => {
  const prod = (over: Partial<LinkedDeployment> = {}): LinkedDeployment => ({
    id: 'd1', name: 'Deploy #42', url: null, state: 'SUCCESSFUL', environment: { name: 'prod-eu', type: 'PRODUCTION' }, at: '2026-11-21T09:00:00.000Z', ...over,
  });
  const source = (links: Partial<DeliveryLinks>) => {
    const asked: string[] = [];
    return { asked, links: async (ari: string) => (asked.push(ari), { pullRequests: [], deployments: [], vulnerabilities: [], partial: false, reasons: [], ...links }) };
  };
  const blocking = { state: 'block', blockingCount: 3, maxOpenSeverity: 'High', reasons: [], inheritedFrom: [], updatedAt: '2026-11-21T00:00:00Z' };

  it('flags a successful production deployment while the gate blocks, asking for this work item only', async () => {
    const { t } = await reviewed();
    t.kv.data.set(verdictKey(ISSUE), blocking);
    const s = source({ deployments: [prod(), prod({ id: 'd2', environment: { name: 'staging', type: 'STAGING' } }), prod({ id: 'd3', state: 'FAILED' })], pullRequests: [{ id: 'p1', title: '#1 x', url: null, status: 'MERGED', updatedAt: null }] });
    const r = await panelDelivery(t.deps, { ...viewer(), cloudId: 'c0ffee' }, s);
    if ('error' in r) throw new Error(r.error);
    expect(s.asked).toEqual(['ari:cloud:jira:c0ffee:issue/10042']);
    expect(r.shippedWhileOpen).toEqual({ deployments: [prod()], openRequirements: 3, maxOpenSeverity: 'High', gate: 'block' });
    expect(r.mergedWhileOpen).toBe(1);
    expect(r.deployments).toHaveLength(3);
  });

  it('a passing gate (or no verdict) raises nothing, but still lists the links', async () => {
    const { t } = await reviewed();
    t.kv.data.set(verdictKey(ISSUE), { ...blocking, state: 'pass', blockingCount: 0, maxOpenSeverity: null });
    const r = await panelDelivery(t.deps, { ...viewer(), cloudId: 'c' }, source({ deployments: [prod()] }));
    if ('error' in r) throw new Error(r.error);
    expect(r.shippedWhileOpen).toBeNull();
    expect(r.mergedWhileOpen).toBe(0);
    expect(r.deployments).toHaveLength(1);
  });

  it('a viewer who cannot browse the work item gets not_found and the graph is never asked', async () => {
    const { t } = await reviewed({ canBrowse: false });
    const s = source({ deployments: [prod()] });
    expect(await panelDelivery(t.deps, { ...viewer(), cloudId: 'c' }, s)).toEqual({ error: 'not_found' });
    expect(s.asked).toEqual([]);
  });

  it('a graph failure degrades to an empty, partial result', async () => {
    const { t } = await reviewed();
    const r = await panelDelivery(t.deps, { ...viewer(), cloudId: 'c' }, { links: async () => { throw new Error('boom'); } });
    expect(r).toEqual({ pullRequests: [], deployments: [], shippedWhileOpen: null, mergedWhileOpen: 0, vulnerabilities: [], openVulnerabilities: null, partial: true });
  });

  const vuln = (over: Partial<LinkedVulnerability> = {}): LinkedVulnerability => ({
    id: 'v1', name: 'SSRF in webhook client', url: null, severity: 'CRITICAL', kind: 'SCA', status: 'OPEN', open: true, provider: 'Snyk', at: null, ...over,
  });

  it('open critical or high vulnerabilities raise an alert even when the gate passes', async () => {
    const { t } = await reviewed();
    t.kv.data.set(verdictKey(ISSUE), { ...blocking, state: 'pass', blockingCount: 0, maxOpenSeverity: null });
    const r = await panelDelivery(t.deps, { ...viewer(), cloudId: 'c' }, source({
      vulnerabilities: [vuln(), vuln({ id: 'v2', severity: 'HIGH', provider: 'GitHub' }), vuln({ id: 'v3', severity: 'LOW' }), vuln({ id: 'v4', severity: 'CRITICAL', status: 'FIXED', open: false })],
    }));
    if ('error' in r) throw new Error(r.error);
    expect(r.openVulnerabilities).toEqual({ severe: 2, unrated: 0, open: 3, worst: 'CRITICAL', providers: ['Snyk', 'GitHub'] });
    expect(r.vulnerabilities).toHaveLength(4);
  });

  it('an open vulnerability with no reported severity raises the alert: it may be critical', async () => {
    const { t } = await reviewed();
    const r = await panelDelivery(t.deps, { ...viewer(), cloudId: 'c' }, source({
      vulnerabilities: [vuln({ severity: 'UNKNOWN', provider: 'GitHub Security' }), vuln({ id: 'v2', severity: 'LOW' }), vuln({ id: 'v3', severity: 'UNKNOWN', open: false, status: 'CLOSED' })],
    }));
    if ('error' in r) throw new Error(r.error);
    expect(r.openVulnerabilities).toEqual({ severe: 0, unrated: 1, open: 2, worst: 'UNKNOWN', providers: ['GitHub Security'] });
  });

  it('only low, medium or closed vulnerabilities raise nothing', async () => {
    const { t } = await reviewed();
    const r = await panelDelivery(t.deps, { ...viewer(), cloudId: 'c' }, source({ vulnerabilities: [vuln({ severity: 'MEDIUM' }), vuln({ id: 'v2', open: false, status: 'ACCEPTED_RISK' })] }));
    if ('error' in r) throw new Error(r.error);
    expect(r.openVulnerabilities).toBeNull();
  });
});
