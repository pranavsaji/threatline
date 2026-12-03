import { describe, expect, it } from 'vitest';
import { appError, err, ok, type FixCheckRecord, type Requirement } from '@threatline/shared';
import { FakeLlm } from '../../../../packages/core/test/fakes/fake-llm.js';
import { ciVerify } from '../../src/webtriggers/ci-verify.js';
import { createCiToken } from '../../src/services/ci-tokens.js';
import { handleJob } from '../../src/consumers/review-consumer.js';
import { readVerdict } from '../../src/services/verdict-service.js';
import { fixCheckConfirm } from '../../src/resolvers/requirements.js';
import { panelRerun } from '../../src/resolvers/panel.js';
import { adminPurgeProject } from '../../src/resolvers/admin.js';
import { requestAttestation } from '../../src/services/attestation-service.js';
import { setRequirementStatus } from '../../src/services/requirements-service.js';
import { markFixCovered, postFixBriefs } from '../../src/services/fix-check-service.js';
import { legacyFixCheckKey, readFixCheck } from '../../src/services/fix-check-store.js';
import { validateTransition } from '../../src/validators/validate-transition.js';
import { ADMIN, CHAMP, DEV, ISSUE, reviewed } from '../support/reviewed.js';
import { jiraIssue } from '../support/core-deps.js';

/**
 * Regression tests for the second round of the arena audit (docs/SECURITY_REVIEW.md, "Arena audit, 2026-11-29"): each
 * failed before its fix.
 */
const SHA = 'ab'.repeat(20);
const SHA2 = 'cd'.repeat(20);
const RUN = 'https://bitbucket.org/acme/payments/pipelines/results/42';
const PR = 'https://bitbucket.org/acme/payments/pull-requests/7';
const DIFF = `diff --git a/src/webhooks/refund.ts b/src/webhooks/refund.ts
--- a/src/webhooks/refund.ts
+++ b/src/webhooks/refund.ts
@@ -10,2 +10,4 @@ export async function onRefund(req, res) {
   const raw = await readRaw(req);
+  if (!verifySignature(raw, req.headers['x-signature'], env.WEBHOOK_SECRET)) return res.status(401).end();
+  const event = JSON.parse(raw);
   await payout(event);
`;
const reply = (verdict: 'fixed' | 'not_addressed') => (req: { user: string }) =>
  JSON.stringify({
    results: [...req.user.matchAll(/^(R\d+) \[/gm)].map((m) => ({
      id: m[1],
      verdict,
      reason: verdict === 'fixed' ? 'verifySignature guards onRefund' : 'nothing checks the signature',
      quotes: verdict === 'fixed' ? [{ path: 'src/webhooks/refund.ts', line: 11, text: "if (!verifySignature(raw, req.headers['x-signature'], env.WEBHOOK_SECRET))" }] : [],
      ...(verdict === 'fixed' ? {} : { missing: 'a signature check', suggestion: { summary: 'check it', code: 'verifySignature(raw, sig, secret)' } }),
    })),
  });

async function setup(verdict: 'fixed' | 'not_addressed' = 'not_addressed') {
  const r = await reviewed();
  r.t.deps.llm = new FakeLlm({ fix_check: reply(verdict) });
  await r.t.deps.requirements.upsert({ ...(r.req as Requirement), subtaskKey: 'PAY-101' });
  const sub = jiraIssue({ id: '20001', key: 'PAY-101', parent: { id: ISSUE, key: 'PAY-7' } });
  const story = jiraIssue({ id: ISSUE, key: 'PAY-7' });
  r.t.jira.issue = async (ref) => ok(ref === 'PAY-101' || ref === '20001' ? sub : story);
  await r.t.deps.issues.upsert({ issueId: '20001', issueKey: 'PAY-101', projectKey: 'PAY', parentId: ISSUE });
  const created = await createCiToken(r.t.deps, ADMIN, { projects: ['PAY'] });
  if (!created.ok) throw new Error('token');
  const report = (over: Record<string, unknown> = {}) =>
    ciVerify(r.t.deps, {
      method: 'POST',
      headers: { authorization: [`Bearer ${created.value.token}`] },
      body: JSON.stringify({ issueKey: 'PAY-7', repo: 'acme/payments', commitSha: SHA, runUrl: RUN, prUrl: PR, diff: DIFF, results: [{ name: `t [${r.req.id}]`, status: 'passed' }], ...over }),
    });
  const run = async () => {
    for (let k = 0; k < 6; k++) {
      const jobs = r.t.pushed.splice(0);
      if (jobs.length === 0) return;
      for (const j of jobs) await handleJob(r.t.deps, j);
    }
  };
  const codes = async (id = ISSUE) => (((await readVerdict(r.t.deps, id)) as { ok: true; value: { reasons: Array<{ code: string }> } }).value?.reasons ?? []).map((x) => x.code);
  const state = async (id = ISSUE) => ((await readVerdict(r.t.deps, id)) as { ok: true; value: { state: string } | undefined }).value?.state;
  const record = async (repo = 'acme/payments') => ((await readFixCheck(r.t.deps, ISSUE, repo)) as { ok: true; value: FixCheckRecord | null }).value;
  const attest = async (issueKey: string) => {
    const a = await requestAttestation(r.t.deps, { issueKey, repo: 'acme/payments', commitSha: SHA, accountId: DEV });
    if (!a.ok) throw new Error(a.error.code);
    return 'blocking' in a.value ? a.value.blocking.map((b) => b.code) : 'issued';
  };
  return { ...r, report, run, codes, state, record, attest };
}

describe('arena audit round 2', () => {
  it('R2-1 (high): while the story is re-reviewed, its requirement sub-task neither passes Done nor gets an attestation', async () => {
    const s = await setup();
    expect(await s.attest('PAY-101')).toEqual(['open_requirement']);
    await panelRerun(s.t.deps, { accountId: DEV, issueId: ISSUE });
    await s.run();
    expect(await s.codes()).toContain('agent_missing');
    expect(await s.attest('PAY-101')).toContain('agent_missing');
    expect(await s.state('20001')).toBe('block');
    expect((await validateTransition(s.t.deps, { issue: { id: '20001', key: 'PAY-101' } })).result).toBe(false);
  });

  it('R2-2: a new check and a champion’s confirmation both reach the requirement’s sub-task', async () => {
    const s = await setup();
    await s.report();
    expect(s.t.pushed).toContainEqual({ kind: 'propagate', issueId: ISSUE });
    await s.run();
    expect(await s.codes('20001')).toEqual(['fix_unconfirmed']);
    expect(await fixCheckConfirm(s.t.deps, { accountId: CHAMP, issueId: ISSUE }, { requirementId: s.req.id })).toEqual({ ok: true });
    await s.run();
    expect(await s.state('20001')).toBe('pass');
  });

  it('R2-3: a champion’s confirmation on a record still under the 5.18 key takes effect, and migrates it', async () => {
    const s = await setup();
    await s.report();
    await s.run();
    const rec = (await s.record())!;
    // Rewind to the 5.18 layout: one record under fixcheck:<issueId>, no index, no coverage list.
    for (const k of [...s.t.kv.data.keys()]) if (k.startsWith('fixcheck')) s.t.kv.data.delete(k);
    s.t.kv.data.set(legacyFixCheckKey(ISSUE), { ...rec, covered: undefined });
    await handleJob(s.t.deps, { kind: 'verdict', issueId: ISSUE });
    expect(await s.codes()).toEqual(['fix_unconfirmed']);
    expect(await fixCheckConfirm(s.t.deps, { accountId: CHAMP, issueId: ISSUE }, { requirementId: s.req.id })).toEqual({ ok: true });
    expect(await s.state()).toBe('pass');
    expect(s.t.kv.data.has(legacyFixCheckKey(ISSUE))).toBe(false);
  });

  it('R2-4: verifying by the pull request link after the check settled covers it, so a later swap to a note cannot shed the hold', async () => {
    const s = await setup();
    // CI reports the change but no passing test for the requirement: it stays Open, so nothing covers it yet.
    await s.report({ results: [] });
    await s.run();
    await setRequirementStatus(s.t.deps, { accountId: DEV, issueId: ISSUE }, { requirementId: s.req.id, status: 'Verified', evidence: { kind: 'pr', ref: PR } });
    expect(await s.codes()).toEqual(['fix_unconfirmed']);
    const r = ((await s.t.deps.requirements.get(s.req.id)) as { ok: true; value: Requirement }).value;
    await s.t.deps.requirements.upsert({ ...r, evidence: { kind: 'manual', ref: 'fixed it, trust me', attester: DEV } });
    await handleJob(s.t.deps, { kind: 'verdict', issueId: ISSUE });
    expect(await s.codes()).toEqual(['fix_unconfirmed']);
  });

  it('R2-5: marking coverage never rewrites the record (a settled check stays settled)', async () => {
    const s = await setup('fixed');
    await s.report();
    await s.run();
    expect((await s.record())!.status).toBe('done');
    await markFixCovered(s.t.deps, ISSUE, 'acme/payments', ['req_other']);
    const after = (await s.record())!;
    expect(after.status).toBe('done');
    expect(after.covered).toContain('req_other');
  });

  it('R2-6: a fix check that could not be queued recomputes the story’s verdict at once (it holds)', async () => {
    const s = await setup('fixed');
    await s.report();
    await s.run();
    expect(await s.state()).toBe('pass');
    // A new commit arrives while the queue is down: its check cannot run, so the verified requirement it covers holds.
    s.t.deps.queue.push = async () => err(appError('upstream', 'queue down'));
    expect((await s.report({ commitSha: SHA2 })).statusCode).toBe(503);
    expect(await s.codes()).toEqual(['fix_unconfirmed']);
  });

  it('R2-7: a follow-up change that leaves the fix’s files alone keeps it fixed; one that touches them is judged afresh', async () => {
    const s = await setup('fixed');
    await s.report();
    await s.run();
    expect(await s.codes()).toEqual([]);
    s.t.deps.llm = new FakeLlm({ fix_check: reply('not_addressed') });
    const other = 'diff --git a/src/email.ts b/src/email.ts\n--- a/src/email.ts\n+++ b/src/email.ts\n@@ -1,1 +1,2 @@\n const a = 1;\n+await otp.verify(user, code);\n';
    await s.report({ commitSha: SHA2, diff: other, prUrl: 'https://bitbucket.org/acme/payments/pull-requests/8' });
    await s.run();
    const carried = (await s.record())!.findings.find((f) => f.requirementId === s.req.id)!;
    expect(carried).toMatchObject({ verdict: 'fixed', carriedFrom: SHA });
    expect(await s.codes()).toEqual([]);
    // The next change edits the fix's own file: judged afresh, and held.
    await s.report({ commitSha: 'ef'.repeat(20), diff: DIFF.replace('+  const event', '+  const evt') });
    await s.run();
    expect(await s.codes()).toEqual(['fix_unconfirmed']);
  });

  it('R2-8: two deliveries of the same settled job post a brief once', async () => {
    const s = await setup();
    await s.report();
    await s.run();
    const before = s.t.jira.commented.filter((c) => c.issueId === 'PAY-101').length;
    // Clear the record's own marker, as if both deliveries had read the record before either saved it.
    const rec = (await s.record())!;
    s.t.kv.data.set(`fixcheck:${ISSUE}:acme#payments`, { ...rec, briefs: [] });
    await Promise.all([postFixBriefs(s.t.deps, ISSUE, 'acme/payments', SHA), postFixBriefs(s.t.deps, ISSUE, 'acme/payments', SHA)]);
    expect(s.t.jira.commented.filter((c) => c.issueId === 'PAY-101').length).toBe(before);
  });

  it('R2-9: purging a project deletes its work items’ fix checks', async () => {
    const s = await setup();
    await s.report();
    await s.run();
    expect([...s.t.kv.data.keys()].some((k) => k.startsWith(`fixcheck:${ISSUE}`))).toBe(true);
    const res = await adminPurgeProject(s.t.deps, { accountId: ADMIN }, { projectKey: 'OLD', confirm: 'OLD' });
    expect(res).not.toHaveProperty('issueIds');
    expect([...s.t.kv.data.keys()].filter((k) => k.includes(`:${ISSUE}`) && k.startsWith('fixcheck'))).toEqual([]);
  });
});

describe('arena audit: the two items left open', () => {
  it('the Done-gate message of a requirement sub-task never names its parent work item, and links to the sub-task', async () => {
    const s = await setup();
    await handleJob(s.t.deps, { kind: 'verdict', issueId: '20001' });
    const gate = await validateTransition(s.t.deps, { issue: { id: '20001', key: 'PAY-101' } });
    expect(gate.result).toBe(false);
    expect(gate.errorMessage).toContain('its parent work item');
    expect(gate.errorMessage).toContain('/browse/PAY-101');
    expect(gate.errorMessage).not.toContain('PAY-7');
    const stored = s.t.kv.data.get('verdict:20001') as { panelUrl: string; reasons: Array<{ message: string }> };
    expect(stored.panelUrl).toMatch(/\/browse\/PAY-101$/);
    expect(JSON.stringify(stored.reasons)).not.toContain('PAY-7');
  });

  it('a sub-task held while its story is re-reviewed does not name the story either', async () => {
    const s = await setup();
    await panelRerun(s.t.deps, { accountId: DEV, issueId: ISSUE });
    await s.run();
    const gate = await validateTransition(s.t.deps, { issue: { id: '20001', key: 'PAY-101' } });
    expect(gate.result).toBe(false);
    expect(gate.errorMessage).not.toContain('PAY-7');
  });

  it('purging a project deletes the fix-brief claim markers, and only that work item’s', async () => {
    const s = await setup();
    await s.report();
    await s.run();
    expect([...s.t.kv.data.keys()].some((k) => k.startsWith(`fixbrief:${ISSUE}:`))).toBe(true);
    s.t.kv.data.set(`fixbrief:${ISSUE}9:acme#payments:${SHA}:req_x`, 'kept');
    await adminPurgeProject(s.t.deps, { accountId: ADMIN }, { projectKey: 'OLD', confirm: 'OLD' });
    expect([...s.t.kv.data.keys()].filter((k) => k.startsWith(`fixbrief:${ISSUE}:`))).toEqual([]);
    expect(s.t.kv.data.has(`fixbrief:${ISSUE}9:acme#payments:${SHA}:req_x`)).toBe(true);
  });
});
