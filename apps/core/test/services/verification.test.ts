import { describe, expect, it } from 'vitest';
import { FakeLlm } from '../../../../packages/core/test/fakes/fake-llm.js';
import { ciVerify, type CiVerifyResponse } from '../../src/webtriggers/ci-verify.js';
import { toStaticOutput } from '../../src/webtriggers/ci-static.js';
import { createCiToken } from '../../src/services/ci-tokens.js';
import { handleJob } from '../../src/consumers/review-consumer.js';
import { readVerdict } from '../../src/services/verdict-service.js';
import { requirementsConfirm, requirementsSetStatus } from '../../src/resolvers/requirements.js';
import { verifyRequirement } from '../../src/actions/verify-requirement.js';
import { panelGet } from '../../src/resolvers/panel.js';
import { POLICY } from '../support/core-deps.js';
import type { fixedClock } from '../../../../packages/core/test/fakes/fixed-clock.js';
import { ok } from '@threatline/shared';
import { ADMIN, CHAMP, CHAMPIONS, DEV, ISSUE, LEADS, reviewed } from '../support/reviewed.js';

const SHA = 'ab'.repeat(20);
const RUN = 'https://bitbucket.org/acme/payments/pipelines/results/42';
const PR = 'https://bitbucket.org/acme/payments/pull-requests/7';
const DIFF = `diff --git a/src/webhooks/refund.ts b/src/webhooks/refund.ts
--- a/src/webhooks/refund.ts
+++ b/src/webhooks/refund.ts
@@ -10,2 +10,3 @@ export async function onRefund(req, res) {
   const raw = await readRaw(req);
+  if (!verifySignature(raw, req.headers['x-signature'], env.WEBHOOK_SECRET)) return res.status(401).end();
   await payout(event);
`;
const FIXED = (req: { user: string }) =>
  JSON.stringify({
    results: [...req.user.matchAll(/^(R\d+) \[/gm)].map((m) => ({
      id: m[1],
      verdict: 'fixed',
      reason: 'verifySignature guards onRefund',
      quotes: [{ path: 'src/webhooks/refund.ts', line: 11, text: "if (!verifySignature(raw, req.headers['x-signature'], env.WEBHOOK_SECRET))" }],
    })),
  });

/**
 * PAY-7 with one open High requirement, on the default policy (separation of duties on). The other requirements are
 * Verified and confirmed by a champion, so the verdict turns on the one under test.
 */
async function setup() {
  const r = await reviewed();
  // After separation of duties began (verifications before it are grandfathered: core/verdict.ts).
  (r.t.deps.clock as ReturnType<typeof fixedClock>).set('2026-12-05T12:00:00Z');
  const { independentVerification: _off, ...defaults } = POLICY;
  await r.t.deps.config.setSite(defaults);
  for (const q of await r.reqs()) if (q.id !== r.req.id) await r.t.deps.requirements.upsert({ ...q, confirmedBy: { accountId: CHAMP, at: '2026-11-14T00:00:00.000Z' } });
  await handleJob(r.t.deps, { kind: 'verdict', issueId: ISSUE });
  const verdict = async () => ((await readVerdict(r.t.deps, ISSUE)) as { ok: true; value: { state: string; reasons: Array<{ code: string; message: string; requirementIds?: string[] }> } }).value;
  const current = async () => (await r.reqs()).find((q) => q.id === r.req.id)!;
  const verify = (who: string) => requirementsSetStatus(r.t.deps, { accountId: who, issueId: ISSUE }, { requirementId: r.req.id, status: 'Verified', evidence: { kind: 'pr', ref: PR } });
  const ledger = async () => ((await r.t.deps.ledger.all()) as { ok: true; value: Array<{ eventType: string; actor: string; payload: Record<string, unknown> }> }).value;
  return { ...r, verdict, current, verify, ledger };
}

describe('separation of duties: a Verified requirement that would block counts only when someone independent stands behind it', () => {
  it('an editor (the gated developer) can mark it Verified, but Done stays blocked until a champion confirms it', async () => {
    const s = await setup();
    expect((await s.verdict()).state).toBe('block');
    expect(await s.verify(DEV)).toMatchObject({ status: 'Verified', verifiedBy: DEV });
    expect((await s.current()).confirmedBy).toBeUndefined();
    const v = await s.verdict();
    expect(v.state).toBe('block');
    expect(v.reasons).toEqual([expect.objectContaining({ code: 'verification_unconfirmed', requirementIds: [s.req.id], message: expect.stringMatching(/security champion to confirm it, or CI to send the pull request's change/) })]);

    // Only a champion can confirm; the confirmation is ledgered before it is saved, and Done opens.
    expect(await requirementsConfirm(s.t.deps, { accountId: DEV, issueId: ISSUE }, { requirementId: s.req.id })).toMatchObject({ error: 'forbidden' });
    expect(await requirementsConfirm(s.t.deps, { accountId: CHAMP, issueId: ISSUE }, { requirementId: s.req.id })).toMatchObject({ status: 'Verified', confirmedBy: { accountId: CHAMP } });
    expect((await s.verdict()).state).toBe('pass');
    expect((await s.ledger()).at(-1)).toMatchObject({ eventType: 'requirement.verification_confirmed', actor: CHAMP, payload: { requirementId: s.req.id, verifiedBy: DEV, evidence: PR } });
  });

  it("a champion's own verification needs no one else; any later status change clears the confirmation", async () => {
    const s = await setup();
    expect(await s.verify(CHAMP)).toMatchObject({ status: 'Verified', confirmedBy: { accountId: CHAMP } });
    expect((await s.verdict()).state).toBe('pass');
    expect((await s.ledger()).find((e) => e.eventType === 'requirement.verified' && e.actor === CHAMP)?.payload).toMatchObject({ byChampion: true });
    // Reopened and re-verified by the developer: the earlier confirmation does not carry over.
    await requirementsSetStatus(s.t.deps, { accountId: DEV, issueId: ISSUE }, { requirementId: s.req.id, status: 'InProgress' });
    expect((await s.current()).confirmedBy).toBeUndefined();
    await s.verify(DEV);
    expect((await s.verdict()).reasons.map((x) => x.code)).toEqual(['verification_unconfirmed']);
  });

  it("security: a coding agent's verification never counts as a champion's, even when the champion's agent made it", async () => {
    const s = await setup();
    const r = await verifyRequirement({ requirementId: s.req.id, prUrl: PR, context: { accountId: CHAMP, agentId: 'agent-1', cloudId: 'c' } } as never, s.t.deps);
    if ('error' in r) throw new Error(JSON.stringify(r));
    expect(r).toMatchObject({ status: 'Verified', verdict: 'block', message: expect.stringMatching(/counts towards Done once a security champion confirms it/) });
    expect((await s.current()).confirmedBy).toBeUndefined();
  });

  it('CI that reports passing tests without the change verifies, but the gate waits for a champion and says to send the diff', async () => {
    const s = await setup();
    const created = await createCiToken(s.t.deps, ADMIN, { projects: ['PAY'] });
    if (!created.ok) throw new Error('token');
    const res = await ciVerify(s.t.deps, {
      method: 'POST',
      headers: { authorization: [`Bearer ${created.value.token}`] },
      body: JSON.stringify({ issueKey: 'PAY-7', repo: 'acme/payments', commitSha: SHA, runUrl: RUN, results: [{ name: `t [${s.req.id}]`, status: 'passed' }] }),
    });
    expect(JSON.parse(res.body) as CiVerifyResponse).toMatchObject({ verdict: 'block', verified: 1, fixCheck: 'not_sent' });
    expect(toStaticOutput(res)).toEqual({ outputKey: 'recorded-no-diff' });
    expect((await s.current()).status).toBe('Verified');
    expect((await s.verdict()).reasons.map((x) => x.code)).toEqual(['verification_unconfirmed']);
  });

  it('CI that sends the change, and a fix check that shows it fixed, opens Done with no champion', async () => {
    const s = await setup();
    s.t.deps.llm = new FakeLlm({ fix_check: FIXED });
    const created = await createCiToken(s.t.deps, ADMIN, { projects: ['PAY'] });
    if (!created.ok) throw new Error('token');
    await ciVerify(s.t.deps, {
      method: 'POST',
      headers: { authorization: [`Bearer ${created.value.token}`] },
      body: JSON.stringify({ issueKey: 'PAY-7', repo: 'acme/payments', commitSha: SHA, runUrl: RUN, prUrl: PR, diff: DIFF, results: [{ name: `t [${s.req.id}]`, status: 'passed' }] }),
    });
    for (const j of s.t.pushed.splice(0)) await handleJob(s.t.deps, j);
    expect((await s.verdict()).state).toBe('pass');
  });

  it("a champion's own verification is marked self-confirmed in the ledger; a developer's confirmed by a champion is not", async () => {
    const s = await setup();
    await s.verify(CHAMP);
    expect((await s.ledger()).find((e) => e.eventType === 'requirement.verified' && e.actor === CHAMP)?.payload).toMatchObject({ byChampion: true, selfConfirmed: true });
    await requirementsSetStatus(s.t.deps, { accountId: DEV, issueId: ISSUE }, { requirementId: s.req.id, status: 'InProgress' });
    await s.verify(DEV);
    expect((await s.ledger()).filter((e) => e.eventType === 'requirement.verified').at(-1)?.payload).not.toHaveProperty('selfConfirmed');
    await requirementsConfirm(s.t.deps, { accountId: CHAMP, issueId: ISSUE }, { requirementId: s.req.id });
    expect((await s.ledger()).at(-1)?.payload).not.toHaveProperty('selfConfirmed');
  });

  it("a champion who confirms their own agent's verification is recorded as self-confirmed (default policy)", async () => {
    const s = await setup();
    const r = await verifyRequirement({ requirementId: s.req.id, prUrl: PR, context: { accountId: CHAMP, agentId: 'agent-1', cloudId: 'c' } } as never, s.t.deps);
    if ('error' in r) throw new Error(JSON.stringify(r));
    expect(await requirementsConfirm(s.t.deps, { accountId: CHAMP, issueId: ISSUE }, { requirementId: s.req.id })).toMatchObject({ confirmedBy: { accountId: CHAMP } });
    expect((await s.ledger()).at(-1)).toMatchObject({ eventType: 'requirement.verification_confirmed', payload: { verifiedBy: CHAMP, selfConfirmed: true } });
    expect((await s.verdict()).state).toBe('pass');
  });

  it('a site can turn it off: anyone who can edit the work item may then clear the gate', async () => {
    const s = await setup();
    await s.t.deps.config.setSite({ ...POLICY, independentVerification: false });
    await s.verify(DEV);
    expect((await s.verdict()).state).toBe('pass');
  });
});

describe("strict separation of duties: a champion's own verification needs a second champion (requireSecondChampion)", () => {
  const CHAMP2 = 'acc-champ-2';
  async function strict() {
    const s = await setup();
    const { independentVerification: _off, ...defaults } = POLICY;
    await s.t.deps.config.setSite({ ...defaults, requireSecondChampion: true });
    const groups: Record<string, string[]> = { [DEV]: [LEADS], [CHAMP]: [CHAMPIONS], [CHAMP2]: [CHAMPIONS] };
    s.t.jira.groupsOf = async (id) => ok(groups[id] ?? []);
    return s;
  }

  it("off by default: a champion's own verification confirms itself and clears the gate", async () => {
    const s = await setup();
    expect(await s.verify(CHAMP)).toMatchObject({ confirmedBy: { accountId: CHAMP } });
    expect((await s.verdict()).state).toBe('pass');
    expect(await panelGet(s.t.deps, { accountId: CHAMP, issueId: ISSUE })).not.toHaveProperty('requireSecondChampion');
  });

  it("on: a champion's own Verified does not confirm itself; they cannot confirm it; another champion can", async () => {
    const s = await strict();
    const verified = await s.verify(CHAMP);
    expect(verified).toMatchObject({ status: 'Verified', verifiedBy: CHAMP });
    expect((verified as { confirmedBy?: unknown }).confirmedBy).toBeUndefined();
    expect((await s.ledger()).filter((e) => e.eventType === 'requirement.verified').at(-1)?.payload).not.toHaveProperty('selfConfirmed');
    const v = await s.verdict();
    expect(v.state).toBe('block');
    expect(v.reasons.map((x) => x.code)).toEqual(['verification_unconfirmed']);

    expect(await requirementsConfirm(s.t.deps, { accountId: CHAMP, issueId: ISSUE }, { requirementId: s.req.id })).toMatchObject({ error: 'forbidden' });
    expect((await s.current()).confirmedBy).toBeUndefined();
    // The panel learns the rule, so it offers Confirm verified to the other champions only.
    expect(await panelGet(s.t.deps, { accountId: CHAMP, issueId: ISSUE })).toMatchObject({ requireSecondChampion: true });
    expect(await requirementsConfirm(s.t.deps, { accountId: CHAMP2, issueId: ISSUE }, { requirementId: s.req.id })).toMatchObject({ confirmedBy: { accountId: CHAMP2 } });
    expect((await s.verdict()).state).toBe('pass');
  });

  it('on: a self-confirmation saved before the site turned it on no longer counts, and a second champion replaces it', async () => {
    const s = await setup();
    await s.verify(CHAMP);
    expect((await s.verdict()).state).toBe('pass');
    const { independentVerification: _off, ...defaults } = POLICY;
    await s.t.deps.config.setSite({ ...defaults, requireSecondChampion: true });
    const groups: Record<string, string[]> = { [DEV]: [LEADS], [CHAMP]: [CHAMPIONS], [CHAMP2]: [CHAMPIONS] };
    s.t.jira.groupsOf = async (id) => ok(groups[id] ?? []);
    await handleJob(s.t.deps, { kind: 'verdict', issueId: ISSUE });
    expect((await s.verdict()).reasons.map((x) => x.code)).toEqual(['verification_unconfirmed']);
    expect(await requirementsConfirm(s.t.deps, { accountId: CHAMP2, issueId: ISSUE }, { requirementId: s.req.id })).toMatchObject({ confirmedBy: { accountId: CHAMP2 } });
    expect((await s.verdict()).state).toBe('pass');
  });

  it("on: a developer's verification still needs just one champion", async () => {
    const s = await strict();
    await s.verify(DEV);
    expect(await requirementsConfirm(s.t.deps, { accountId: CHAMP, issueId: ISSUE }, { requirementId: s.req.id })).toMatchObject({ confirmedBy: { accountId: CHAMP } });
    expect((await s.verdict()).state).toBe('pass');
  });
});
