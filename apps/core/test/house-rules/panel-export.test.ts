import { describe, expect, it } from 'vitest';
import { contextHash, normalizeFact } from '@threatline/core';
import { ok, type AgentThreatModel, type ContextFact } from '@threatline/shared';
import { handleJob } from '../../src/consumers/review-consumer.js';
import { panelExport } from '../../src/resolvers/panel.js';
import { HOUSE_RULES_STAGE } from '../../src/services/house-rules.js';
import { ISSUE, reviewed } from '../support/reviewed.js';

const V = { accountId: 'acc-dev', issueId: ISSUE };
const NEW_TEXT = 'Refunds are also accepted from a partner SFTP drop that is processed every night without review.';
const sftp = { stride: 'Tampering' as const, title: 'Forged refunds through the partner SFTP drop', scenario: 'A partner credential is stolen and refund files are planted.', component: 'sftp import', likelihood: 4, impact: 4, evidence: [{ quote: NEW_TEXT }] };

/** PAY-7 re-reviewed with a restricted Confluence page that one threat cites, and house-rules results stored. */
async function withRestrictedPage() {
  const r = await reviewed();
  const { t } = r;
  const rev1 = (await t.deps.reviews.latest(ISSUE)) as { ok: true; value: { id: string } };
  const facts1 = ((await t.deps.reviews.facts(rev1.value.id)) as { ok: true; value: ContextFact[] }).value;
  const added = normalizeFact({ sourceAri: 'ari:cloud:confluence::page/777', sourceType: 'confluence_page', title: 'Design note', url: '', text: NEW_TEXT, version: '1', trusted: false, origin: 'rest' });
  const pages = { readable: true };
  t.deps.confluence = { canRead: async () => ok(pages.readable) } as unknown as typeof t.deps.confluence;
  const facts2 = [...facts1, added];
  t.deps.gatherer = { gather: async () => ok({ issueId: ISSUE, issueKey: 'PAY-7', facts: facts2, partial: false, partialReasons: [], contextHash: contextHash(facts2), gatheredAt: '2026-11-15T12:00:00.000Z', components: ['payments'] }) };
  await handleJob(t.deps, { kind: 'gather', issueId: ISSUE, reason: 'rerun' });
  const rev2 = (await t.deps.reviews.latest(ISSUE)) as { ok: true; value: { id: string; revision: number } };
  const model: AgentThreatModel = {
    schema: 'threatline.threatmodel.v1',
    issueKey: 'PAY-7',
    threats: [{ stride: 'Spoofing', title: 'Forged refund webhooks', scenario: 'An attacker posts a fake refund event.', component: 'webhook endpoint', likelihood: 4, impact: 4, evidence: [{ quote: 'Public webhook that receives refund events' }] }, sftp],
  };
  for (let n = 1; n <= 3; n++) {
    await t.deps.reviews.saveSample(rev2.value.id, n, model);
    await handleJob(t.deps, { kind: 'assemble', reviewId: rev2.value.id });
  }
  await t.deps.reviews.saveStage(rev2.value.id, HOUSE_RULES_STAGE, 'done', {
    version: 'house-rules-v1',
    results: [{ ruleId: 'R1', rule: 'Partner file drops are signed.', status: 'unclear', reason: 'The SFTP drop is not described further.', question: 'Are partner files signed?' }],
  });
  return { t, pages };
}

describe('panel.export (docs/EXPORT.md)', () => {
  it('Markdown and SARIF of what this viewer may see; a threat citing a page they cannot open is left out and counted, and so are the house-rules details', async () => {
    const { t, pages } = await withRestrictedPage();
    const all = await panelExport(t.deps, V);
    if ('error' in all) throw new Error(all.error);
    expect(all.name).toBe('threatline-PAY-7-r2');
    expect(all.hiddenThreats).toBe(0);
    expect(all.markdown).toContain(sftp.title);
    expect(all.markdown).toContain('Question for the author: Are partner files signed?');
    expect(JSON.parse(all.sarif).runs[0].results.some((r: { message: { text: string } }) => r.message.text.startsWith(sftp.title))).toBe(true);

    pages.readable = false;
    const scoped = await panelExport(t.deps, V);
    if ('error' in scoped) throw new Error(scoped.error);
    expect(scoped.hiddenThreats).toBe(1);
    expect(scoped.markdown).not.toContain('SFTP');
    expect(scoped.sarif).not.toContain('SFTP');
    expect(scoped.markdown).not.toContain('Are partner files signed?');
    expect(scoped.markdown).toContain('Forged refund webhooks');
  });

  it('no review yet: not found; no access to the work item: refused', async () => {
    const { t } = await reviewed();
    expect(await panelExport(t.deps, { accountId: 'acc-dev', issueId: '99999' })).toMatchObject({ error: expect.stringMatching(/not_found|forbidden/) });
  });
});
