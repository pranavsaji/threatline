import { describe, expect, it } from 'vitest';
import { DEFAULT_SITE_POLICY, policyForProject, projectOfIssueKey } from '@threatline/core';
import { handleJob } from '../../src/consumers/review-consumer.js';
import { refreshVerdict } from '../../src/services/verdict-service.js';
import { coreDeps } from '../support/core-deps.js';

const ISSUE = '10042';

describe('a project’s own blocking level (docs/ROLES.md)', () => {
  it('resolves the project from a work item key, and the level from the policy (the site’s when the project has none)', () => {
    expect(projectOfIssueKey('PAY-12')).toBe('PAY');
    expect(projectOfIssueKey('A_B2-1')).toBe('A_B2');
    for (const bad of [undefined, '', 'pay-1', 'PAY', 'PAY-', 'PAY-1x']) expect(projectOfIssueKey(bad)).toBeUndefined();
    const p = { ...DEFAULT_SITE_POLICY, blockAtOrAbove: 'High' as const, projectBlockAt: { PAY: 'Medium' as const, DOCS: 'Critical' as const } };
    expect(policyForProject(p, 'PAY').blockAtOrAbove).toBe('Medium');
    expect(policyForProject(p, 'DOCS').blockAtOrAbove).toBe('Critical');
    expect(policyForProject(p, 'SEC')).toBe(p);
    expect(policyForProject(p, undefined)).toBe(p);
  });

  it('the gate uses it: a looser level for the work item’s project drops what the site’s level blocks on, and a stricter one keeps it', async () => {
    const t = coreDeps(); // work item PAY-7
    await handleJob(t.deps, { kind: 'gather', issueId: ISSUE, reason: 'created' });
    const site = await t.deps.config.site();
    if (!site.ok) throw new Error('no policy');
    // The review is still running (a reason of its own); the requirements reason is the one the level decides.
    const requirementsBlock = async () => {
      const v = await refreshVerdict(t.deps, ISSUE);
      if (!v.ok) throw new Error(v.error.message);
      return v.value.reasons.find((r) => r.code === 'open_requirement')?.message ?? null;
    };
    expect(await requirementsBlock()).toBe('2 open security requirements at High or above.');

    await t.deps.config.setSite({ ...site.value, projectBlockAt: { PAY: 'Critical' } });
    expect(await requirementsBlock()).toBeNull();

    await t.deps.config.setSite({ ...site.value, projectBlockAt: { OTHER: 'Critical' } });
    expect(await requirementsBlock()).toBe('2 open security requirements at High or above.');

    await t.deps.config.setSite({ ...site.value, blockAtOrAbove: 'Critical', projectBlockAt: { PAY: 'High' } });
    expect(await requirementsBlock()).toBe('2 open security requirements at High or above.');
    await t.deps.config.setSite({ ...site.value, blockAtOrAbove: 'Critical' });
    expect(await requirementsBlock()).toBeNull();
  });
});
