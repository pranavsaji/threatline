import { describe, expect, it } from 'vitest';
import { DEFAULT_SITE_POLICY, policyForProject, policyForProjects, projectOfIssueKey } from '@threatline/core';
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

  it('security: when a review’s project is in doubt it is judged at the stricter level, never a looser one than the gate’s', () => {
    const p = { ...DEFAULT_SITE_POLICY, blockAtOrAbove: 'High' as const, projectBlockAt: { DOCS: 'Critical' as const, PAY: 'Medium' as const } };
    // Moved from DOCS (loose) to PAY (strict) since the review began: PAY's level, not the saved key's.
    expect(policyForProjects(p, ['PAY', 'DOCS']).blockAtOrAbove).toBe('Medium');
    // Moved the other way: the stricter one too (the gate reads DOCS, the review is stricter; never the reverse).
    expect(policyForProjects(p, ['DOCS', 'PAY']).blockAtOrAbove).toBe('Medium');
    // The live lookup failed: the saved DOCS key alone would loosen below the site; the site's level holds.
    expect(policyForProjects(p, ['DOCS', undefined]).blockAtOrAbove).toBe('High');
    // Not moved: the project's own level, even a looser one.
    expect(policyForProjects(p, ['DOCS', 'DOCS']).blockAtOrAbove).toBe('Critical');
    expect(policyForProjects(p, ['SEC', 'SEC'])).toBe(p);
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
