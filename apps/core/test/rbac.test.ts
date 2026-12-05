import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ok } from '@threatline/shared';
import { can, CAPABILITIES, ENDPOINTS, permissionTableMarkdown, type CapabilityId, type Role } from '@threatline/core';
import { guarded, resolverTable, type ResolverViewer } from '../src/resolvers/table.js';
import { coreDeps, jiraIssue, POLICY } from './support/core-deps.js';

const ROOT = join(import.meta.dirname, '..');
const table = resolverTable({ enricher: () => ({}) as never, signingKeysReady: async () => true });

describe('RBAC coverage: every entry point is in the permission map (core/rbac.ts)', () => {
  it('every Custom UI resolver is mapped, and the map names no resolver that does not exist', () => {
    expect(Object.keys(table).sort()).toEqual(Object.keys(ENDPOINTS.resolver).sort());
  });

  it('every Rovo/MCP action in the manifest is mapped, and nothing else', () => {
    const manifest = readFileSync(join(ROOT, 'manifest.yml'), 'utf8');
    const block = manifest.slice(manifest.indexOf('\n  action:\n'), manifest.indexOf('\n  rovo:skill:'));
    const keys = [...block.matchAll(/^ {4}- key: ([a-z-]+)$/gm)].map((m) => m[1]!);
    expect(keys.sort()).toEqual(Object.keys(ENDPOINTS.action).sort());
  });

  it("each action checks the caller at the level its capability names (edit for an editor's capability, browse for reading)", () => {
    const src = (f: string) => readFileSync(join(ROOT, 'src', f), 'utf8');
    const level = (key: string): string => {
      const s = src(`actions/${key}.ts`);
      if (/callerOnIssue\([^)]*'edit'\)/.test(s) || /jira\.canEdit\(/.test(s)) return 'edit';
      if (key === 'get-merge-attestation' && /jira\.canEdit\(/.test(src('services/attestation-service.ts'))) return 'edit';
      if (/callerOnIssue\([^)]*'browse'\)/.test(s) || /jira\.canBrowse\(/.test(s)) return 'browse';
      if (/jira\.browsable\(/.test(s) || /posture/.test(s)) return 'browsable';
      return 'none';
    };
    for (const [key, cap] of Object.entries(ENDPOINTS.action) as Array<[string, CapabilityId]>) {
      const roles = CAPABILITIES[cap].roles as readonly Role[];
      const want = roles.includes('viewer') ? (CAPABILITIES[cap].scope === 'site' ? 'browsable' : 'browse') : roles.includes('developer') ? 'edit' : 'privileged';
      expect(level(key), `${key} (${cap})`).toBe(want);
    }
  });

  it('docs/ROLES.md shows exactly the permission table the map generates', () => {
    const doc = readFileSync(join(ROOT, '..', '..', 'docs', 'ROLES.md'), 'utf8');
    expect(doc).toContain(permissionTableMarkdown());
  });
});

describe('RBAC enforcement: the guard in front of every resolver allows exactly what the map allows', () => {
  const ISSUE = '10042';
  type Persona = { name: string; edit: boolean; groups: string[]; admin: boolean; roles: Role[]; project?: string };
  const policy = { ...POLICY, roleGroups: { projects: { PAY: { champion: ['pay-champions'] } } } };
  const personas: Persona[] = [
    { name: 'viewer', edit: false, groups: [], admin: false, roles: ['viewer'] },
    { name: 'developer', edit: true, groups: [], admin: false, roles: ['viewer', 'developer'] },
    { name: 'tech lead', edit: false, groups: [POLICY.techLeadGroup], admin: false, roles: ['viewer', 'tech_lead'] },
    { name: 'champion', edit: false, groups: [POLICY.championGroup], admin: false, roles: ['viewer', 'champion'] },
    { name: 'admin', edit: false, groups: [], admin: true, roles: ['viewer', 'admin'] },
    // A project champion: a champion on PAY's work items; on the site-wide surfaces, a champion of their projects only.
    { name: 'PAY champion', edit: false, groups: ['pay-champions'], admin: false, roles: ['viewer', 'champion'] },
  ];
  for (const p of personas) {
    it(`${p.name}: every resolver runs or is refused exactly as the map says`, async () => {
      const t = coreDeps({ policy, issues: [jiraIssue({ id: ISSUE, key: 'PAY-7' })] });
      t.jira.canEdit = async () => ok(p.edit);
      t.jira.groupsOf = async () => ok(p.groups);
      t.jira.isAdmin = async () => ok(p.admin);
      const v: ResolverViewer = { accountId: 'acc-p', issueId: ISSUE, cloudId: 'c' };
      for (const [key, cap] of Object.entries(ENDPOINTS.resolver) as Array<[string, CapabilityId]>) {
        let ran = false;
        const out = await guarded(key, async () => ((ran = true), { ok: true }))(t.deps, v, {});
        expect(ran, `${p.name} → ${key} (${cap})`).toBe(can(p.roles, cap));
        if (!ran) expect(out, key).toMatchObject({ error: 'forbidden' });
      }
    });
  }

  it('a project champion is no champion on another project’s work item', async () => {
    const t = coreDeps({ policy, issues: [jiraIssue({ id: '20001', key: 'OPS-1', project: { id: '2', key: 'OPS' } })] });
    t.jira.groupsOf = async () => ok(['pay-champions']);
    t.jira.canEdit = async () => ok(false);
    let ran = false;
    const out = await guarded('threats.triage', async () => ((ran = true), {}))(t.deps, { accountId: 'acc-p', issueId: '20001', cloudId: 'c' }, {});
    expect(ran).toBe(false);
    expect(out).toMatchObject({ error: 'forbidden', message: 'This needs a security champion.' });
  });

  it('an unknown key is refused, and with no signed-in user a work item reveals nothing', async () => {
    const t = coreDeps();
    expect(await guarded('admin.nope', async () => ({}))(t.deps, { accountId: 'a', issueId: ISSUE, cloudId: 'c' }, {})).toMatchObject({ error: 'forbidden' });
    expect(await guarded('threats.triage', async () => ({}))(t.deps, { accountId: '', issueId: ISSUE, cloudId: 'c' }, {})).toEqual({ error: 'not_found' });
  });
});
