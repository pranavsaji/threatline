import { describe, expect, it } from 'vitest';
import { adminGetHouseRules, adminSetHouseRules } from '../../src/resolvers/admin.js';
import { HOUSE_RULES_KEY, readHouseRules } from '../../src/services/house-rules.js';
import { ADMIN, DEV, reviewed } from '../support/reviewed.js';

const A = { accountId: ADMIN };
const D = { accountId: DEV };

describe('admin.getHouseRules / admin.setHouseRules (docs/HOUSE_RULES.md)', () => {
  it('a non-admin can neither read nor change them, and nothing is ledgered', async () => {
    const r = await reviewed();
    expect(await adminGetHouseRules(r.t.deps, D)).toMatchObject({ error: 'forbidden' });
    expect(await adminSetHouseRules(r.t.deps, D, { rules: ['Every new service authenticates its callers.'] })).toMatchObject({ error: 'forbidden' });
    expect(await readHouseRules(r.t.deps)).toEqual([]);
    const all = await r.t.deps.ledger.all();
    expect(all.ok && all.value.filter((e) => e.eventType === 'policy.changed')).toEqual([]);
  });

  it('saves them numbered R1…, deduplicated, ledgered with old and new; the same list again changes nothing; empty turns the check off', async () => {
    const r = await reviewed();
    expect(await adminGetHouseRules(r.t.deps, A)).toEqual({ rules: [], max: 20 });
    const saved = await adminSetHouseRules(r.t.deps, A, { rules: ['  Every new service authenticates its callers. ', 'every new service authenticates its callers.', 'Secrets live only in the vault.'] });
    expect(saved).toEqual({ rules: [{ id: 'R1', text: 'Every new service authenticates its callers.' }, { id: 'R2', text: 'Secrets live only in the vault.' }], max: 20 });
    expect(await r.t.deps.state.get(HOUSE_RULES_KEY)).toEqual({ texts: ['Every new service authenticates its callers.', 'Secrets live only in the vault.'] });
    await adminSetHouseRules(r.t.deps, A, { rules: ['Every new service authenticates its callers.', 'Secrets live only in the vault.'] });
    const rows = async () => {
      const all = await r.t.deps.ledger.all();
      return all.ok ? all.value.filter((e) => e.eventType === 'policy.changed' && (e.payload.fields as string[]).includes('houseRules')) : [];
    };
    expect(await rows()).toHaveLength(1);
    expect((await rows())[0]!.payload).toEqual({ fields: ['houseRules'], changes: { houseRules: { from: [], to: ['Every new service authenticates its callers.', 'Secrets live only in the vault.'] } } });
    expect(await adminSetHouseRules(r.t.deps, A, { rules: [] })).toEqual({ rules: [], max: 20 });
    expect(await r.t.deps.state.get(HOUSE_RULES_KEY)).toBeUndefined();
    expect(await rows()).toHaveLength(2);
  });

  it('refuses a rule too short or too long, more than 20 rules, and unknown fields', async () => {
    const r = await reviewed();
    expect(await adminSetHouseRules(r.t.deps, A, { rules: ['Auth.'] })).toMatchObject({ error: 'validation', message: expect.stringMatching(/at least 8 characters/) });
    expect(await adminSetHouseRules(r.t.deps, A, { rules: ['x'.repeat(301)] })).toMatchObject({ error: 'validation', message: expect.stringMatching(/under 300 characters/) });
    expect(await adminSetHouseRules(r.t.deps, A, { rules: Array.from({ length: 21 }, (_, n) => `House rule number ${n}`) })).toMatchObject({ error: 'validation', message: 'At most 20 house rules.' });
    expect(await adminSetHouseRules(r.t.deps, A, { rules: [], blocks: true })).toMatchObject({ error: 'validation' });
    expect(await readHouseRules(r.t.deps)).toEqual([]);
  });
});
