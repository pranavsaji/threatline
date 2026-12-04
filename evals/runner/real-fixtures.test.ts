import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadRealCases, REAL_SETS } from './real.js';

const DIR = join(import.meta.dirname, '..', 'fixtures', 'real');

/**
 * The real-world sets are frozen: no script in the repository rebuilds them (evals/fixtures/real/README.md says how
 * they were collected), so the JSON files are the source of truth and SHA256SUMS pins each one. An edit, however
 * small, fails here; a deliberate change updates SHA256SUMS in the same commit (`shasum -a 256 *.json > SHA256SUMS`)
 * and says why, and every figure measured on the old file must be measured again.
 */
describe('real-world eval sets match their checksums', () => {
  const sums = new Map(
    readFileSync(join(DIR, 'SHA256SUMS'), 'utf8')
      .trim()
      .split('\n')
      .map((l) => {
        const [hash, file] = l.split(/\s+/);
        return [file!, hash!] as const;
      }),
  );

  it('SHA256SUMS lists exactly the set files, one per real set', () => {
    expect([...sums.keys()].sort()).toEqual(readdirSync(DIR).filter((f) => f.endsWith('.json')).sort());
    expect([...sums.keys()].sort()).toEqual(REAL_SETS.map((s) => `${s}.json`).sort());
  });

  for (const set of REAL_SETS) {
    it(`${set}.json is byte for byte the committed set`, () => {
      const got = createHash('sha256').update(readFileSync(join(DIR, `${set}.json`))).digest('hex');
      expect(got, `${set}.json changed: if on purpose, update SHA256SUMS and re-measure every figure that used it`).toBe(sums.get(`${set}.json`));
      expect(loadRealCases(set, DIR).length).toBeGreaterThan(0);
    });
  }
});
