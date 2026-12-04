import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

/**
 * The tests Stryker runs against each mutant of the gate's decision files (stryker.config.mjs, docs/TESTING.md): the
 * core and crypto packages' tests (examples and properties) and the merge gate's callers (Threatline for Bitbucket's
 * merge check, the GitHub Action). The Jira app's suites exercise the same code through storage and Forge fakes; they
 * are left out to keep a mutation run in minutes.
 */
export default defineConfig({
  // Stryker's sandbox links each package's node_modules back to the real checkout, where `@threatline/core` is the
  // unmutated source: point the apps at the sandbox's own copy, so their tests run against the mutant.
  resolve: { alias: [{ find: /^@threatline\/core$/, replacement: fileURLToPath(new URL('./packages/core/src/index.ts', import.meta.url)) }] },
  test: {
    include: [
      'packages/core/test/**/*.test.ts',
      'packages/crypto/test/**/*.test.ts',
      'apps/bitbucket/test/**/*.test.ts',
      'apps/github-action/test/action.test.ts',
      'apps/github-action/test/github.test.ts',
    ],
    environment: 'node',
    // Property tests use this seed (packages/core/test/properties/arbitraries.ts), so every mutant meets the same cases.
    env: { FC_SEED: '20261204' },
    testTimeout: 30_000,
  },
});
