// Mutation testing of the gate's decision code (docs/TESTING.md). Run with `pnpm test:mutation`; never part of `pnpm test`.
export default {
  testRunner: 'vitest',
  plugins: ['@stryker-mutator/vitest-runner'],
  vitest: { configFile: 'vitest.mutation.config.ts' },
  mutate: [
    'packages/core/src/verdict.ts',
    'packages/core/src/verify.ts',
    'packages/core/src/impact.ts',
    'packages/core/src/suppressions.ts',
    'packages/core/src/merge-gate.ts',
    'packages/core/src/fix-check.ts',
  ],
  coverageAnalysis: 'perTest',
  reporters: ['clear-text', 'progress', 'html', 'json'],
  htmlReporter: { fileName: 'reports/mutation/index.html' },
  jsonReporter: { fileName: 'reports/mutation/mutation.json' },
  tempDirName: '.stryker-tmp',
  cleanTempDir: 'always',
  thresholds: { high: 90, low: 85, break: null },
  timeoutMS: 10000,
};
