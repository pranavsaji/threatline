// Build, check and deploy Threatline for Jira, then check what was deployed.
//
//   pnpm --filter @threatline/core-app deploy:prod      (or deploy:dev)
//
// 1. node build.mjs: handlers, agent prompt and the Custom UI, stamped with the UI sources' fingerprint.
// 2. Refuses to deploy unless ui/build carries the fingerprint of the sources as they are now (a stale UI shipped for a
//    week once, 2026-11-29 to 2026-12-07, because only the handlers were rebuilt).
// 3. forge lint, then forge deploy.
// 4. Post-deploy: with E2E_SITE_URL, E2E_ISSUE_KEY and a saved session (pnpm --filter @threatline/e2e login), runs the
//    live smoke test, which also checks the deployed panel carries this build's fingerprint. Without them it says how
//    to check by hand and exits 0: the deploy itself has succeeded.
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { stampOf, uiFingerprint } from './ui-fingerprint.mjs';

const env = process.argv[2];
if (env !== 'development' && env !== 'production') {
  console.error('usage: node scripts/deploy.mjs <development|production>');
  process.exit(2);
}
if (process.env.THREATLINE_SKIP_UI === '1') {
  console.error('THREATLINE_SKIP_UI=1 builds no UI; a deploy needs one. Unset it.');
  process.exit(2);
}
const core = join(import.meta.dirname, '..');
const run = (cmd, args) => execFileSync(cmd, args, { cwd: core, stdio: 'inherit' });

run('node', ['build.mjs']);

const expected = uiFingerprint();
const built = stampOf(readFileSync(join(core, 'ui', 'build', 'index.html'), 'utf8'));
if (built !== expected) {
  console.error(`ui/build is stale: it carries ${built ?? 'no fingerprint'}, the sources are ${expected}. Not deploying.`);
  process.exit(1);
}
console.log(`UI fingerprint ${expected} matches the sources.`);

run('npx', ['forge', 'lint']);
run('npx', ['forge', 'deploy', '-e', env, '--non-interactive']);

const site = process.env.E2E_SITE_URL;
const issue = process.env.E2E_ISSUE_KEY;
const session = process.env.E2E_SITE_STATE ?? join(core, '..', '..', 'e2e', '.auth', 'site.json');
if (!site || !issue || !existsSync(session)) {
  console.warn(
    `\nDeployed. Post-deploy smoke test not run (it needs E2E_SITE_URL, E2E_ISSUE_KEY and a session saved with ` +
      `\`pnpm --filter @threatline/e2e login\`).\nTo check by hand: open the work item's Threatline panel and, in the browser ` +
      `console with the panel's frame selected, run document.querySelector('meta[name="threatline-build"]').content. It should be ${expected}.`,
  );
  process.exit(0);
}
console.log(`\nPost-deploy smoke test on ${site} (${issue}), expecting UI ${expected} ...`);
const smoke = spawnSync('pnpm', ['--filter', '@threatline/e2e', 'exec', 'playwright', 'test', '--project', 'site'], {
  cwd: join(core, '..', '..'),
  stdio: 'inherit',
  env: { ...process.env, E2E_EXPECT_BUILD: expected },
});
if (smoke.status !== 0) {
  console.error(`\nDEPLOYED, BUT THE POST-DEPLOY SMOKE TEST FAILED on ${site}. Check the panel now.`);
  process.exit(1);
}
console.log('Post-deploy smoke test passed: the panel shows a verdict and runs this build.');
