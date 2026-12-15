// Bundles the app's handlers and every workspace package into one self-contained file for
// `app.package.bundler: manual@2026` (pnpm symlinks never reach the Forge bundler), and writes the agent prompt.
import { build } from 'esbuild';
import { cpSync, mkdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { uiFingerprint } from './scripts/ui-fingerprint.mjs';

rmSync('dist', { recursive: true, force: true });
mkdirSync('dist', { recursive: true });
await build({
  entryPoints: ['src/index.ts'],
  outfile: 'dist/index.js',
  bundle: true,
  platform: 'node',
  target: 'node22',
  format: 'cjs',
  sourcemap: 'linked',
  legalComments: 'none',
  logLevel: 'warning',
  loader: { '.json': 'json' },
});
writeFileSync('dist/package.json', JSON.stringify({ name: 'threatline-bundle', private: true, type: 'commonjs' }, null, 2));
if (existsSync('src/prebuilt')) cpSync('src/prebuilt', 'dist', { recursive: true });

// agent/prompt.md is generated from @threatline/prompts so the deployed agent and the offline evals share one review
// prompt (the agent's adds only chat-only lines on answering questions, after the review instructions).
mkdirSync('.build', { recursive: true });
await build({ entryPoints: ['scripts/agent-prompt.ts'], outfile: '.build/agent-prompt.mjs', bundle: true, platform: 'node', format: 'esm', logLevel: 'warning' });
const { text } = await import(pathToFileURL('.build/agent-prompt.mjs').href + `?t=${Date.now()}`);
mkdirSync('agent', { recursive: true });
writeFileSync('agent/prompt.md', text);
rmSync('.build', { recursive: true, force: true });
// The Custom UI (resource `panel`, ui/build) is built here too: a deploy that rebuilt only the handlers once shipped the
// UI of an earlier commit for a week (2026-11-29 to 2026-12-07). Skip with THREATLINE_SKIP_UI=1 (CI checks that only need
// the handlers).
// The build is stamped with the sources' fingerprint (scripts/ui-fingerprint.mjs), which scripts/deploy.mjs checks.
if (process.env.THREATLINE_SKIP_UI !== '1') execFileSync('pnpm', ['--dir', 'ui', 'run', 'build'], { stdio: ['ignore', 'ignore', 'inherit'], env: { ...process.env, THREATLINE_UI_BUILD: uiFingerprint() } });
console.log(process.env.THREATLINE_SKIP_UI === '1' ? 'built dist/index.js and agent/prompt.md' : 'built dist/index.js, agent/prompt.md and ui/build');
