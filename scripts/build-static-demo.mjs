#!/usr/bin/env node
// Builds the zero-install demo: Threatline's Custom UI on its own fixed sample data (apps/core/ui/src/mock-bridge.ts),
// as a static site a browser opens with no Jira site, no AI call and no gate. Every view shows a "Sample data" banner
// (apps/core/ui/src/demo-banner.tsx). Writes files only; it publishes nothing.
//
//   node scripts/build-static-demo.mjs <outDir>      # outside the repository; then serve outDir and open index.html
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
if (!process.argv[2]) {
  console.error('usage: node scripts/build-static-demo.mjs <outDir>   (a folder outside the repository)');
  process.exit(2);
}
const out = resolve(process.argv[2]);
const app = join(out, 'app');

// No THREATLINE_UI_BUILD: the demo carries no deploy fingerprint, so it is never mistaken for a deployed UI.
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
// No THREATLINE_UI_BUILD: the demo carries no deploy fingerprint, so it is never mistaken for a deployed UI.
execFileSync('pnpm', ['--filter', '@threatline/core-ui', 'exec', 'vite', 'build', '--outDir', app, '--emptyOutDir'], { cwd: root, stdio: 'inherit', env: { ...process.env, THREATLINE_UI_BUILD: '' } });

const views = [
  ['state=ready', 'Issue panel: a finished review', 'The verdict, the threats in plain language with the sentence each quotes, requirements and the merge attestation.'],
  ['state=reviewing', 'First look, while a review runs', 'Rule-based risks in seconds, before any AI call; the gate already blocks.'],
  ['state=injection', 'A design that tells the AI what to do', 'The paragraph is flagged, and the threats resting on it wait for a security champion.'],
  ['state=epic', 'Epic threat model', 'One threat model across an epic and its stories: the gate of each story, and the same threat on two stories shown once.'],
  ['view=status&state=ready', 'Security gate label', 'What Jira shows beside every work item.'],
  ['view=admin', 'Admin', 'Setup checklist, review mode, roles, policy, the risk ledger.'],
  ['view=posture', 'Posture and champion inbox', 'Open risk across projects, accuracy here, and the threats waiting for a person.'],
];
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');
writeFileSync(
  join(out, 'index.html'),
  `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Threatline demo</title>
<style>
  :root { color-scheme: light dark; --bg: #fff; --fg: #172b4d; --muted: #44546f; --line: #dcdfe4; --link: #0c66e4; }
  @media (prefers-color-scheme: dark) { :root { --bg: #1d2125; --fg: #dee4ea; --muted: #9fadbc; --line: #38414a; --link: #579dff; } }
  body { margin: 0; background: var(--bg); color: var(--fg); font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  main { max-width: 720px; margin: 0 auto; padding: 32px 16px; }
  h1 { font-size: 28px; margin: 0 0 4px; }
  p { color: var(--muted); }
  ul { list-style: none; padding: 0; }
  li { border-top: 1px solid var(--line); padding: 12px 0; }
  a { color: var(--link); font-weight: 600; text-underline-offset: 2px; }
  .note { border: 1px solid var(--line); border-radius: 6px; padding: 12px; }
</style>
</head>
<body>
<main>
<h1>Threatline</h1>
<p>Security review that gates Done and merge. This is its real interface on fixed sample data, running in your browser:
no Jira site, no AI call, and nothing here gates anything.</p>
<ul>
${views.map(([q, label, what]) => `<li><a href="app/index.html?demo&amp;${q}">${esc(label)}</a><br>${esc(what)}</li>`).join('\n')}
</ul>
<p class="note">To see a live review, install it on any Jira Cloud site and follow the
<a href="https://github.com/pranavsaji/threatline#try-it-in-four-steps">four steps</a>.</p>
</main>
</body>
</html>
`,
);
console.log(`wrote ${out} (open index.html)`);
