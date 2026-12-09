// A fingerprint of everything the Custom UI is built from. build.mjs stamps it into ui/build/index.html
// (<meta name="threatline-build">), scripts/deploy.mjs refuses to deploy a ui/build whose stamp differs from the
// sources, and the live smoke test (e2e/tests/site) checks the deployed panel carries the same stamp. A deploy once
// shipped a week-old UI (2026-11-29 to 2026-12-07) and nothing noticed; this is what notices.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const repo = join(import.meta.dirname, '..', '..', '..');
const INPUTS = ['apps/core/ui/src', 'apps/core/ui/index.html', 'apps/core/ui/vite.config.ts', 'apps/core/ui/package.json', 'packages/shared/src', 'pnpm-lock.yaml'];

function files(path) {
  const s = statSync(path);
  if (!s.isDirectory()) return [path];
  return readdirSync(path)
    .sort()
    .flatMap((n) => files(join(path, n)));
}

/** 12 hex characters; changes whenever any input file's path or content changes. */
export function uiFingerprint() {
  const h = createHash('sha256');
  for (const f of INPUTS.flatMap((i) => files(join(repo, i)))) {
    h.update(relative(repo, f).split(sep).join('/'));
    h.update('\0');
    h.update(readFileSync(f));
    h.update('\0');
  }
  return h.digest('hex').slice(0, 12);
}

/** The stamp in a built index.html, or null when there is none. */
export function stampOf(html) {
  return /<meta name="threatline-build" content="([0-9a-f]{12})"/.exec(html)?.[1] ?? null;
}
