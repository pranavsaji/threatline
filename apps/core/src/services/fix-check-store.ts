import { appError, err, FixCheckRecordSchema, ok, type FixCheckRecord, type Result } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';

/**
 * A work item's fix checks (docs/FIX_CHECK.md): one record per repository, the latest change CI sent from it. One record
 * per work item would let a report from another repository replace, and so release, a hold it knows nothing about.
 *
 * Keys: `fixcheck:<issueId>:<owner#repo>` per repository, listed in `fixcheck-repos:<issueId>` (only ever grows).
 * `fixcheck:<issueId>` is the single record 5.18 kept; it is still read, and replaced once its repository reports again.
 */
export const MAX_FIX_REPOS = 10;
const repoPart = (repo: string) => repo.trim().toLowerCase().replace('/', '#');
export const fixCheckKey = (issueId: string, repo: string) => `fixcheck:${issueId}:${repoPart(repo)}`;
export const legacyFixCheckKey = (issueId: string) => `fixcheck:${issueId}`;
const indexKey = (issueId: string) => `fixcheck-repos:${issueId}`;

type Deps = Pick<CoreDeps, 'state'>;
const sameRepo = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

async function readKey(deps: Deps, key: string): Promise<Result<FixCheckRecord | null>> {
  let v: unknown;
  try {
    v = await deps.state.get<unknown>(key);
  } catch {
    return err(appError('upstream', 'could not read the fix check'));
  }
  if (v === undefined || v === null) return ok(null);
  const p = FixCheckRecordSchema.safeParse(v);
  return p.success ? ok(p.data) : err(appError('schema', 'stored fix check does not parse'));
}

async function readIndex(deps: Deps, issueId: string): Promise<Result<string[]>> {
  try {
    const v = await deps.state.get<unknown>(indexKey(issueId));
    if (v === undefined || v === null) return ok([]);
    if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) return err(appError('schema', 'stored fix check index does not parse'));
    return ok(v as string[]);
  } catch {
    return err(appError('upstream', 'could not read the fix check index'));
  }
}

/** This repository's fix check for the work item. A failed read or a record that does not parse is an error (fail closed). */
export async function readFixCheck(deps: Deps, issueId: string, repo: string): Promise<Result<FixCheckRecord | null>> {
  const r = await readKey(deps, fixCheckKey(issueId, repo));
  if (!r.ok || r.value) return r;
  const legacy = await readKey(deps, legacyFixCheckKey(issueId));
  if (!legacy.ok) return legacy;
  return ok(legacy.value && sameRepo(legacy.value.repo, repo) ? legacy.value : null);
}

/** Every repository's fix check for the work item, newest first. Any failed read fails the whole read (fail closed). */
export async function readFixChecks(deps: Deps, issueId: string): Promise<Result<FixCheckRecord[]>> {
  const index = await readIndex(deps, issueId);
  if (!index.ok) return index;
  const out: FixCheckRecord[] = [];
  for (const repo of index.value) {
    const r = await readKey(deps, fixCheckKey(issueId, repo));
    if (!r.ok) return r;
    if (r.value) out.push(r.value);
  }
  const legacy = await readKey(deps, legacyFixCheckKey(issueId));
  if (!legacy.ok) return legacy;
  if (legacy.value && !out.some((r) => sameRepo(r.repo, legacy.value!.repo))) out.push(legacy.value);
  return ok(out.sort((a, b) => b.requestedAt.localeCompare(a.requestedAt)));
}

/**
 * Adds the repository to the work item's index. The index only grows, so a get-and-set loop is a safe union: whatever
 * another writer added between our read and our write comes back as the previous value and is written again.
 */
export async function addFixRepo(deps: Deps, issueId: string, repo: string): Promise<Result<void>> {
  const index = await readIndex(deps, issueId);
  if (!index.ok) return index;
  const mine = repo.trim().toLowerCase();
  if (index.value.includes(mine)) return ok(undefined);
  let want = [...index.value, mine];
  if (want.length > MAX_FIX_REPOS) return err(appError('validation', `a work item can have fix checks from at most ${MAX_FIX_REPOS} repositories`));
  try {
    for (let i = 0; i < 5; i++) {
      const prev = await deps.state.swap<unknown>(indexKey(issueId), want);
      const before = Array.isArray(prev) ? prev.filter((x): x is string => typeof x === 'string') : [];
      const lost = before.filter((x) => !want.includes(x));
      if (lost.length === 0) return ok(undefined);
      want = [...want, ...lost];
    }
  } catch {
    return err(appError('upstream', 'could not save the fix check index'));
  }
  return err(appError('upstream', 'the fix check index kept changing'));
}

/** Saves one repository's record (its repository must be in the index first). */
export async function saveFixCheck(deps: Deps, r: FixCheckRecord): Promise<Result<void>> {
  try {
    await deps.state.set(fixCheckKey(r.issueId, r.repo), r);
    return ok(undefined);
  } catch {
    return err(appError('upstream', 'could not save the fix check'));
  }
}

/** Drops the 5.18 single record once its repository has a record of its own. */
export async function dropLegacyFixCheck(deps: Deps, issueId: string, repo: string): Promise<void> {
  const legacy = await readKey(deps, legacyFixCheckKey(issueId));
  if (legacy.ok && legacy.value && sameRepo(legacy.value.repo, repo)) await deps.state.delete(legacyFixCheckKey(issueId)).catch(() => undefined);
}
