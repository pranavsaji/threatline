import { appError, err, FixCheckRecordSchema, ok, type FixCheckRecord, type Result } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';

/**
 * A work item's fix checks (docs/FIX_CHECK.md): one record per repository, the latest change CI sent from it. One record
 * per work item would let a report from another repository replace, and so release, a hold it knows nothing about.
 *
 * Keys: `fixcheck:<issueId>:<owner#repo>` per repository, listed in `fixcheck-repos:<issueId>` (only ever grows), with
 * the requirements it covers in `fixcheck-covered:<issueId>:<owner#repo>` (only ever grows).
 * `fixcheck:<issueId>` is the single record 5.18 kept; it is still read, and replaced once its repository reports again.
 */
export const MAX_FIX_REPOS = 25;
/** Parts a stored change can have (MAX_FIX_DIFF in 50,000-character parts). */
const MAX_DIFF_CHUNKS = 4;
const repoPart = (repo: string) => repo.trim().toLowerCase().replace('/', '#');
export const fixCheckKey = (issueId: string, repo: string) => `fixcheck:${issueId}:${repoPart(repo)}`;
export const legacyFixCheckKey = (issueId: string) => `fixcheck:${issueId}`;
const indexKey = (issueId: string) => `fixcheck-repos:${issueId}`;
/** Requirements a repository's checks cover, kept apart from the record so marking coverage never rewrites a record. */
const coveredKey = (issueId: string, repo: string) => `fixcheck-covered:${issueId}:${repoPart(repo)}`;
/** At most this many claim markers are purged per work item: 25 repositories x 10 briefs x a long run of commits. */
const MAX_BRIEF_MARKERS = 5000;
const fixBriefPrefix = (issueId: string) => `fixbrief:${issueId}:`;
/** The claim marker a fix brief is posted under, once per requirement per commit (docs/FIX_CHECK.md). */
export const fixBriefKey = (issueId: string, repo: string, commitSha: string, requirementId: string) =>
  `${fixBriefPrefix(issueId)}${repoPart(repo)}:${commitSha}:${requirementId}`;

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
  let r = await readKey(deps, fixCheckKey(issueId, repo));
  if (r.ok && !r.value) {
    const legacy = await readKey(deps, legacyFixCheckKey(issueId));
    r = !legacy.ok ? legacy : ok(legacy.value && sameRepo(legacy.value.repo, repo) ? legacy.value : null);
  }
  if (!r.ok || !r.value) return r;
  return withCovered(deps, r.value);
}

/** Every repository's fix check for the work item, newest first. Any failed read fails the whole read (fail closed). */
export async function readFixChecks(deps: Deps, issueId: string): Promise<Result<FixCheckRecord[]>> {
  const index = await readIndex(deps, issueId);
  if (!index.ok) return index;
  const out: FixCheckRecord[] = [];
  for (const repo of index.value) {
    const r = await readFixCheck(deps, issueId, repo);
    if (!r.ok) return r;
    if (r.value) out.push(r.value);
  }
  const legacy = await readKey(deps, legacyFixCheckKey(issueId));
  if (!legacy.ok) return legacy;
  if (legacy.value && !out.some((r) => sameRepo(r.repo, legacy.value!.repo))) {
    const merged = await withCovered(deps, legacy.value);
    if (!merged.ok) return merged;
    out.push(merged.value);
  }
  return ok(out.sort((a, b) => b.requestedAt.localeCompare(a.requestedAt)));
}

/**
 * Adds members to a grow-only list. A get-and-set loop is a safe union: whatever another writer added between our read
 * and our write comes back as the previous value and is written again.
 */
async function growList(deps: Deps, key: string, add: readonly string[]): Promise<Result<string[]>> {
  let current: unknown;
  try {
    current = await deps.state.get<unknown>(key);
  } catch {
    return err(appError('upstream', 'could not read the fix check list'));
  }
  const have = Array.isArray(current) ? current.filter((x): x is string => typeof x === 'string') : [];
  if (add.every((x) => have.includes(x))) return ok(have);
  let want = [...new Set([...have, ...add])];
  try {
    for (let i = 0; i < 5; i++) {
      const prev = await deps.state.swap<unknown>(key, want);
      const before = Array.isArray(prev) ? prev.filter((x): x is string => typeof x === 'string') : [];
      const lost = before.filter((x) => !want.includes(x));
      if (lost.length === 0) return ok(want);
      want = [...want, ...lost];
    }
  } catch {
    return err(appError('upstream', 'could not save the fix check list'));
  }
  return err(appError('upstream', 'the fix check list kept changing'));
}

/** Marks requirements as covered by this repository's checks, from now on (docs/FIX_CHECK.md). */
export async function addFixCovered(deps: Deps, issueId: string, repo: string, requirementIds: readonly string[]): Promise<Result<void>> {
  if (requirementIds.length === 0) return ok(undefined);
  const r = await growList(deps, coveredKey(issueId, repo), requirementIds);
  return r.ok ? ok(undefined) : r;
}

async function withCovered(deps: Deps, r: FixCheckRecord): Promise<Result<FixCheckRecord>> {
  try {
    const v = await deps.state.get<unknown>(coveredKey(r.issueId, r.repo));
    const extra = Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    return ok(extra.length === 0 ? r : { ...r, covered: [...new Set([...(r.covered ?? []), ...extra])] });
  } catch {
    return err(appError('upstream', 'could not read what the fix check covers'));
  }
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
  if (index.value.length >= MAX_FIX_REPOS) return err(appError('validation', `a work item can have fix checks from at most ${MAX_FIX_REPOS} repositories`));
  const r = await growList(deps, indexKey(issueId), [mine]);
  return r.ok ? ok(undefined) : r;
}

/**
 * Saves one repository's record: indexed first (an unindexed record would be invisible to the verdict), then written,
 * then the 5.18 single record for the same repository is dropped, so a write to a migrated record always takes effect.
 */
export async function saveFixCheck(deps: Deps, r: FixCheckRecord): Promise<Result<void>> {
  const indexed = await addFixRepo(deps, r.issueId, r.repo);
  if (!indexed.ok) return indexed;
  try {
    await deps.state.set(fixCheckKey(r.issueId, r.repo), r);
  } catch {
    return err(appError('upstream', 'could not save the fix check'));
  }
  await dropLegacyFixCheck(deps, r.issueId, r.repo);
  return ok(undefined);
}

/** Drops the 5.18 single record once its repository has a record of its own. */
export async function dropLegacyFixCheck(deps: Deps, issueId: string, repo: string): Promise<void> {
  const legacy = await readKey(deps, legacyFixCheckKey(issueId));
  if (legacy.ok && legacy.value && sameRepo(legacy.value.repo, repo)) await deps.state.delete(legacyFixCheckKey(issueId)).catch(() => undefined);
}

/**
 * Deletes every fix check of a work item (project purge): records, coverage, stored changes, the index, the 5.18 record
 * and the fix-brief claim markers.
 */
export async function purgeFixChecks(deps: Deps, issueId: string): Promise<void> {
  const index = await readIndex(deps, issueId);
  const del = (k: string) => deps.state.delete(k).catch(() => undefined);
  for (const repo of index.ok ? index.value : []) {
    await del(fixCheckKey(issueId, repo));
    await del(coveredKey(issueId, repo));
    for (let n = 0; n < MAX_DIFF_CHUNKS; n++) await del(`fixcheck-diff:${issueId}:${repoPart(repo)}:${n}`);
  }
  for (let n = 0; n < MAX_DIFF_CHUNKS; n++) await del(`fixcheck-diff:${issueId}:${n}`);
  await del(legacyFixCheckKey(issueId));
  await del(indexKey(issueId));
  // The fix-brief claim markers (`fixbrief:<issueId>:<repo>:<sha>:<requirementId>`): their commits are not kept anywhere.
  const briefs = await deps.state.keys(fixBriefPrefix(issueId), MAX_BRIEF_MARKERS).catch(() => [] as string[]);
  for (const k of briefs) await del(k);
}

