import type { Verdict } from '@threatline/shared';
import type { CoreDeps } from '../deps.js';

const HIDDEN_PARENT = 'a parent work item';

/**
 * Security: an inherited reason names its ancestor ("SEC-9: …") and that ancestor's sub-tasks. For an ancestor this
 * viewer cannot browse, the reason says "A parent work item" and drops the ancestor's requirement ids and link; the
 * Done-gate message (built for everyone) is dropped too. A failed check counts as not browsable.
 */
export async function scopeVerdict<V extends Verdict & { message?: unknown }>(deps: CoreDeps, accountId: string, verdict: V): Promise<V> {
  const keys = [...new Set(verdict.inheritedFrom)];
  if (keys.length === 0) return verdict;
  const browsable = await Promise.all(keys.map((k) => deps.jira.canBrowse(accountId, k).then((r) => r.ok && r.value, () => false)));
  const hidden = new Set(keys.filter((_, i) => !browsable[i]));
  if (hidden.size === 0) return verdict;
  const { message: _m, ...rest } = verdict;
  return {
    ...rest,
    inheritedFrom: verdict.inheritedFrom.map((k) => (hidden.has(k) ? HIDDEN_PARENT : k)),
    reasons: verdict.reasons.map((r) => {
      const from = [...hidden].find((k) => r.message.startsWith(`${k}: `));
      return from ? { code: r.code, message: `A parent work item you cannot open blocks this (${r.code.replace(/_/g, ' ')}).` } : r;
    }),
  } as V;
}

