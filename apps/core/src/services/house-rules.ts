import { z } from 'zod';
import { houseRulesFrom, MAX_HOUSE_RULES, type HouseRule, type HouseRuleResult } from '@threatline/core';
import type { CoreDeps } from '../deps.js';

/**
 * House rules (docs/HOUSE_RULES.md): the site's own security requirements, saved by a Jira administrator on the admin
 * page and checked on every Threatline Engine review. `{ texts: string[] }` in KVS; no key, no rules, no check.
 */
export const HOUSE_RULES_KEY = 'config:house-rules';
/** The engine stage whose checkpoint holds a review's results (`{ version, results }`). */
export const HOUSE_RULES_STAGE = 'house_rules';

const Stored = z.object({ texts: z.array(z.string().max(1000)).max(MAX_HOUSE_RULES * 2) });

/** The rules in force, numbered R1…; none when unset or unreadable (the review then runs without the check). */
export async function readHouseRules(deps: Pick<CoreDeps, 'state'>): Promise<HouseRule[]> {
  const raw = await deps.state.get<unknown>(HOUSE_RULES_KEY).catch(() => undefined);
  const p = Stored.safeParse(raw);
  return p.success ? houseRulesFrom(p.data.texts) : [];
}

const ResultSchema = z.object({
  ruleId: z.string(),
  rule: z.string(),
  status: z.enum(['met', 'not_met', 'not_applicable', 'unclear']),
  quote: z.string().optional(),
  factId: z.string().optional(),
  reason: z.string(),
  question: z.string().optional(),
});
const Checkpoint = z.object({ version: z.string(), results: z.array(ResultSchema).max(MAX_HOUSE_RULES) });

/** A review's house-rules results, or null when the check did not run (no rules, injection, failure, older review). */
export async function readHouseRuleResults(deps: Pick<CoreDeps, 'reviews'>, reviewId: string): Promise<HouseRuleResult[] | null> {
  const s = await deps.reviews.stage(reviewId, HOUSE_RULES_STAGE);
  if (!s.ok || s.value?.status !== 'done') return null;
  const p = Checkpoint.safeParse(s.value.checkpoint);
  return p.success && p.data.results.length > 0 ? p.data.results : null;
}
