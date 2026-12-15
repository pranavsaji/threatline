import { MAX_HOUSE_RULE_QUESTIONS, scanForInjection, type HouseRuleStatus } from '@threatline/core';
import type { CoreDeps } from '../deps.js';
import type { PanelDto } from '../resolvers/panel.js';
import { readHouseRules } from '../services/house-rules.js';

export interface HouseRuleResultDto {
  ruleId: string;
  /** The rule's text as the review checked it (a later edit of the rule does not rewrite an old review). */
  rule: string;
  status: HouseRuleStatus;
  reason?: string;
  /** The design's own words, found there by code. */
  quote?: string;
  /** Only for `unclear`: the question for the author. */
  question?: string;
}

/**
 * House rules (docs/HOUSE_RULES.md) for a coding agent or the Rovo agent: the site's rules, so code can follow them
 * before any review, and the latest review's result per rule, scoped exactly as the panel scopes them.
 */
export interface HouseRulesBlock {
  /** The rules in force now, in the administrators' own words: what the next review checks. Empty when the site has none. */
  rules: Array<{ id: string; text: string }>;
  /** The latest review's result per rule, in rule order; null when it checked none (no review yet, no rules then, or the check did not run). */
  results: HouseRuleResultDto[] | null;
  /** The caller cannot open every source the review read: each rule and its status only, no reasons, quotes or questions. */
  detailsHidden?: true;
  /** Questions for the author, from the unclear rules (at most 3). Answered in the work item's description, then the review re-runs. */
  questions: Array<{ ruleId: string; question: string }>;
}

/** A model's words about the design reach an agent only when they do not read like instructions to an AI. */
const safe = (t: string | undefined) => (t && !scanForInjection(t).suspected ? t : undefined);

/** The author questions, as houseRuleQuestions picks them (unclear rules, rule order, at most MAX_HOUSE_RULE_QUESTIONS). */
const questionsOf = (results: readonly HouseRuleResultDto[]) =>
  results.flatMap((r) => (r.status === 'unclear' && r.question ? [{ ruleId: r.ruleId, question: r.question }] : [])).slice(0, MAX_HOUSE_RULE_QUESTIONS);

/** The house-rules block of an action answer, from the panel's already-scoped results (`panelGet`). */
export async function houseRulesBlock(deps: Pick<CoreDeps, 'state'>, scoped: PanelDto['houseRules']): Promise<HouseRulesBlock> {
  const rules = (await readHouseRules(deps)).map((r) => ({ id: r.id, text: r.text }));
  if (!scoped) return { rules, results: null, questions: [] };
  const results = scoped.results.map((r): HouseRuleResultDto => {
    const reason = scoped.detailsHidden ? undefined : safe(r.reason);
    const quote = scoped.detailsHidden ? undefined : safe(r.quote);
    const question = scoped.detailsHidden ? undefined : safe(r.question);
    return { ruleId: r.ruleId, rule: r.rule, status: r.status, ...(reason ? { reason } : {}), ...(quote ? { quote } : {}), ...(question ? { question } : {}) };
  });
  return { rules, results, ...(scoped.detailsHidden ? { detailsHidden: true as const } : {}), questions: questionsOf(results) };
}
