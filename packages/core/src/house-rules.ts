import { ok, type ContextBundle, type ContextFact, type Result, type Review } from '@threatline/shared';
import { HOUSE_RULES_PROMPT_VERSION, HouseRulesSchema, houseRulesPrompt, type HouseRulesAnswer } from '@threatline/prompts';
import { callStage, type StageDeps, type Usage } from './pipeline.js';
import { buildReviewContext, renderReviewContext } from './review-context.js';
import { groundQuote } from './threats/grounding.js';

/**
 * House rules (docs/HOUSE_RULES.md): a site's own security requirements, written once by its Jira administrators and
 * checked on every Threatline Engine review, each as met, not met, not applicable or unclear, with the design's own
 * words as evidence. Listed for information: a rule's result never blocks Done or merge by itself.
 */
export const MAX_HOUSE_RULES = 20;
export const HOUSE_RULE_MIN_CHARS = 8;
export const HOUSE_RULE_MAX_CHARS = 300;
/** At most this many questions for the author per review: a long questionnaire is one nobody answers. */
export const MAX_HOUSE_RULE_QUESTIONS = 3;

export interface HouseRule {
  id: string;
  text: string;
}

export type HouseRuleStatus = 'met' | 'not_met' | 'not_applicable' | 'unclear';

export interface HouseRuleResult {
  ruleId: string;
  /** The rule's text as it was checked (a later edit of the rule does not rewrite an old review). */
  rule: string;
  status: HouseRuleStatus;
  /** Words from the design, found there by code (never a paraphrase), and the fact they come from. */
  quote?: string;
  factId?: string;
  reason: string;
  /** Only for `unclear`: one question the author can answer. */
  question?: string;
}

export interface HouseRulesOutcome {
  version: string;
  results: HouseRuleResult[];
}

const clip = (s: string | undefined, n: number) => {
  const t = (s ?? '').replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ').replace(/\s+/g, ' ').trim();
  return t.length > n ? `${t.slice(0, n - 1).trimEnd()}…` : t;
};

/** The rules an administrator saved, numbered R1… in the order given; blank or duplicate lines dropped. */
export function houseRulesFrom(texts: readonly string[]): HouseRule[] {
  const seen = new Set<string>();
  const rules: HouseRule[] = [];
  for (const raw of texts) {
    const text = raw.replace(/\s+/g, ' ').trim();
    const k = text.toLowerCase();
    if (!text || seen.has(k)) continue;
    seen.add(k);
    rules.push({ id: `R${rules.length + 1}`, text });
  }
  return rules.slice(0, MAX_HOUSE_RULES);
}

/**
 * The model's answer, checked (pure). Every rule gets exactly one result, in the rules' order:
 * - a rule the answer left out is `unclear`, with no question (the check, not the author, failed to answer);
 * - a quote counts only when code finds it in a fact the review read that nothing flagged as instructions to an AI;
 * - `met` needs such a quote: a "met" whose words are not in the design becomes `unclear`, asking where the design shows it;
 * - `not_met` stands with or without one (the stricter reading), but an unfound quote is dropped.
 */
export function checkHouseRules(answer: HouseRulesAnswer, rules: readonly HouseRule[], facts: readonly ContextFact[]): HouseRuleResult[] {
  const clean = facts.filter((f) => !f.injectionSuspected);
  const byRule = new Map<string, HouseRulesAnswer['results'][number]>();
  for (const r of answer.results) if (!byRule.has(r.rule.trim())) byRule.set(r.rule.trim(), r);
  return rules.map((rule) => {
    const a = byRule.get(rule.id);
    if (!a) return { ruleId: rule.id, rule: rule.text, status: 'unclear', reason: 'The check gave no answer for this rule.' };
    const quote = clip(a.quote, 200);
    const found = quote ? groundQuote(quote, clean) : { grounding: 'unsupported' as const };
    const evidence = found.grounding === 'supported' && found.factId ? { quote, factId: found.factId } : {};
    const reason = clip(a.reason, 240);
    if (a.status === 'met' && !evidence.quote) {
      return { ruleId: rule.id, rule: rule.text, status: 'unclear', reason: 'Said to be met, but the words it quoted are not in the design.', question: clip(`Where does the design show this rule is met: ${rule.text}`, 240) };
    }
    const question = a.status === 'unclear' ? clip(a.question, 240) : '';
    return { ruleId: rule.id, rule: rule.text, status: a.status, ...evidence, reason, ...(question ? { question } : {}) };
  });
}

/** How many rules ended in each status. */
export function houseRuleCounts(results: readonly HouseRuleResult[]): Record<HouseRuleStatus, number> {
  const c: Record<HouseRuleStatus, number> = { met: 0, not_met: 0, not_applicable: 0, unclear: 0 };
  for (const r of results) c[r.status]++;
  return c;
}

/** The questions for the author, at most MAX_HOUSE_RULE_QUESTIONS, in rule order. */
export const houseRuleQuestions = (results: readonly HouseRuleResult[]): Array<{ ruleId: string; question: string }> =>
  results.flatMap((r) => (r.status === 'unclear' && r.question ? [{ ruleId: r.ruleId, question: r.question }] : [])).slice(0, MAX_HOUSE_RULE_QUESTIONS);

/**
 * Threatline Engine, the house-rules check: one deep-tier call over the same nonce-fenced review context the runs read
 * (never the threats), with the site's rules outside the fence. Only when the site has rules; the caller runs it only
 * after the injection check found nothing (as for every stage after the runs). A failed or malformed answer is an error:
 * the review then shows no house-rules results, and nothing else changes.
 */
export async function engineHouseRules(
  deps: Pick<StageDeps, 'llm' | 'policy' | 'budget'>,
  review: Review,
  bundle: ContextBundle,
  rules: readonly HouseRule[],
  usage: Usage,
): Promise<Result<HouseRulesOutcome>> {
  if (rules.length === 0) return ok({ version: HOUSE_RULES_PROMPT_VERSION, results: [] });
  const context = renderReviewContext(buildReviewContext(bundle, { revision: review.revision }));
  const req = { ...houseRulesPrompt({ context, rules }), purpose: 'house_rules' as const, tier: 'deep' as const, maxOutputTokens: 800 + 250 * rules.length };
  const a = await callStage(deps, usage, req, HouseRulesSchema, null);
  if (!a.ok) return a;
  return ok({ version: HOUSE_RULES_PROMPT_VERSION, results: checkHouseRules(a.value, rules, bundle.facts) });
}
