# House rules

Your organisation's own security requirements, written once by a Jira administrator and checked on every Threatline
Engine review. For each rule the review says **met**, **not met**, **not applicable** or **unclear**, quoting the
design. For an unclear rule it asks the author one short question.

This is the feature the AI design-review tools lead with: AWS Security Agent's organisation security requirements,
Seezo's custom rules and Prime's policies. Threatline adds it inside Jira, next to the threats and the gate.

## Set it up

Admin page → **Rules** → **House rules**. Write one rule per line, at most 20. Each line is one sentence of 8 to 300
characters. For example:

```
Every new endpoint authenticates its callers.
Customer personal data is never sent to a third-party AI provider without a signed data processing agreement.
Secrets live only in the vault, never in code, config files or logs.
Refunds above $50 need a second human approval.
```

Saving replaces the list, and an empty list turns the check off. Every change is written to the risk ledger
(`policy.changed`, field `houseRules`) with the old and new rules. Reviews that already ran keep the rules they were
checked against. The next review of each work item checks the new ones, including the re-run that follows an edit of
the description.

## What a review does with them

- **One extra model call**, on the deep tier, beside the gap check. It runs only when the site has rules and only after
  the injection check found nothing, like every stage after the runs. The call reads the same nonce-fenced review
  context the runs read, never the threats. The rules sit outside the data fence, marked as written by the
  organisation's administrators.
- **Code checks the answer** (`packages/core/src/house-rules.ts`):
  - A quote counts only when code finds it in a source the review read that nothing flagged as instructions to an AI.
  - A **met** needs such a quote. A "met" whose words are not in the design becomes **unclear**, asking where the
    design shows it.
  - A **not met** stands with or without a quote (the stricter reading). A quote code cannot find is dropped.
  - A rule the answer left out is **unclear**, with no question, because the check failed to answer, not the author.
  - At most three questions for the author per review.
- **Information only.** A rule's result never blocks Done or merge, and never adds, removes or changes a threat. The
  engine tests check that a review with rules and the same review without them give identical threats and states.
- **A failure changes nothing.** A failed or malformed answer is recorded under Recent runs (stage `house_rules`),
  and the review shows no house-rules results.

## Where the results appear

- **The panel**: a House rules section above the tabs, with rules not met and unclear first. Each rule shows the
  design's words, the reason, and the question for the author. It opens by itself when a rule needs attention.
- **The review comment**: the counts, then each rule not met, by number and text (the administrators' own words).
  The questions for the author are posted only when every source the review read is the work item itself and nothing
  looked like instructions to an AI. Otherwise the comment says how many questions are waiting in the panel. The
  author answers in the description, and the re-run checks again.
- **The export** ([Markdown and SARIF](EXPORT.md)) lists them with the threats.

A viewer who cannot open every source the review read sees each rule and its result, but not the reasons, quotes or
questions, because those were written by a model that read every source. This is the same fail-closed rule the panel
applies to discarded threats.

## Cost

One call per review, about 800 output tokens plus 250 per rule, on the deep tier. It is counted against the review's
token budget like every other stage. When the budget is reached, the check is skipped and the ops work item hears about
it.

## What it is not

- Not a compliance attestation. "Met" means the design says it does what the rule requires, not that the code does.
  For the code, see [the fix check](FIX_CHECK.md) and [verification from CI](CI_VERIFICATION.md).
- Not measured on a public eval yet. One live smoke check on 2026-12-14 (`claude-opus-5`, 6,517 tokens in, 284 out) used
  four generic rules on cve-008, the vLLM VRAM semaphore design behind a real advisory. It marked "a shared resource
  has a per-tenant or per-request limit" **not met**, quoting the design's semaphore sentence, and the three rules
  about endpoints, secrets and personal data not applicable. That is one example, not an eval. Rules are site-specific, so the recall eval cannot score them. The checks above
  (quotes found by code, "met" never taken on trust) are what keep it honest until a site's own results can be marked.
