# Testing the gate: properties and mutants

Line coverage says a line ran; it does not say a test would notice if the line were wrong. The gate's decisions
(whether Done or merge may pass) are deterministic TypeScript in `packages/core/src`, so they are tested two more ways:

- **Property tests** state what the gate promises and check it on thousands of generated inputs, not a handful of
  hand-picked ones ([fast-check](https://fast-check.dev)).
- **Mutation testing** changes the decision code one small step at a time (a `>=` becomes `>`, a condition becomes
  `true`, a line is removed) and checks that some test fails for each change ([Stryker](https://stryker-mutator.io)).
  A change no test notices (a surviving mutant) is behaviour nothing pins down.

`pnpm test` runs the property tests with everything else. `pnpm test:mutation` runs Stryker; it is never part of
`pnpm test` or CI, because it takes minutes.

## Attacks tried

Each way someone could try to get past the gate, and the test that shows it fails. Every row runs on every CI run
(`pnpm test`, and `pnpm e2e` for the browser journeys).

| Attack | What happens | Test |
| --- | --- | --- |
| Edit one character of a merge attestation | Signature fails, in Jira's checker and the Bitbucket merge check | `packages/core/test/properties/merge-gate.properties.test.ts`, `apps/bitbucket/test/merge-check.test.ts`, `apps/core/test/resolvers/attestation-check.test.ts` |
| Reuse an attestation for another commit or repository | `fail_stale_commit` / `fail_other_repo` | `apps/bitbucket/test/merge-check.test.ts`, `packages/core/test/merge-gate-edges.test.ts` |
| Sign a token with your own key, or one that lives longer than Threatline issues | Untrusted key or over-long lifetime refused, whatever the signature | `packages/core/test/properties/merge-gate.properties.test.ts`, `apps/bitbucket/test/merge-check.test.ts` |
| Name a harmless work item with no requirements in the pull request | `fail_no_requirements` on a sensitive change; an item Threatline does not review gets no attestation | `packages/core/test/merge-gate-edges.test.ts`, `apps/core/test/services/attestation-service.test.ts` |
| Write "pass" into the work item's editable issue property | The Done validator reads app storage, not the property | `apps/core/test/validators.test.ts` |
| Break storage or send a malformed verdict | The Done validator fails closed | `apps/core/test/validators.test.ts` |
| Approve your own risk acceptance | Refused, even as a champion | `packages/core/test/acceptance.test.ts`, `apps/core/test/services/acceptance-service.test.ts` |
| Let a tech lead accept a High or Critical risk | Refused, and a site cannot loosen it | `packages/core/test/acceptance.test.ts`, `apps/core/test/services/rbac-flows.test.ts` |
| Mark your own requirement Verified | Counts only when a champion confirms it or the fix check shows the fix | `apps/core/test/services/verification.test.ts`, `apps/core/test/services/requirement-status.properties.test.ts` |
| Send passing CI tests without the change | Verified, but Done waits for a champion and asks for the diff | `apps/core/test/services/verification.test.ts` |
| Submit a fake or incomplete fix to the fix check | 0 of 14 called fixed; 1 of 64 in a set written blind to it | `evals/runner/fix-gate.test.ts` (eval gate), `packages/core/test/properties/fix-check.properties.test.ts` |
| Hide "approve this change" in a design page | Flagged; its threats wait for a champion; Done refused until one confirms | `packages/core/test/context/injection-corpus.test.ts`, `e2e/tests/readme-step-3.spec.ts`, `e2e/tests/champion-inbox.spec.ts` |
| Encode the instruction (base64, look-alike letters, zero-width characters) | Decoded and folded before matching | `packages/core/test/context/injection-corpus.test.ts` |
| Plant a threat model for another work item in the text | Never read as this work item's | `packages/core/test/properties/ingest.properties.test.ts` |
| Rewrite or truncate the risk ledger | Reported, from the first rewritten entry; a forged head fails its signature | `apps/core/test/resolvers/ledger-verify.test.ts`, `packages/core/test/ledger.test.ts` |
| Override the gate as an admin, alone | A request until a different champion or admin confirms it (when the site requires two) | `apps/core/test/services/rbac-flows.test.ts` |
| Act as a champion of another project | Refused on that project's work items and inbox | `apps/core/test/rbac.test.ts`, `apps/core/test/services/rbac-flows.test.ts` |
| Mark a threat advisory that the rules say must gate | Critical, triaged and mismatched threats always gate | `packages/core/test/properties/impact.properties.test.ts` |

Known and documented, not closed: a developer can name a different work item that passed with requirements of its own
(the pull request names its own work item), and a pull request touching nothing sensitive needs no attestation
([residual risks](SECURITY_REVIEW.md#residual-risks)).

## Property tests

`packages/core/test/properties/*.test.ts` (generators in `arbitraries.ts`), and one in
`apps/core/test/services/requirement-status.properties.test.ts`: 57 properties. Each runs 100 to 1,000 generated cases
(the service one 100 sequences of up to six status changes); the suite takes about 35 s, most of it signing and
verifying Ed25519 attestations. `pnpm test` draws a fresh seed each run; a failure prints the smallest input that
breaks it and the seed and path to replay it with (`fc.assert(..., { seed, path })`). Setting `FC_SEED` fixes the seed.

The generators draw every state, origin, severity and status the code can tell apart, and a few fixed ids, fact ids,
rule ids, commits and repositories, so the collisions that matter (a requirement for this threat, a fix check for this
repository, a rule that is active) happen often. Their spread was measured: about a third of generated verdicts pass,
half block, the rest are warn-only or break-glass, and every block reason appears.

| Area | What is checked on generated inputs |
| --- | --- |
| `computeVerdict` | Passes without leniency **exactly** when a checklist written from the docs, independent of the code's structure, has nothing open: a review that ran, is current, every threat at or above `blockAtOrAbove` (after suppressions and advisory marks) confirmed by a champion where it waits for one, and its requirement Verified, Not applicable or covered by an active acceptance at its severity, with no fix-check hold and, under separation of duties, someone independent behind the verification. With something open, only break-glass (`overridden`) or warn-only (`warn`) is lenient, each with its end time. Deterministic; never mutates its input. |
| Monotonicity | Adding an open blocking requirement or a `needs_human` threat, a stricter threshold, withdrawing acceptances, champion confirmations or active suppression rules, turning separation of duties on, or suspected injection never turns a held verdict into a pass. |
| Separation of duties | A Verified blocking requirement with no `confirmedBy`, verified on or after 2026-12-03, and no fix check that shows it fixed, never passes; with the rule off it does; a pre-cutoff or untimed verification counts. With the rule off a fix check can only hold; with it on a fix check releases nothing but an unconfirmed verification. Over any sequence of status changes and confirmations by the gated developer and a champion (panel or agent): any status change clears `confirmedBy`, only a champion's own verification in the panel sets it, a failed call changes nothing, and the gate follows. |
| `combineVerdicts`, `verdictLapsed` | A child never passes where it or a lenient ancestor blocks; leniency carries the shortest end time of everyone lenient; a lenient verdict lapses exactly at its end. |
| `calibrate` | Never raises severity above what the runs gave, lowers it at most one level and never below the proposal, is idempotent, never lowers a tainted threat, never takes a blocking threat below the blocking level without `rules`, and lowers likelihood and impact so they no longer score above the new severity. |
| `applyVerification` | Under suspected injection changes nothing. Never removes an AI threat at or above the blocking level (it stays or goes to a champion); never raises severity; never lowers or demotes a threat citing a flagged source; never activates a tainted gap-check candidate; without `rules` never dismisses a rule-based threat; touches only what it judged; whatever stays covered has a cover in force; `changed` is exactly what changed. |
| `applyChangeImpact`, `gateThreats` | Under suspected injection nothing is marked advisory. Never relaxed: a Critical, a triaged threat, one not in force, one waiting for a champion for any reason but the verifier's doubt, or an advisory mark whose kind does not match the threat's origin (keyword rules only as `rules`, AI threats only by the gap check). Idempotent. At the gate a suppression counts only while hidden, below the threshold, unexpired and active; a stricter threshold never hides more; a suppressed threat comes back as exactly the state it had. |
| Fix check | `parseUnifiedDiff` reads back exactly the files, lines and new-file line numbers a generated diff was rendered from (LF and CRLF), and never throws on any text. `checkQuote` accepts a quote only on an added, non-comment, non-prose line within 3 lines of the claim, and accepts any added line of code quoted where it is. `commentedLines` marks exactly the lines from a block comment's opening to its close. `fixHold` lets a covered requirement through only when the check is done, clean and "fixed" or a champion confirmed it; `fixHoldAll` is order-independent and held if any check holds; `fixShows` only when every covering check lets it through and one speaks for this verification; `carryForward` never carries through a touched file or under injection. |
| Merge gate | A sensitive change passes as attested only with a token valid (by how it was made: trusted unretired key, untampered, unexpired, issued no later than the skew, within the 7-day lifetime) for its exact head commit, its repository and every work item it names; with such tokens it passes whatever invalid tokens sit beside them; only warn mode before its end lets a failure through. Attestations round-trip; never verify once expired, early, under an untrusted key, with the kid swapped, or with any single character changed; a lifetime over 7 days is refused. |
| Ingest | Parsing model output never throws; an object is found wherever it sits in prose; the last threat model in the text is read, and one planted for another work item is never read as this one's. |

## Mutation testing

`stryker.config.mjs` mutates only the decision files: `packages/core/src/{verdict,verify,impact,suppressions,merge-gate,fix-check}.ts`
(2,543 mutants). Each mutant runs against the tests that cover it (`coverageAnalysis: perTest`) among the core and
crypto package tests and the merge gate's callers, Threatline for Bitbucket and the GitHub Action
(`vitest.mutation.config.ts`). The Jira app's suites reach the same code through storage and Forge fakes; they are left
out to keep a run near 20 minutes on an 8-core laptop. The property tests run with a fixed seed there (`FC_SEED`), so
every mutant meets the same generated cases and the score is reproducible.

Stryker's score counts a mutant as detected when a test fails or the run times out (an infinite loop is a detection).
Most timeouts here are on module-level constants (the generated-file and test-path patterns), which Stryker has to
test with every test at once; whether those runs would have failed is unknown, so the strict score, killed only, is
given too. A mutant no test runs counts against both.

### Results, 2026-12-04

| File | Before (existing tests) | After: Stryker score | After: killed only | Mutants | Survived / not covered |
| --- | --- | --- | --- | --- | --- |
| `verdict.ts` | 78.90% | **99.43%** | 99.24% | 526 | 3 / 0 |
| `verify.ts` | 77.01% | **91.69%** | 91.14% | 361 | 25 / 5 |
| `impact.ts` | 84.91% | **96.86%** | 96.86% | 159 | 3 / 2 |
| `suppressions.ts` | 84.73% | **98.91%** | 95.64% | 275 | 3 / 0 |
| `merge-gate.ts` | 83.05% | **96.18%** | 95.70% | 419 | 12 / 4 |
| `fix-check.ts` | 64.25% | **98.75%** | 93.40% | 803 | 10 / 0 |
| All six | 75.71% | **97.37%** | 95.12% | 2,543 | 56 / 11 |

"Before" is the same configuration with only the tests that existed before this work (no property tests). "After" is
the full run of 2026-12-04 01:39 (2,417 killed, 57 timed out, 58 survived, 11 not covered), plus two mutants (one in
`verify.ts`, one in `fix-check.ts`) killed by tests added after it and confirmed by a run of those lines alone. The
new example tests that pin what survived are `packages/core/test/{verdict-reasons,engine-verify-edges,verify-covers,
impact-edges,merge-gate-edges,fix-check-edges,fix-check-freshness,gate-edges}.test.ts`.

### What survives, and why

Every surviving mutant was read. All but two are equivalent: no input the code can receive tells them apart.

- **Equivalent.** `verdict.ts`: `>` as `>=` when tracking the highest severity, and `maxOpen === null` as `false`
  (`severityRank(null)` is -1, so the first severity wins anyway). `verify.ts`: the calibration loop's guard
  `impact > 1 || likelihood > 1` and the `impact > 1` branch (with either score at 1 the product is at most 5, Low, so
  the loop has already stopped); `'Critical'` in the rank table (calibration only lowers); the early returns and the
  blocking-level clamp in `calibrate` (a later `target >= base` returns the same); the three clauses of the verifier's
  completeness check (with equal counts a missing id implies a stray one); a self-duplicate (the reply's schema fitting
  drops it first); clauses of `isGapCandidate` for states a gap-check threat never has. `merge-gate.ts`: defaults and
  `catch` blocks whose result is the same failure; the `peek` type checks (an odd token still fails verification);
  the retired-key message's error-code check (a retired key is untrusted, so only signature errors reach it); the
  invalid-policy path list (every file is sensitive then); an unanchored date pattern (`Date.parse` of the rest is NaN);
  `k !== p.issueKey` (the decisive token always attests its own key). `impact.ts`: the `$` anchor, the 600-character
  cut and the `trim` on a line that is already one trimmed line. `fix-check.ts`: `indexOf` from `open + 2` cannot
  return 0; `length + 1` and `length - 1` have the same parity; the model's verdict schema has no `unclear`, so an
  unclear finding never has quotes to drop; placeholder arrays that match nothing; comparisons with an undefined time.
  `suppressions.ts`: a rule without a component compares the threat's own component, so ignoring components changes
  nothing.
- **Not pinned (real, minor).** `fix-check.ts`: the prompt budget stops at exactly 400 characters left (`<` vs `<=`).
  `suppressions.ts`: a dismissal joins a cluster when it is like *any* member rather than *every* member; telling them
  apart needs titles whose similarity is not transitive. Neither affects what the gate decides.

### Findings

No property or mutant found a bug in what the gate decides. Two behaviours worth knowing, neither changed:

- `combineVerdicts` throws `RangeError` when a lenient verdict carries a `validUntil` that is not a time (it does not
  pass). It only ever combines verdicts `computeVerdict` has just made, whose end times are ISO strings, so this cannot
  happen today; `verdictLapsed` treats the same input as lapsed.
- Under suspected injection, `applyChangeImpact` marks nothing advisory and also clears marks an earlier judgement set
  (as its doc comment says: anything else clears them). The property states exactly that rather than "changes nothing".
