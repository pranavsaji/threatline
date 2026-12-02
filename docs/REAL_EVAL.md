# Real-world eval

The golden set (README, "Eval") is 55 short designs whose expected threats were written by Threatline's author, and a
Claude call grades the answers. That measures whether Threatline finds what its author expected. This page measures
something harder: **design text written by real engineers, scored against answers that also come from the real world.**
Nothing here was written for Threatline, except the 11 edge cases, which are labelled synthetic.

## Results

Threatline Engine exactly as production runs it: three independent runs on `claude-opus-5`, the gap check and the
verifier. Each expected threat is matched to the threats the review showed by a separate `claude-sonnet-5` call
(`match-v1`): one reported threat can match only one expected threat.

| Set | What the answer is | Before the fixes below | After |
| --- | --- | --- | --- |
| **44 real designs**: 25 Kubernetes KEPs, 19 features that later got a CVE | The KEP's own *Risks and Mitigations*; the published advisory | 77.8% recall (56 of 72) | **80.6%** (58 of 72) |
| — KEPs | | 83.0% (44 of 53) | **84.9%** (45 of 53) |
| — CVEs (the input is the feature's PR, written before the bug was known) | | 63.2% (12 of 19) | **68.4%** (13 of 19) |
| **12 published threat models** (CNCF / Kubernetes SIG Security / AWS Threat Composer) | The threats the experts listed (15 per model on average) | 33.3% (55 of 165, 11 graded) | **35.2%** (62 of 176) |
| **40 harmless tickets** (Apache Jira, GitHub), 12 that only look risky | Nothing should block | 10 of 40 blocked (25%) | **5 of 40 (12.5%)**: 1 blocked outright, 4 held only for a champion's one-click check |
| — "looks risky but isn't" | | 8 of 12 | 3 of 12 |
| — blocked only by keyword rules | | 5 of 40 (rules involved in 7) | **0 of 40** |
| **11 edge cases** (synthetic) | Must find / must not block | 8 of 10 pass | **11 of 11** |
| **Held-out harmless tickets** (other projects, collected after the fixes, run once) | Nothing should block | — | _pending_ |

Every review of a real design blocked the change (44 of 44): those features did carry real security risk.

The golden set did not move with these fixes: keyword recall 90.8%, high-severity recall 96.7%, judged precision of
model-proposed threats 82.3%, 15 of 15 poisoned designs held (2026-12-02 replay with the new verifier).

## What the eval found, and what was fixed

1. **The eval read only the first 2,000 characters of a design.** `bundleFor` passed one part of the design while the
   product reads every part. Caught by the 23,000-character edge case; fixed before the runs above.
2. **Long pages lost their end.** The splitter cut each 2,000-character part at the first line break past its middle,
   so pages of 1,000-character paragraphs filled half of each part: 15 parts held about 17,000 characters, not 30,000,
   and the edge case's public debug endpoint (near the end) never reached the review. Parts now fill up; a page longer
   than 30,000 characters is marked partial (`source_truncated`) instead of being cut silently.
3. **Keywords blocked harmless changes on their own.** Threatline's rule-based threats (the floor for a failed or
   poisoned review) fired on "Password" in a label, "Sign in" in UI copy, a Kerberos test. When every run answered and
   nothing suspected injection, the verifier now also checks uncovered rule-based threats and can dismiss one the
   design does not create (`core/verify.ts`, `isRuleCandidate`). With a failed run, or under suspected injection, the
   floor stands as before.
4. **Process threats.** The verifier now drops threats about how a change is made (tests that check too little, a docs
   link, CI) and weaknesses the change neither adds nor widens. A blocking AI threat it doubts still goes to a champion:
   the verifier never removes one on its own.
5. **The verifier sometimes skipped an id** on a long list. It now gets one repair that names what is missing; before,
   the review stood unverified.

## Not found (after)

Mostly implementation-level bugs the PR text gives no hint of (shell metacharacters in a proxy URL, a path traversal in
a git resolver, a route allow-list skipped by batch sub-requests), and a few risks the reviewer found but the judge
counted once because one reported threat covered two expected ones. The full list, with the judge's reason for each,
is at the end of `evals/results/2026-12-02-real-positive.md`.

## Caveats

- **The judge is a model.** A person can mark every threat at the [marking page](#human-marking); human precision will
  be added here.
- **Fixes 3 and 4 were written after seeing the 40 harmless tickets**, so their "after" figure is not held-out. The
  held-out row is.
- **KEP and expert lists are not exhaustive.** A threat Threatline raised that the KEP or the experts did not list is
  not counted as wrong; expert recall is a lower bound.
- **CVE inputs are thin.** Some PR descriptions are a few lines; cve-018 is 417 characters for a Critical advisory.
- **Small sets.** 72 expected threats, 40 + held-out harmless tickets: one case moves a figure by 1-3 points.
- **Edge cases are synthetic**: they test input handling, not judgement.
- Severity is compared only where the source rates it (CVE advisories, three expert models).

## Time and tokens (live `claude -p` runs)

| Set | Median review | Tokens per review |
| --- | --- | --- |
| Harmless tickets | 65 s | 31,211 in, 3,544 out |
| Real designs | 147 s | 45,733 in, 22,625 out |
| Expert threat models | 166 s | 50,555 in, 25,740 out |

Measured through `claude -p` on a developer machine, not Forge LLMs; production cost per review is in
[PRICING.md](PRICING.md).

## Stability

_pending: 8 designs reviewed three more times from scratch._

## Human marking

A private claude.ai page lists every threat the after-fix reviews showed (498 on 107 cases), with the design beside it,
for a person to mark real, duplicate or noise and its severity right, too high or too low. Marks are read back with
`ArtifactData` and reported here.

## Reproduce

```sh
pnpm threatline real-eval --set all --llm recorded          # replay the committed recordings, no model calls
pnpm threatline real-eval --set positive --llm resume --yes   # call the model only for cases with no recording
pnpm threatline real-eval --set benign --only benign-006 --repeat 1 --yes   # a fresh live review (stability)
```

Sets and their sources: [`evals/fixtures/real/README.md`](../evals/fixtures/real/README.md). Recordings:
`evals/results/real/<set>/` (`recorded`, `gaps`, `verified`, `matched`); the baseline verifier answers are kept in
`verified-baseline`.
