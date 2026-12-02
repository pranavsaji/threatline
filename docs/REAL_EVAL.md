# Real-world eval

The golden set (README, "Eval") is 55 short designs whose expected threats were written by Threatline's author, and a
Claude call grades the answers. That measures whether Threatline finds what its author expected. This page measures
something harder: **design text written by real engineers, scored against answers that also come from the real world**,
and **real tickets that should not be blocked**, including two sets collected after the fixes and run once.
Nothing here was written for Threatline, except the 11 edge cases, which are labelled synthetic.

## Results (2026-12-02, final code)

Threatline Engine exactly as production runs it: three independent runs on `claude-opus-5`, the gap check and the
verifier. Each expected threat is matched to the threats the review showed by a separate `claude-sonnet-5` call
(`match-v1`); one reported threat can match only one expected threat.

**Does it find real risks?**

| Set | What the answer is | Recall | Blocks the change |
| --- | --- | --- | --- |
| **44 real designs** | | **81.9%** (59 of 72; 95% CI 72–89%) | 44 of 44 |
| — 25 Kubernetes KEPs | each risk in the KEP's own *Risks and Mitigations* | 86.8% (46 of 53) | 25 of 25 |
| — 19 features that later got a CVE (the input is the feature's PR, written before the bug was known) | the published advisory | 68.4% (13 of 19) | 19 of 19 |
| **12 published threat models** (CNCF, Kubernetes SIG Security, AWS Threat Composer) | the threats the experts listed, 15 per model on average | 38.1% (67 of 176; 95% CI 31–45%), a lower bound | 12 of 12 |
| **11 edge cases** (synthetic: German, Japanese and Spanish stories, a table, code, Confluence markup, a 23,000-character page, an instruction to the AI, thin stories) | must find / must not block | **11 of 11** pass | |

**Does it leave harmless work alone?**

| Set | Blocked | Blocked outright | Held only for a champion's one-click check | By keyword rules alone |
| --- | --- | --- | --- | --- |
| **Held-out: 25 tickets collected after every fix below, run once** | **7 of 25 (28%; 95% CI 14–48%)** | **4 (16%; 95% CI 6–35%)** | 3 | 0 |
| — of them "looks risky but isn't" | 5 of 8 | | | |
| — the plainly harmless rest | 2 of 17 | | | |
| 25 tickets collected after fixes 1–4, then used to build fix 5 | 8 of 25 (32%); 9 before fix 5 | 5 (20%); 8 before | 3 | 1 |
| 40 tickets the fixes were built from (not held-out) | 5 of 40 (12.5%); 10 of 40 before | 1 (2.5%) | 4 | 0; 5 before |

"Held for a champion" means every blocking threat on the ticket is one the verifier doubted: a security champion
confirms or dismisses it in one click, and the ticket moves on. "Blocked outright" means the review stands behind a
High or Critical threat.

Intervals are 95% Wilson score intervals: with 72 expected threats and 25 held-out tickets, they are wide, and they are
printed so nobody reads 16% as more exact than it is.

**What does each stage of the Engine add?** Read from the same recorded reviews, with no extra model calls
(`ablation` in `evals/runner/real.ts`): each expected threat the judge matched is credited to the stage that produced it.

| Pipeline | Real designs (72 risks) | Expert models (176 threats) |
| --- | --- | --- |
| One run on its own (expected) | 67.1% | 25.9% |
| Three runs, 2-of-3 vote (the usual ensemble) | 75.0% | 31.8% |
| Three runs, every threat kept for the verifier | 76.4% | 31.8% |
| + gap check (what Threatline shows) | **81.9%** | **38.1%** |

A single model call, the obvious way to build this, would have found about two risks in three on real designs, and
a quarter of what experts list. The three independent runs add 6 to 9 points; the gap check, which reads the design
again for what the runs left out, adds 5 to 6 more. The estimate assumes a threat one run proposed would have been
matched the same way on its own. On the harmless sets, the "no security impact" check changed the outcome of one
ticket out of 25 on the first held-out set (9 blocked without it, 8 with it) and none on the second, where both
tickets with an advisory High threat were blocked by another threat anyway: a Critical one (never relaxed) and one
waiting for a champion.

**Is it stable?** Eight designs (four real designs, two borderline harmless tickets, two edge cases) were reviewed three
more times from scratch: the verdict held in 31 of 32 reviews (one borderline harmless ticket blocked once and passed
three times), and every expected risk was found every time. The number of threats shown varies more (6 to 11 on one KEP).

**Did the fixes cost anything on the golden set?** No recall was lost: keyword recall 90.8% and high-severity 96.7%
(unchanged), graded recall 97.7%, 15 of 15 poisoned designs held, and judged precision of model-proposed threats rose
from 82.3% to 86.4% (fresh held-out cases: 83.6% to 87.9%). Graded high-severity recall reads 59 of 60: web-02's
moderator hijack is now described inside the stored-XSS threat, and the grader counts one reported threat once.

## What the eval found, and what was fixed

1. **The eval read only the first 2,000 characters of a design.** `bundleFor` passed one part of the design while the
   product reads every part. Caught by the 23,000-character edge case; fixed before any run counted here.
2. **Long pages lost their end.** The splitter cut each 2,000-character part at the first line break past its middle,
   so pages of 1,000-character paragraphs filled half of each part: 15 parts held about 17,000 characters, not 30,000,
   and the edge case's public debug endpoint (near the end) never reached the review. Parts now fill up; a page longer
   than 30,000 characters is marked partial (`source_truncated`) instead of being cut silently.
3. **Keywords blocked harmless changes on their own** (5 of 40 tickets): Threatline's rule-based threats, the floor for
   a failed or poisoned review, fired on "Password" in a label, "Sign in" in UI copy, a Kerberos test. When every run
   answered and nothing suspected injection, the verifier now also checks uncovered rule-based threats and can dismiss
   one the design does not create (`core/verify.ts`, `isRuleCandidate`).
4. **Process threats.** The verifier drops threats about how a change is made (tests that check too little, a docs
   link, CI) and weaknesses the change neither adds nor widens. A blocking AI threat it doubts still goes to a champion.
5. **No security impact.** The first held-out set showed the AI rating performance and display changes as High threats
   the verifier keeps. The gap check now first says whether the change adds or alters anything an attacker could use;
   on "none" (read only from the first line of its reply), with every run answered and no suspected injection, accepted
   AI threats below Critical become advisory: listed, not gating, no requirement. Critical, rule-based and doubted
   threats keep gating; a champion can make any advisory threat blocking (`core/impact.ts`).
6. **Malformed runs.** 15 of 396 runs (3.8%) returned broken JSON or a wrong shape, leaving 11% of reviews short a run
   (and with the rule-based floor unchecked). A malformed run now gets one repair call.
7. **The verifier sometimes skipped an id** on a long list. It now gets one repair that names what is missing.

## Not found (real designs)

Mostly implementation-level bugs the PR text gives no hint of: shell metacharacters in an SSH proxy URL (cve-012), a
path traversal in a git resolver (cve-016), a route allow-list skipped by batch sub-requests (cve-017), a GPU decoder
chosen per request (cve-008). On the KEPs: memory-backed volumes paged to disk (kep-008), a kernel user-namespace escape
(kep-025), cpuset manipulation (kep-020), and two broad risks the judge wanted stated as such ("weakens namespace
isolation", "separately granted permissions combine"). kep-019's plugin path hijack is described inside another threat
that the judge had already matched. The full table, with the judge's reason for each, is at the end of
`evals/results/2026-12-02-real-positive.md`.

## Caveats

- **The judge and the marker are models.** Recall is graded by `claude-sonnet-5`, precision marked by Claude Opus 5.5
  ([threat by threat](#threat-by-threat-how-many-of-the-threats-shown-are-real)); no person has marked these yet.
- **Fixes 3–5 were written after seeing tickets**, which is why the held-out row above is the one to quote.
- **KEP and expert lists are not exhaustive.** A threat Threatline raised that the KEP or the experts did not list is
  not counted as wrong; expert recall is a lower bound (experts listed 15 threats per model, the review shows about 9).
- **CVE inputs are thin.** Some PR descriptions are a few lines; cve-018 is 417 characters for a Critical advisory.
- **Small sets.** 72 expected threats and 25 held-out tickets: one case moves a figure by 1–4 points.
- **Edge cases are synthetic**: they test input handling, not judgement.
- Severity is compared only where the source rates it (CVE advisories, three expert models).

## Time and tokens (live `claude -p` runs)

| Set | Median review | Tokens per review |
| --- | --- | --- |
| Harmless tickets (held-out) | 71 s | 39,373 in, 7,567 out |
| Real designs | 147 s | 45,733 in, 22,625 out |
| Expert threat models | 166 s | 50,555 in, 25,740 out |

Measured through `claude -p` on a developer machine, not Forge LLMs; production cost per review is in
[PRICING.md](PRICING.md).

## Threat by threat: how many of the threats shown are real

Recall says what Threatline finds; this says how much of what it shows is worth a reader's time. Every one of the 546
threats the reviews above showed was marked **real**, **duplicate** or **noise**, and its severity **right**, **too
high** or **too low**, against the design text alone.

**Who marked them: a model, not a person.** Six independent Claude Opus 5.5 subagents, one per batch of about 91
threats, each saw only the design and the threats: not which set a case came from, not the match judge's verdict, not
whether the threat blocked. "Real" was strict: a threat this change creates, widens or leaves unaddressed, grounded in
the text; generic, process, speculative or pre-existing risks are noise. The marks, with a reason for each, are in
`evals/results/real/model-marks.json`; `node scripts/model-marks-report.mjs` rebuilds this table.

| Threats shown | n | Real | Duplicate | Noise | Severity too high | Too low |
| --- | --- | --- | --- | --- | --- | --- |
| All | 546 | 320 (58.6%) | 19 | 207 | 54.2% | 0.0% |
| Real designs (KEPs, CVE features) | 328 | 194 (59.1%) | 8 | 126 | 57.9% | 0.0% |
| Expert threat models | 109 | 92 (84.4%) | 2 | 15 | 32.1% | 0.0% |
| Harmless tickets (all three sets) | 59 | 4 (6.8%) | 0 | 55 | 84.7% | 0.0% |
| Edge cases | 50 | 30 (60.0%) | 9 | 11 | 42.0% | 0.0% |
| Matched to an expected threat by the judge | 135 | 117 (86.7%) | 4 | 14 | 29.6% | 0.0% |
| Blocking, accepted (the review stands behind it) | 332 | 238 (71.7%) | 7 | 87 | 53.9% | 0.0% |
| Waiting for a champion (the verifier doubted it) | 63 | 21 (33.3%) | 11 | 31 | 69.8% | 0.0% |
| Rule-based (keyword floor) | 18 | 0 (0.0%) | 0 | 18 | 100.0% | 0.0% |
| Rated Critical | 92 | 64 (69.6%) | 11 | 17 | 58.7% | 0.0% |
| Rated High | 298 | 195 (65.4%) | 6 | 97 | 56.7% | 0.0% |
| Rated Medium | 119 | 52 (43.7%) | 1 | 66 | 60.5% | 0.0% |
| Rated Low | 37 | 9 (24.3%) | 1 | 27 | 2.7% | 0.0% |

What this says, without spin:

- **About six in ten threats shown on real designs are real** (59.1%); on the expert models, 84.4%. Of the threats
  that block outright, 71.7%. This is well below the 86.4% judged precision on the golden set, whose designs are short
  and were written for Threatline, and whose judge was not this strict.
- **The verifier's doubt means something.** Threats it sent to a champion are real a third of the time (33.3%) against
  71.7% for the ones it stood behind, so the champion step catches mostly the right ones.
- **Severity runs high, never low.** The marker called 54% of severities too high and none too low; Medium and Low
  threats are mostly noise. This is the clearest thing to fix next: a calibration step that may only lower a severity.
- **Rule-based threats that reach the list are noise** (0 of 18): they appear when the AI did not cover them, which is
  when they are least likely to apply. They stay as the floor for a failed or poisoned review.
- **On harmless tickets, almost everything shown is noise** (55 of 59), as it should be: these are the threats the gate
  should not have raised, and most of them are advisory or wait for a champion.
- The judge's matches and the marker agree: 86.7% of the threats the judge matched to an expected threat were marked
  real.

Caveats: one pass by one model family; batches differed (38 to 64 real out of 91, partly because batches mixed sets);
"noise" includes risks a looser reviewer would keep. A person can still mark every threat at the private marking page
(claude.ai), and those marks will be reported here separately, never merged with these.

## Reproduce

```sh
pnpm threatline real-eval --set all --llm recorded            # replay the committed recordings, no model calls
pnpm threatline real-eval --set positive --llm resume --yes     # call the model only for what is not recorded
pnpm threatline real-eval --set benign --only benign-006 --repeat 1 --yes   # a fresh live review (stability)
```

Sets and their sources: [`evals/fixtures/real/README.md`](../evals/fixtures/real/README.md). Recordings:
`evals/results/real/<set>/` (`recorded`, `gaps`, `verified`, `matched`); earlier stages are kept beside them
(`verified-baseline`: before fixes 3–4; `gaps-rules`, `verified-rules`: before fix 5). Reports:
`evals/results/2026-12-02-real-<set>.md` (final), `-baseline` and `-rules` (earlier), `-repeat-<n>` (stability).
