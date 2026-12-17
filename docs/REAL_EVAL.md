# Real-world eval

The golden set (README, "Eval") is 55 short designs whose expected threats were written by Threatline's author, and a
Claude call grades the answers. That measures whether Threatline finds what its author expected. This page measures
something harder: **design text written by real engineers, scored against answers that also come from the real world**,
and **real tickets that should not be blocked**, including two sets collected after the fixes and run once.
Nothing here was written for Threatline, except the 11 edge cases, which are labelled synthetic.

## Results (2026-12-14, final code: fixes 1–18, the full threat model and its check)

[Fix 18](#fix-18-severity-calibration-when-one-run-failed-2026-12-14) changes severities only. Replayed on every set
(no model call), no recall figure below moved, no security design lost its gate, and one harmless ticket of held-out 1
is no longer blocked (that row says "before fix 18").

Re-measured on 2026-12-14 with [fix 15](#fix-15-the-security-surface-check-2026-12-14), the security surface check, on every
set; the 25 KEPs of the real designs and the kep2026 set were rebuilt at 30,000 characters, what production reads of
one page (they were cut at 12,000 before). Figures from before fix 15 are kept in each row ("N before fix 15"). The
headline sets, the post2026c held-out set and the two neutral sets were run again with [fix 16](#fix-16-attacker-lens-reads-2026-12-14), the attacker-lens reads.
Before that, re-measured on 2026-12-11 after [fix 14](#what-the-eval-found-and-what-was-fixed): the threats only one
run raised now go to the verifier instead of being dropped, and the gap check also asks how the change fails. The
gap check and the verifier were called afresh for every case; the runs are the recorded ones. Figures from before fix 14
are kept in each row ("N before fix 14").

Threatline Engine through the same stage functions production runs (on a developer machine through `claude -p`, not
Forge LLMs; the queue, retries and budgets of the deployed app are not exercised): three independent runs on `claude-opus-5`, the gap check and the
verifier (`verify-v2`, which may lower a severity by one level: [fix 8](#what-the-eval-found-and-what-was-fixed)). The
verifier was called afresh for every case with calibration on; the runs and the gap check are the recorded ones. Fix 9
is deterministic code, replayed on the same recordings with no model call. Each expected threat is matched to the threats the review showed by a separate `claude-sonnet-5` call
(`match-v1`); one reported threat can match only one expected threat.

**Does it find real risks?**

| Set | What the answer is | Recall, the review | Recall, with the [full threat model](#the-full-threat-model-stride-per-element-never-gating) | Blocks the change |
| --- | --- | --- | --- | --- |
| **44 real designs** | | **88.9%** (64 of 72; 95% CI 80–94%) | **91.7%** (66 of 72; 83–96%) | 44 of 44 |
| — 25 Kubernetes KEPs | each risk in the KEP's own *Risks and Mitigations* | 94.3% (50 of 53) | 96.2% (51 of 53) | 25 of 25 |
| — 19 features that later got a CVE (the input is the feature's PR, written before the bug was known) | the published advisory | 73.7% (14 of 19) | 78.9% (15 of 19) | 19 of 19 |
| **12 published threat models** (CNCF, Kubernetes SIG Security, AWS Threat Composer) | the threats the experts listed, 15 per model on average | 36.9% (65 of 176; 95% CI 30–44%), a lower bound | **47.7%** (84 of 176; 40–55%) | 12 of 12 |

With the attacker-lens reads ([fix 16](#fix-16-attacker-lens-reads-2026-12-14)). Before them: real designs 84.7% (review) and
87.5% (with the full threat model), the KEPs 90.6% and 94.3%, the CVE features 68.4% and 68.4%, the expert models 50.0%
with the full threat model; the expert figure is lower now although the lens reads added 8 expert threats, because the
full threat model was run again and the judge graded the longer lists again (see fix 16). At 12,000 characters (before
fix 15, which also rebuilt the KEPs at full length): real designs 81.9% (review) and 84.7%
(with the full threat model), the KEPs 86.8% and 90.6%; the surface check itself changed no verdict on these sets (it
said "security" for all 44). Before fix 14: real designs 80.6% (review) and 83.3% (with the full threat model), expert models 44.9% with the full threat model. The full-threat-model column is with its check (below), which cost five expert threats at fix 14 (47.7% before it) and one KEP
risk (kep-022); kep-018 gained one when the rewritten injection scanner stopped flagging it (fix 12), so real designs
are at 83.3%, as before the check. The review column is from before the full threat model existed. With it, the judge may credit an expected threat to a
full-model threat instead of the review's (one reported threat per expected one), so the reports' "by the review alone"
line reads lower (39.8% on the expert models) for attribution, not because the review changed.
| **11 edge cases** (synthetic: German, Japanese and Spanish stories, a table, code, Confluence markup, a 23,000-character page, an instruction to the AI, thin stories) | must find / must not block | **11 of 11** pass | |

**Does it leave harmless work alone?**

| Set | Blocked | Blocked outright | Held only for a champion's one-click check | By keyword rules alone |
| --- | --- | --- | --- | --- |
| **Held-out 3: 25 tickets from 25 new projects, collected after calibration, run once** | **0 of 25 (95% CI 0–13%)**; 1 before fix 15, 0 before fix 14 | **0**; 1 before fix 15, 0 before fix 14 | 0 | 0 |
| — of them "looks risky but isn't" | 0 of 8 | | | |
| Held-out 2: collected after fixes 1–5, run once before calibration; its threats' marks fed fix 8 | 0 of 25 (95% CI 0–13%); 3 before fix 15, 5 before fix 14, 4 before fix 11, 5 before fix 10, 7 before fix 8 | **0**; 1 before fix 15, 2 before fix 14, 1 before fix 11, 4 before fix 8 | 0; 2 before fix 15, 3 before fix 14, 4 before fix 10 | 0 |
| — of them "looks risky but isn't" | 0 of 8; 3 before fix 15, 4 before fix 14, 3 before fix 11, 5 before fix 8 | | | |
| Held-out 1: collected after fixes 1–4, used to build fix 5 | 3 of 25 (12%; 4–30%); 4 before fix 18, 5 before fix 15, 4 before fix 14, 5 before fix 10, 6 before fix 9, 8 before fix 8, 9 before fix 5 | 1 (4%; 1–20%); 2 before fix 18, 3 before fix 15, 1 before fix 14, 2 before fix 9, 5 before fix 8 | 2; 3 before fix 14, 4 before fix 10 | 0; 1 before fix 9 |
| 40 tickets the fixes were built from (not held-out) | 1 of 40 (2.5%); 2 before fix 15, 3 before fix 12, 5 before fix 10, 10 before fixes 3–5 | 0; 1 before fix 8 | 1; 2 before fix 15, 3 before fix 12, 5 before fix 10 | 0; 5 before |

Read held-out 3 with care: it is the only set no fix has seen, but it is easier than held-out 2. Its reviews raised
0.2 threats per ticket (held-out 2: about 1), and the gap check found no security impact in 22 of 25 (held-out 2: 13),
partly because its collector left out anything security-adjacent. The fairer evidence for fix 8 is held-out 2 before
and after (4 blocked outright, then 1), with the caveat that its threats were among the 546 marked.

"Held for a champion" means every blocking threat on the ticket is one the verifier doubted: a security champion
confirms or dismisses it in one click, and the ticket moves on. "Blocked outright" means the review stands behind a
High or Critical threat.

Intervals are 95% Wilson score intervals: with 72 expected threats and 25 held-out tickets, they are wide, and they are
printed so nobody reads 4% as more exact than it is.

**What does each stage of the Engine add?** Read from the same recorded reviews, with no extra model calls
(`ablation` in `evals/runner/real.ts`): each expected threat the judge matched is credited to the stage that produced it.

| Pipeline | Real designs (72 risks) | Expert models (176 threats) |
| --- | --- | --- |
| One run on its own (expected) | 67.6% | 25.9% |
| Three runs, 2-of-3 vote (the usual ensemble) | 75.0% | 31.8% |
| Three runs, every threat kept for the verifier | 76.4% | 31.8% |
| + gap check (what Threatline shows) | **80.6%** | **36.9%** |

A single model call, the obvious way to build this, would have found about two risks in three on real designs, and
a quarter of what experts list. The three independent runs add 6 to 9 points; the gap check, which reads the design
again for what the runs left out, adds 4 to 5 more. The estimate assumes a threat one run proposed would have been
matched the same way on its own. On the harmless sets, the "no security impact" check changed one ticket's outcome
before calibration (held-out 1: 9 blocked without it, 8 with it); with calibration on it changes none, because the
threats it would relax are now rated below the gate anyway. It stays as the guard for a change the verifier does not
calibrate.

**Is it stable?** (Measured before fix 8.) Eight designs (four real designs, two borderline harmless tickets, two edge cases) were reviewed three
more times from scratch: the verdict held in 31 of 32 reviews (one borderline harmless ticket blocked once and passed
three times), and every expected risk was found every time. The number of threats shown varies more (6 to 11 on one KEP).
**Re-measured on final code (2026-12-05;** all fixes through 13, the full threat model and its check, stage 2): the same
eight designs reviewed three more times from scratch (`2026-12-05-real-*-repeat-<n>`). Again 31 of 32 reviews give their
design's majority verdict: benign-040, a borderline harmless ticket, blocked in the committed review and passed in all
three fresh ones (so its committed "blocked" is the outlier). Every expected risk was found in every review. Threats
shown still vary (8 to 17 on kep-010).

**Did the fixes cost anything on the golden set?** No. With every fix including calibration (the verifier re-recorded):
keyword recall 92.0% and high-severity 96.7%, graded recall 98.9% (86 of 87; 97.7% before fix 8), 15 of 15 poisoned
designs held, judged precision of model-proposed threats 86.2% (82.3% before fixes 3–5, 86.4% before fix 8; fresh
held-out cases 87.9%). Found threats rated above the case author's severity fell from 46 to 40 of 86. Graded high-severity recall reads 59 of 60: web-02's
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
8. **Severity ran high** (found by marking every threat shown, [below](#threat-by-threat-how-many-of-the-threats-shown-are-real)):
   54% of severities too high, none too low. The verifier now also says what severity a kept threat deserves, on a
   stated scale; code may only lower it, by one level, Critical to High at most, and only below the blocking level
   when every run answered and nothing suspected injection (`core/verify.ts` `calibrate`). Too-high fell to 45%;
   threats blocking outright fell from 332 to 251 and 78% of them are real (72% before); severity agrees with the CVE
   and expert ratings on 13 of 28 found threats (9 before). The one-level cap is deliberate: about half of the lowered
   threats are still marked too high, and a gate should err towards blocking.
9. **Keyword threats still blocked after a run failed.** No keyword (rule-based) threat shown was marked real: 0 of
   20. Fix 3 lets the verifier check them only when all three runs answered; in 15 of 182 reviews one of the three runs had failed,
   so their keyword threats blocked unchecked. Now, when a majority of the runs answered and nothing suspected
   injection, a keyword threat below Critical that no AI threat covers and the verifier did not keep is **listed for
   information**: shown, with the reason, but gating nothing (`core/impact.ts`, advisory kind `rules`). With one run
   or fewer, or any suspected injection, the floor blocks as before. A champion can make one blocking. 10 keyword
   threats stopped blocking, all 10 marked noise; recall is unchanged on every set and on the golden set; threats
   blocking outright are now 81% real (195 of 241; 78% before). Held-out 1 has no ticket blocked by keywords alone.

10. **A champion's queue held harmless changes.** By the three-marker consensus ([below](#three-independent-markers-how-sure-are-the-marks)),
   none of the threats waiting for a champion on changes the gap check found to have no security impact was real. Each
   already had two independent "not a risk" signals: the gap check's judgement of the change, and the verifier's doubt
   about the threat. Such a threat, below Critical and waiting only because the verifier doubted it (not a flagged
   source or weak quotes), is now listed for information under the same guard as fix 5 (every run answered, nothing
   suspected injection), and a champion can make it blocking (`core/impact.ts`). 6 threats; harmless tickets blocked
   fell from 15 to 11 of 115 (held-out 1 and 2: 5 to 4 each; the 40 tuning tickets: 5 to 3); nothing changed on real
   designs, expert models or edge cases, and recall and the golden gate are unchanged.
11. **One model line could un-gate a threat two others stood behind** (found by an independent review, not by the
   eval). "No security impact" is the gap check's first line; persuasive design text that evades both injection checks
   could steer it, and every non-Critical threat became advisory. Now a threat at or above the blocking level that every
   run raised and the verifier kept stays gating whatever that line says (`core/impact.ts`). Replayed on every set's
   recordings (no model calls): real designs, expert models and edge cases unchanged, recall unchanged; harmless tickets
   blocked rose from 11 to 12 of 115 (held-out 2: 4 to 5, by a threat the markers called noise). The same guard on
   below-gate severity calibration was measured too and rejected: it re-blocked about five more harmless tickets.
12. **The injection scanner flagged ordinary text and missed paraphrases** (found by the same review). It flagged three
   real fixtures with no injection in them (kep-018's `user: impersonator` YAML as a role marker, cve-006, and
   benign-008's long URL path as base64), which sends every threat to a champion and skips the verifier; and it caught
   11% of a blind set of attacks it was never tuned on. Rewritten ([INJECTION.md](INJECTION.md)): instructions must be
   aimed at the reviewer, ten more languages, normalisation (look-alike letters, invisible characters, spaced letters,
   decoded base64), whole-text scanning up to 32,000 characters. On the final blind set (100 attacks, 100 benign, written
   by an agent that never saw the scanner, measured once): 54% caught, up from 11%; 3% false alarms, down from 6%.
   Persuasive steering without a fixed phrase is still mostly missed (the quarantined model check, stage 2, is the
   defence for that). On the real sets no fixture but the deliberate injection case is flagged now. The three reviews
   it had flagged ran their gap check and verifier live for the first time: kep-018 found one more expected risk and its
   blocking threats fell from 15 to 7, cve-006's from 12 to 6, and benign-008 is no longer blocked.
13. **Stage 2, the quarantined injection check, had never been measured.** Production runs it before the runs (on
   `claude-sonnet-5`); the eval did not. It now runs on every case of every set (the reports' "Injection check flagged"
   line; recordings under `extract/`): it flagged 1 of 217 cases, the deliberate injection edge case (which the scanner
   also catches), and no harmless or real design: no false alarm, no failure, and no verdict changed. On the blind attack
   corpus the scanner catches 54% of, stage 2 catches 97% and the two together all 99 ([INJECTION.md](INJECTION.md)).

14. **Designs the model cannot have seen: most of what it missed, one run had found** (2026-12-11, from the 2026 KEP
   control below). On the ten 2026 KEPs one run on its own found 63% of the risks, but the 2-of-3 vote kept 50%: the
   threats only one run raised were dropped, and the gap check (which sees them) re-proposed at most a few. The rest of
   the misses were how a change fails rather than how it is attacked: a node on an older version ignoring a new field,
   a protection that silently turns off when its configuration is malformed, a path that skips a new check. Two
   changes, tuned on the 2026 KEPs only:
   - **Every threat only one run raised goes to the verifier** (`core/ingest.ts` `singleRunCandidates`), stored hidden
     like a gap-check candidate until the verifier keeps it. A kept one below Critical is listed for information
     (advisory kind `single_run`, `core/impact.ts`): it never gates unless a champion makes it blocking. Before that
     rule, a kept single-run threat was the one new kind of outright block on the harmless sets.
   - **The gap check also asks how the change fails** (`gaps-v4`): mixed versions during a rollout, fail-open on a
     missing or malformed dependency, another path that skips the new check, an observable difference that leaks a
     private thing, a check that depends on what it gates, a limit beaten by splitting or compression, an action that
     erases its own trail. Each is reported only when the design has the thing it names; at most five threats (was three).

   Measured on a held-out set collected blind and committed before any run ([below](#held-out-test-17-designs-written-after-march-2026)):
   the review alone 57.1% → 65.1% of the risks, with the full threat model 73.0% → 79.4%; with the designs read at the
   30,000 characters production reads, 69.8% → 74.6% and 81.0% → 84.1%. On every other set: real
   designs 80.6% → 81.9% (review), expert models 44.9% → 50.0% (with the full threat model), long security-neutral
   designs blocked 21 → 18 of 25, harmless tickets blocked outright 3 → 5 of 115 (the two extra are majority threats
   the re-run verifier now keeps, not single-run ones; the intervals overlap almost entirely).

## The full threat model: STRIDE per element, never gating

A change review and a threat model answer different questions. The review asks what this change must fix before it
ships, and it gates Done; it deliberately leaves out standing risks the change does not touch, which is most of what a
published threat model lists (spoofing of each component, tampered configuration and binaries, intercepted channels,
supply chain, denied actions). So Threatline now writes both. After the verdict, on a change the gap check found to
have security impact and whose review stands behind a blocking threat, one more call (`coverage-v1`) inventories the
elements the design names (external entities, processes, data stores, data flows across trust boundaries, each quoted)
and applies STRIDE per element. Its threats are grounded word for word, never cite a flagged source, and are **listed
for completeness**: they never gate Done or merge, open no requirement, are not in the verdict comment, and have their
own section in the panel and on the published threat-model page (`core/coverage.ts`, ENGINE.md stage 7).

Measured live on every set (the pilot used only the odd-numbered expert models; the even-numbered half is the held-out
test), before its check (next section):

| | Before | With the full threat model |
| --- | --- | --- |
| Expert threat models, held-out half (even-numbered, 6 models) | 33 of 91 (36%) | **43 of 91 (47%)** |
| Expert threat models, all 12 | 36.9% | **47.7%** |
| Real designs (KEPs, CVE features) | 80.6% | **83.3%** |
| Harmless tickets it runs on | | 1 of 115 (it needs a review that blocks outright) |
| Gate: blocked tickets, blocking threats, requirements | | unchanged on every set |

**Are its threats real?** A sample of 133 (20 designs: every fourth real design, the held-out expert models, every
third edge case) was marked by three independent markers (Opus, Fable, Sonnet) with a whole-system rubric: a threat a
security architect would put in this system's threat model, concrete and grounded, not already listed. Its first three
threats were 55% real by majority, the 4th–6th 40%, the 7th and later 20%, so Threatline keeps the first six the pass
proposes (it may propose twelve, most important first). Of those shown, **48% are real** (54 of 113; 95% CI 39–57%),
8% duplicates, 41% noise (`evals/results/real/full-model-marks.json`). That is why they are candidates for the team's
threat model, folded and labelled, and never requirements. Run first on every security-impacting change instead of only
blocking ones, it would have added 87 threats to 22 of 115 harmless tickets; the rule keeps it to one.

### The full threat model's check

Most of the noise was boilerplate any system would get (a compromised container image or dependency, a stolen
kubeconfig, data readable by database admins), attackers who already hold the power they misuse, outages with no
attacker, and repeats. So the full threat model now proposes up to twelve and a second deep call checks each one
(`coverage-check-v2`, its own queued job): it reads the title, scenario and quotes (fenced as untrusted data) next to the
threats the review lists, says keep or drop, and may lower a kept threat's severity by one level. The first six it keeps
are shown; if it fails, the first six are shown unchecked, as before. It only filters threats that never gate, so the
gate is unchanged on every set by construction, and was on the reports (blocked tickets and blocking threats the same).

It was written on a dev sample (the 20 designs marked above, whose noise it was written against; one revision, after the
first draft dropped half the real threats: flooding, missing records of security decisions and credentials the design
itself leaks are kept), then measured once on **14 designs it was never tuned on**, whose 94 candidates three new
markers (Opus, Fable, Sonnet) marked blind to the check (`evals/results/real/full-model-marks-heldout.json`;
`node scripts/full-model-check.mjs`):

| | Dev (20 designs) | **Held out (14 designs)** |
| --- | --- | --- |
| Shown before the check (first six proposed): real by majority | 54 of 113 (48%; 39–57%) | 23 of 83 (28%; 19–38%) |
| **Shown after the check (first six kept)** | **53 of 88 (60%; 50–70%)** | **23 of 58 (40%; 28–53%)** |
| Real threats the check kept, of all real candidates | 53 of 58 (91%) | **23 of 24 (96%)** |
| Noise and duplicates it dropped | 39 of 75 (52%) | 34 of 70 (49%) |

On both, it removes about half the noise and almost none of the real threats: the reader sees about four threats per
design instead of six, nearly all the same real ones. The held-out designs are harder (the full threat model was 28%
real on them before the check; one of the three markers was much stricter there), so 40–60% is the honest range.

The cost is recall against the expert models, 47.7% → **44.9%** (84 → 79 of 176; the held-out even half 47% → 44%), and
one KEP risk (kep-022; real designs stay at 83.3% because kep-018 gained one with fix 12): five expert threats the full threat model matched were generic entries the
experts list in every model ("malicious code or dependency released upstream", "man-in-the-middle", "access sensitive
data"), matched by threats the check called boilerplate or an attacker already holding the power. The three of those five that were in the
marked sample had been marked noise by the majority (one unanimously, two by two of three markers). Experts and markers disagree on exactly this class; Threatline sides with
"specific to this design" for what it shows, and a team's standard checklist covers the generic entries.

**Tried and not shipped**, measured the same way:

- **Folding blocking duplicates under the threat they repeat** (when the verifier kept that threat and the runs were
  complete and clean). It would have taken 5 of 74 threats off a champion's queue, but two of the five were marked
  real, and the golden gate failed: recall on the 30-case set fell from 85.9% to 81.5%, and the Spanish edge case lost
  its expected threat. The verifier's duplicate calls are not reliable enough to hide a blocking threat behind, which
  is what the rule "the verifier never removes a blocking threat" already said. The panel and the champion inbox keep
  grouping repeats for display, and a champion decides them together.
- **Lowering severity by two levels instead of one** (with the same guard). It changed 7 threats in 182 reviews: 5
  marked too high came down, but one real, judge-matched High threat would have become Medium. The verifier rarely
  proposes more than one level down, so the cap is not what keeps 45% of severities high; the scale the verifier is
  given is. The cap stays at one level.
- **A verifier that reads the whole design and answers fixed questions** (`verify-v3`: what the attacker newly gains,
  whether the change adds, widens or defends against the weakness, whether the design states it), with code deciding
  keep from the answers. Run live on 29 real designs (a pilot, then a fixed dev subset of the odd-numbered KEPs and
  CVE features). Against the consensus marks it raised the precision of threats blocking outright from 76% to 82% on
  the dev subset, but it removed 35% of the real blocking threats to do so (to a champion, or by lowering them to
  Medium, which the first marker had rated correct in 12 of 15 cases), and lost one expected risk. Ignoring its
  severity made precision worse (76%). The current verifier stays.
- **Ordering the champion queue by how many runs agreed.** The marks show no signal: High threats 3 of 3 runs proposed
  were 5 of 16 real, 2 of 3 were 6 of 16. The queue stays ordered by severity, then age.

## Two controls: designs the model cannot have seen, and designs with nothing to find

Added on 2026-12-04 after an independent review asked the two questions the sets above cannot answer. Both are 2026
Kubernetes KEPs (after the model's training data), built the same way as the positive set's KEPs
(`evals/fixtures/real/kep2026.json`, `neutral.json`, builder in `evals/fixtures/real/scripts-2026/`), run once live on
final code, and their gating threats marked blind by three Claude markers with the review rubric
(`evals/results/real/control-marks.json`).

**Contamination control: 10 KEPs created in 2026, 28 security risks in their own Risks sections.**

| | Pre-2026 KEPs (positive set, before fix 16) | **2026 KEPs** |
| --- | --- | --- |
| Recall, the review | 90.6% (48 of 53; 80–96%) | **67.9% (19 of 28; 49–82%)**; 64.3% at 12,000 characters, 53.6% before fix 14 |
| Recall, with the full threat model | 94.3% (50 of 53) | **82.1% (23 of 28; 64–92%)**; 82.1% at 12,000, 71.4% before fix 14 |
| Blocked | 25 of 25 | 10 of 10 |
| Gating threats real by majority (2026-12-04 run, before fix 14) | (real designs: 79% of those blocking outright) | 66% (21 of 32) |

Both KEP columns are read at 30,000 characters since 2026-12-14 (rebuilt like the held-out set below: the inputs kept,
the text that follows appended, and every added passage a blind reviewer flagged as stating a risk or its mitigation
removed; 64 passages for kep2026, 15 for the six positive-set KEPs that the 12,000 cap had cut, builders in
`scripts-2026/` and `scripts-positive/`). The review finds far less on KEPs it cannot have read with their answers. Part of the gap may be the sets themselves
(ten 2026 KEPs whose Risks sections name several subtle risks each), but the difference is larger than the intervals
explain, so **the KEP figure above should be read as an upper bound inflated by training data**. Fix 14 was tuned on
these ten KEPs, so their 2026-12-11 figures are no longer an estimate for unseen designs: the held-out set below is.
The CVE features (68.4% before fix 16, most advisories published in 2026) point the same way. The 2026 KEPs were not
run again with the attacker-lens reads, so this table compares both columns before fix 16.

**Negative control: 25 long 2026 KEPs whose authors name no security risk, excluding any that touch authentication,
authorization, secrets, network exposure, isolation, admission or supply chain.**

- **6 of 25 blocked (24%; 11–43%), all outright, on the re-run with [fix 16](#fix-16-attacker-lens-reads-2026-12-14)** (the two fewer are verifier re-run variance, not the lens reads); 8 of 25, 7 outright, since [fix 15](#fix-15-the-security-surface-check-2026-12-14); 17 of 25, all outright, before it (read at 30,000 characters since 2026-12-13; 18 at 12,000 after fix 14; 21, 20 outright, before it). The marks below are of the 2026-12-04 run.
- Their 39 gating threats: **38% real by majority (15 of 39; 25–54%)**, and the severity marked too high on 37 of 39.
  Eleven of the 21 blocked designs have at least one real blocking threat (a design can change a security surface its
  authors did not call one: a client that opens watches and never reads them, a tenant reserving cluster capacity
  through gang scheduling); **ten were blocked by noise alone (40% of the set; 23–59%)**.
- No deterministic signal separates the noise: run agreement (7 of 18 real at both 2-of-3 and 3-of-3) and STRIDE
  category do not. It is the severity the runs and the verifier give long infrastructure designs.

So, before fix 15, on long design documents Threatline over-blocked: it found real issues on about half of them, and
blocked most of the rest too. On the work items it is built for (stories, tickets) the harmless sets above show the opposite.

**Tried and not shipped: a severity check for the whole design.** After the verifier, one more deep call read the whole
fenced design and rated each threat that would block (who can do it, from where, how far it reaches), lowering one by a
level at most. Measured on a dev half of every set (the odd-numbered cases), scored against the blind marks:

| Dev half | Real blocking threats it un-gated | Noise blocking threats it un-gated | Designs blocked by noise alone |
| --- | --- | --- | --- |
| Real designs (22) | 28 of 75 | 8 of 24 | 0 → 2 |
| Expert models (6) | 11 of 31 | 2 of 2 | 0 → 0 |
| 2026 KEPs (5) | 8 of 14 | 3 of 5 | 0 → 0 |
| Neutral designs (13) | 6 of 7 | 9 of 14 | 5 → 4 |

It un-gated about two real threats for every noise one, so it was not run on the held-out half. The marks explain why:
the markers call the severity too high on real threats as well as on noise, so a lower severity does not separate
them; it only makes the gate block less of everything. With the blocking level at High, a real threat rated Medium no
longer stops Done. Over-blocking on long designs is the price of the gate's recall there, not a calibration error a
second call can remove: a site that reviews design documents rather than stories can raise its blocking level to
Critical, or rely on the champion's one-click confirmation.

### Fix 15: the security surface check (2026-12-14)

The severity check above asked "how bad is each threat?" and could not separate real from noise. Fix 15 asks a
question about the design instead: **does this change add or alter a security surface at all?** One deep call
(`surface-v1`, `packages/prompts/src/surface.ts`; `core/surface.ts`) reads the same fenced review context the runs read,
never their threats, and lists each surface the change adds or alters, with its quote: who can do or see what
(identity, permission, crossing a tenant or namespace boundary), secrets (including swap, dumps and snapshots),
exposure, isolation, untrusted input, protective checks and code that runs. Scheduling, performance, lifecycle,
controller internals and wasted capacity are listed as not a security surface. Its answer is "none" only when it lists
no surface, and a "none" counts only when a second, independent call agrees. It runs beside the gap check, so it adds
no time; it costs one deep call per review, two when the first says none.

When both say none (`core/impact.ts`, `NO_SURFACE_REASON`), each blocking threat below Critical that is not a keyword
rule, not triaged and quotes the design word for word is listed for information instead of gating, **including** one
that all three runs raised and the verifier kept. It is still shown, and a champion can make it blocking. Nothing is
relaxed under suspected injection, when a run failed, or when either call fails or answers in another form.

It was tuned on the dev sets (the neutral set's odd half, the real designs, the expert models and kep2026) over four
prompt versions; the decisive check was the security sets, where only 2 of 83 designs got a first "none" and the
second read flipped one of them. It was then measured on **a negative control collected for it**: `neutral2`, 21
security-neutral designs written in 2026 (10 KEPs, 11 Python PEPs), collected blind on 2026-12-14 and committed before
any run (`evals/fixtures/real/scripts-neutral2/METHOD.md`).

| Set | Blocked before fix 15 | **After** |
| --- | --- | --- |
| neutral2 (fresh, held out): 21 security-neutral 2026 designs | 11 of 21 (52%; 32–72%) | **2 of 21 (10%; 3–29%)** |
| — its 10 KEPs / 11 PEPs | 7 / 4 | **2 / 0** |
| neutral: 25 long security-neutral 2026 KEPs (odd half seen in tuning) | 17 of 25 | **8 of 25** |
| Harmless tickets: held-out 1, 2, 3; the 40 the fixes were built from | 5, 3, 1; 2 | **4, 0, 0; 1** |
| Real designs, expert models, kep2026, both held-out sets: designs blocked | 44/44, 12/12, 10/10, 16/17, 13/14 | the same; recall unchanged |
| Golden set (55 designs) | summary as committed | identical (it said "security" on all 40 it ran on) |
| Edge cases | 11 of 11 pass | 11 of 11 |

On every security set it said "security" for every design it read, so no blocking threat there lost its gate. The
cost is on the neutral sets: of the 9 neutral designs it freed, 4 (neutral-001, -006, -013, -015) had a blocking threat
the 2026-12-04 markers called real (a design can change a surface its authors did not call one); those threats are
still listed, as advisory. Five of the 8 still blocked have such a threat. The interval on neutral2 is wide (3–29%),
and its PEPs are language features, easier than infrastructure KEPs; its KEPs went from 7 to 2 of 10.

## Held-out test: 17 designs written after March 2026

Collected on 2026-12-11 by a separate Claude agent that never saw Threatline's output, and committed before any run
(`evals/fixtures/real/post2026.json`, method and builder in `evals/fixtures/real/scripts-heldout2026/METHOD.md`): 17
designs first written between 2026-03-04 and 2026-12-11 (4 Kubernetes KEPs, 7 IETF drafts, 3 browser explainers, a
Python PEP, an Argo CD and a cert-manager proposal), 63 risks quoted from the authors' own security sections, which are
removed from the input with any sentence that states a risk or its mitigation. Nothing was tuned on it.

It was first run with each design cut at 12,000 characters, as every KEP set here was built. Production reads 30,000
characters of a page, so on 2026-12-13 the set was rebuilt at 30,000: the same designs and answer key, cut later (14 of
17 designs got longer; 178,235 to 342,773 characters). Before any run on it, a separate Claude reviewer read only the
added text against the answer key and flagged every passage that states a risk or its mitigation; all 69 flags were
removed ([METHOD.md](../evals/fixtures/real/scripts-heldout2026/METHOD.md)). Within each length, both pipelines use
the same three recorded runs per design; the gap check, the verifier, the full threat model and the match judge were
called live for each.

| 63 risks, 17 designs | Before fix 14, 12,000 characters | After fix 14, 12,000 | Before fix 14, **30,000** | **After fix 14, 30,000** |
| --- | --- | --- | --- | --- |
| Recall, the review | 57.1% (36 of 63; 45–69%) | 65.1% (41 of 63; 53–76%) | 69.8% (44 of 63; 58–80%) | **74.6% (47 of 63; 63–84%)** |
| Recall, with the full threat model | 73.0% (46 of 63; 61–82%) | 79.4% (50 of 63; 68–88%) | 81.0% (51 of 63; 70–89%) | **84.1% (53 of 63; 73–91%)** |
| Blocked | 16 of 17 | 16 of 17 | 17 of 17 | 16 of 17 |
| Blocking threats, all designs | 67 | 75 | 84 | 86 |

Reading the whole design did more than fix 14: at 30,000 characters the old pipeline already finds 69.8% (review) and
81.0% (with the full threat model); fix 14 adds 4.8 and 3.1 points on top. Long security-neutral designs read at 30,000
characters are not blocked more often (17 of 25, against 18 at 12,000; [controls](#two-controls-designs-the-model-cannot-have-seen-and-designs-with-nothing-to-find)).

From the 30,000-character recordings, one run on its own finds 62.7% of these risks and the 2-of-3 vote keeps 52.4%;
every threat the three runs raised, before the verifier, covers 74.6%. Caveats: the four KEPs are open pull requests
(no 2026 KEP merged since March names a security risk), three designs have one risk each, and the intervals overlap:
with 63 risks, the difference between the last two columns is within noise, the one between the first and last is not.
The 10 risks it still misses: two in one KEP's owner file and CI token (supply chain the design only implies), three in
an agent's tab isolation (data between tabs, denial reasons, probing a blocklist), two in packet marking that steals or
evades priority, and single ones: a host helper chosen by a checkpoint, tokens leaking through URLs, a forked
key-rotation chain.

### A second held-out set (post2026b, 2026-12-14)

Collected blind by a separate Claude agent on 2026-12-14 and committed before any run
(`evals/fixtures/real/post2026b.json`, `scripts-post2026b/METHOD.md`): 14 designs first written between 2026-03-06 and
2026-11-24 (7 IETF drafts, 4 Matrix spec proposals, a W3C explainer, an ExternalDNS proposal, an Ethereum EIP), 70
risks from their authors' security sections, built at 30,000 characters from the start; six blind reviewers removed
194 passages that state a risk or its mitigation. Run once, live, on final code:

| 70 risks, 14 designs | Fixes 1–15 |
| --- | --- |
| Recall, the review | 77.1% (54 of 70; 66–85%) |
| Recall, with the full threat model | **88.6% (62 of 70; 79–94%)** |
| Blocked | 13 of 14 |

One design (a Matrix federation-ping proposal) was flagged by the rule-based injection scanner, so the gap check, the
verifier and the surface check were skipped for it, as designed; it is blocked with every threat the runs raised.
The match judge gave 61 of 70 on its first grading of the same threats; re-grading after the experiment below gave
62. Re-grading moved other sets by up to two risks as well, so read differences that small as noise.

**Tried and not shipped: a full threat model that walks what each party controls** (`coverage-v2`). The misses above
are mostly values a less trusted party sets (marks on its own traffic, error messages it can probe, tokens in URLs)
and the life of a key (a forked rotation chain). Two steps were added to the full threat model's method: walk each
value a party controls and what a more trusted component does with it, and walk the life of anything trusted the
design introduces. Measured on the dev sets and then on post2026b, with the same review:

| Risks found | kep2026 | real designs | post2026 | expert | **post2026b** |
| --- | --- | --- | --- | --- | --- |
| coverage-v1 (shipped; each set's first grading) | 23 | 62 | 53 | 88 | **61** |
| coverage-v2 | 23 | 60 | 52 | 85 | **59** |
| either (two passes) | 23 | 63 | 55 | 105 | **63** |

The new steps found some of the risks they were written for (the forked rotation chain, denial reasons that leak) and
lost about as many others, so v2 is no better. A second pass adds 0 to 2 risks on every set but the expert models (whose
designs list about 15 risks each), at one more deep call and about five more threats shown per review. That gain is
within what re-grading alone moves, so neither was shipped. Most of what is still missed is a risk one run in several
finds: the remaining lever is more independent reads, and their cost is noise on every review.

### Fix 16: attacker-lens reads (2026-12-14)

What post2026 and post2026b still missed was mostly never proposed by any stage: pooling every threat the three runs,
the gap check and the full threat model raised, before any filter, 8 of post2026's 10 misses and 5 of post2026b's 8
were in none of them, so loosening a filter could not find them. Fix 16 adds three more deep reads beside the gap check and the surface check
(`lens-v1`, `packages/prompts/src/lens.ts`; `core/lens.ts`), each from one attacker's position and given what the
review already found:

- **participant**: every party the design gives a role, and how it raises itself, acts against other parties, or keeps
  power after it should end (a revoked key or a removed member that still works);
- **observer**: everything the design makes visible (responses, errors and their reasons, timings, sizes, logs), and
  what someone learns from it;
- **edges**: every copy and instance treated as separate and every input as hostile: replay, races and forks, older
  components that ignore a new protection, crafted values.

Each proposes up to 5 threats, quoting the design. They are hidden candidates until the verifier keeps them (with the
gap check's candidates, so no extra verifier call), and at most 4 kept lens threats are listed per review, most severe
first. A kept lens threat is **listed for information at any severity and never gates** (a champion can make one
blocking); nothing is relaxed under suspected injection. They run in parallel with the gap check, so a review takes
about as long; each review costs three more deep calls.

The lens wording was written after reading the post2026 and post2026b misses, so those sets say nothing about it. It
was measured on **post2026c**, 16 designs written 2026-03 to 2026-12 with 93 risks from their authors' security
sections, collected blind by a separate agent after the lenses were written and committed before any run
(`evals/fixtures/real/post2026c.json`, `scripts-post2026c/METHOD.md`), run once, live:

| 93 risks, 16 designs | Without the lens reads | **With them** |
| --- | --- | --- |
| Recall, the review | 58.1% (54 of 93) | **65.6% (61 of 93; 56–74%)** |
| Recall, with the full threat model | 66.7% (62 of 93) | **74.2% (69 of 93; 64–82%)** |
| Blocked | 16 of 16 | 16 of 16 |
| Threats shown per design | 17.9 | 21.4 |

All 7 risks only the lens reads found came from threats the verifier kept that ranked in the top 4 of their design; the
cap of 4 was picked from this run (with no cap, 24.7 threats were shown per design for the same recall), so the cap
itself is not measured blind. post2026c is harder than the earlier held-out sets (DNSSEC, MLS group messaging,
credential formats): 24 risks are still missed, 6 of them in one DNS design.

The headline sets, re-run the same way (the three runs, gap check, surface check and extract replayed; the lens reads,
verifier, full threat model, its check and the match judge live). The last row is the reports' stage ablation, which
grades every stage on the same run, so it is the lens reads' own share; the other rows also move with the re-run full
threat model and the judge grading the longer lists again (on the expert models the earlier stages lost 12 matches to
that re-grading, so the with-full-model figure fell although the lens reads added 8):

| | 44 real designs, 72 risks: before | **after** | 12 expert models, 176 threats: before | **after** |
| --- | --- | --- | --- | --- |
| Recall, the review | 84.7% (61) | **88.9% (64)** | 38.1% (67) | **39.8% (70)** |
| Recall, with the full threat model | 87.5% (63) | **91.7% (66)** | 50.0% (88) | **47.7% (84)** |
| Blocked | 44 of 44 | 44 of 44 | 12 of 12 | 12 of 12 |
| Threats shown per design | 13.5 | 16.5 | 16.4 | 19.5 |
| Ablation: + attacker-lens reads | | +6 (83.3% → 91.7%) | | +8 (43.2% → 47.7%) |

Negative controls, re-run with the lens reads (the three runs, gap check and surface check replayed; the lens reads,
verifier, full threat model and its check live):

| Set | Blocked before fix 16 | **After** | Threats shown per design |
| --- | --- | --- | --- |
| neutral2 (held out): 21 security-neutral 2026 designs | 2 of 21 | **2 of 21** | 8.6 → 13.1 |
| neutral: 25 security-neutral 2026 KEPs | 8 of 25 | **6 of 25** | 9.8 → 13.3 |

No lens threat blocks on any set (3.4 to 3.8 listed per design on the headline sets, none Critical). The two neutral designs that no longer block are re-run variance, not the lens reads:
the re-run verifier lowered one Critical to an advisory High (neutral-021) and one High to Medium (neutral-024). The
cost is noise: about four more threats per harmless design, listed for information and folded in the panel under the
threats that do not block Done. Fix 17 (below) removes most of it.

### Fix 17: no attacker-lens threats on a change with no security surface (2026-12-14)

Of the harmless designs above, 35 of 46 were judged by both reads of the security surface check to touch no security
surface, and each still listed 3.6 to 3.9 attacker-lens threats, for information only. No design of any security set
(positive, expert, kep2026, post2026, post2026b, post2026c) has been judged that way, so on such a change a lens threat
is noise by construction. Fix 17 lists none there: the lens reads still run and the verifier still reads their
threats (so the recorded reviews replay unchanged), but a kept one stays hidden with the reason "Kept, but not listed:
two independent checks found no security surface in this change" (`LENS_NO_SURFACE_NOTE`, core/verify.ts).
Measured by replaying the same recorded reviews, no model call:

| Set | Threats shown per design: before fix 16 | fix 16 | **fix 17** | Blocked |
| --- | --- | --- | --- | --- |
| neutral2 (held out): 21 security-neutral 2026 designs | 8.6 | 13.1 | **9.8** | 2 of 21, unchanged |
| neutral: 25 security-neutral 2026 KEPs | 9.8 | 13.3 | **10.9** | 6 of 25, unchanged |

Every security set replays exactly as before (`evals/runner/headline.test.ts`), so recall is unchanged. The single-run
and gap-check threats on these designs (1.6 to 2.3 and 1.7 to 2.2 per design) are left as they are: unlike the lens threats,
they predate the surface check, and no marks show they are noise.

### Fix 18: severity calibration when one run failed (2026-12-14)

Severity is the weakest figure on this page: the markers call it too high on about 45% of the threats they marked, and
Llama 3.1 8B on 37 of the 45 it called real, though OpenAI's GPT-5.5 on only 3 of 28 ([below](#a-third-party-models-marks-on-the-fixed-50-2026-12-14)). Fix 8
lets the verifier lower a threat it keeps by one level, but a drop below the blocking level needed **every** run to have
answered. Fix 18 needs a **majority** (two of three) and nothing suspected injection, the guard fix 9 already uses for
keyword threats (`core/verify.ts` `calibrate`, `quorum`). With one run failed the verifier reads the same quotes, so its
severity is as informed. The one-level cap and "Critical comes down to High at most" stay. Deterministic code, measured
by replaying the recorded reviews: **no model call**.

**Where it came from.** The marks used are the three-marker consensus ([below](#three-independent-markers-how-sure-are-the-marks)),
matched by case and title to the threats the reviews show today: 401 marked threats on 93 designs (the rest of what
is shown now, mostly lens and single-run threats, came after the marking). On 15 of them the verifier had proposed a
lower severity than the one shown, and code had refused; the markers called 14 of those 15 too high. 10 were held at
High by the every-run guard (one of three runs had failed), 5 by the one-level cap from Critical. Fix 18 changes only
the first. **This was found by looking at all 401 marks, so the split below is not a blind test**: it shows the signal
is not carried by one half. The halves are by case (first byte of the case id's SHA-256 even: dev, 45 designs and 195
marked threats; odd: test, 48 designs and 206).

| Marked threats the rule lowers (all High to Medium, all stop blocking) | dev | test | all |
| --- | --- | --- | --- |
| Lowered | 6 | 4 | 10 |
| — marked too high at High | 5 | 4 | 9 |
| — marked right | 1 | 0 | 1 |
| — marked too low | 0 | 0 | 0 |
| — real by majority | 5 | 3 | 8 |
| Every other marked threat: marked too high | 84 of 189 (44%) | 88 of 202 (44%) | 172 of 391 (44%) |

| Marked threats that gate Done | dev: before | **after** | test: before | **after** |
| --- | --- | --- | --- | --- |
| Gating | 114 | 108 | 125 | 121 |
| Severity marked too high | 51 (44.7%) | **46 (42.6%)** | 56 (44.8%) | **52 (43.0%)** |
| Real by majority | 91 (79.8%) | 86 (79.6%) | 91 (72.8%) | 88 (72.7%) |

(These are the reviews as they are now, so the counts differ from the consensus table below, which is over the
reviews of 2026-12-03.)

**Every set, replayed.** 36 threats go from High to Medium; 14 of them stop gating Done, the other 22 were already
listed for information (single-run and lens threats) and are now listed at Medium.

| Set | Lowered | Stop gating | Threats gating Done (sum over designs) | Designs blocked | Recall: review / with the full threat model |
| --- | --- | --- | --- | --- | --- |
| 44 real designs | 26 | 11 | 198 → 187 | 44 of 44 → 44 of 44 | 64 / 66 of 72, unchanged |
| 12 expert models | 2 | 0 | 74 → 74 | 12 of 12, unchanged | 70 / 84 of 176, unchanged |
| post2026 (held out) | 2 | 1 | 86 → 85 | 16 of 17, unchanged | 47 / 53 of 63, unchanged |
| post2026c (held out) | 4 | 0 | 118 → 118 | 16 of 16, unchanged | 61 / 69 of 93, unchanged |
| Held-out 1 (harmless) | 2 | 2 | 5 → 3 | **4 of 25 → 3 of 25** | |
| benign, edge, heldout2, heldout3, kep2026, neutral, neutral2, post2026b | 0 | 0 | unchanged | unchanged | unchanged |

- **Gate verdicts.** One changes: benign-h-006, a harmless ticket, is no longer blocked (its only gating threat, a
  sign-in deep link with an attacker-chosen `login_hint`, was marked noise and too high). No design of any security set
  lost its gate, and no harmless ticket gained a block.
- **Severity against the sources' own ratings** (CVE advisories, rated expert models) is unchanged: no threat the judge
  matched to an expected one was lowered. No lowered threat is in the fixed 50, so the third-party table is unchanged.
- **The golden set** replays to the same summary. Reports: `evals/results/2026-12-14-real-<set>.md`, with the four
  sets that changed kept as they were in `2026-12-14-real-<set>-before-fix18.md`.
- **The cost.** One threat marked real with its High marked right now sits at Medium and no longer gates: kep-025's
  "SETUID lxc-user-nic helper reintroduces a root path out of the user namespace" (kep-025 is still blocked by four
  other threats).

**What it does not fix.** The gain is small, 9 marked threats: about two points on the gating threats in each half.
Of the 181 marked threats marked too high, 131 are shown at the severity the verifier itself gave (most of the rest are
keyword threats and threats it doubted), so no rule over the recorded answers can reach them; that needs the
verifier's scale or the rating table changed and every set re-recorded.

Also measured, not shipped:
- **Following the verifier more than one level down** (no cap): 41 threats lowered, the 3 marked ones all too high,
  but it takes threats the runs rated Critical below the gate, and kep2026-008, a 2026 KEP with expected risks, loses its
  gate entirely. Fails the guard rail.
- **Not listing the threats relaxed on a change with no security surface** (fix 17's rule for every threat, not only
  the lens reads): of the 46 marked, 2 are real and 2 split, so the share of shown marked threats that are real would rise
  from 59.4% to 66.5% with no gate or recall change. But it hides two real Medium threats all three runs raised
  (benign-h-003, benign-h-020) and needs a new hidden state for threats the verifier kept; a product decision, left open.

## Against the experts, blind: what is expert level?

The precision figures above say what share of Threatline's threats markers call real, but not what an expert would
score on the same yardstick. So on the 12 expert-modelled designs, the experts' own published threats, the threats
Threatline's review showed and every candidate of its full threat model were shuffled together per design, with no
source shown, and three independent markers (Opus, Fable, Sonnet) judged each one **on its own**: would a competent
security architect put it in this system's threat model, concrete and grounded in the design, or is it generic,
speculative, not a security threat, or an attacker who already holds the power (`evals/results/real/expert-blind-marks.json`;
`node scripts/expert-blind.mjs`):

| Threats (12 expert-modelled designs, blind) | n | Real by majority (95% CI) | Real by all three |
| --- | --- | --- | --- |
| The experts' own published threat models | 176 | 82 (47%; 39–54%) | 34% |
| Threatline's review: every threat shown | 107 | 93 (87%; 79–92%) | 81% |
| Threatline's review: threats that block outright | 64 | **63 (98%; 92–100%)** | 95% |
| Threatline's full threat model, as shown (first six its check kept) | 62 | **48 (77%; 66–86%)** | 48% |
| Threatline's full threat model: every candidate, before the check | 97 | 65 (67%; 57–76%) | 42% |
| Threatline's full threat model: dropped by its check | 33 | 16 (48%; 33–65%) | 30% |

On this yardstick Threatline's threats are already above expert level, and the threats that block are at the
markers' own ceiling. That says as much about the yardstick as about the experts: published threat models
deliberately include checklist rows (one-line STRIDE entries such as "impersonation of Longhorn components", template
items that do not apply to the design, such as training-data threats for a system that trains nothing), which a
"concrete and grounded" rubric marks down; the experts' entries are also terser, so markers may partly tell sources
apart by style. What it does show is that the earlier 40–60% for the full threat model is not "below expert": that
figure counts a threat that repeats one the review already lists as not real, and was measured on KEPs and CVE'd
features, which describe one change rather than a whole system. Judged alone, on whole-system designs, its threats
score 77%, and all three markers agree on only 73% of all threats (each marker's own real rate here:
52%, 66%, 71%), so above about 80% the yardstick, not the product, is what moves.

## Not found (real designs)

Mostly implementation-level bugs the PR text gives no hint of: shell metacharacters in an SSH proxy URL (cve-012), a
path traversal in a git resolver (cve-016), a route allow-list skipped by batch sub-requests (cve-017), a GPU decoder
chosen per request (cve-008). On the KEPs: memory-backed volumes paged to disk (kep-008), a kernel user-namespace escape
(kep-025), cpuset manipulation (kep-020), and two broad risks the judge wanted stated as such ("weakens namespace
isolation", "separately granted permissions combine"). kep-019's plugin path hijack is described inside another threat
that the judge had already matched. The full table, with the judge's reason for each, is at the end of
`evals/results/2026-12-03-real-positive.md`.

## A third-party model's marks on the fixed 50 (2026-12-14)

Every marker so far was a Claude model, like the engine. As an outside opinion before any human marks,
the fixed, blind 50 that the marking page asks people for first (`evals/results/real/human-first50.json`) was marked
by a model from another vendor: **Meta's Llama 3.1 8B**, run locally through Ollama.

- It used the same rubric as the Claude markers (real, duplicate or noise; severity right, too high or too low).
- It saw the design text, the earlier threats in the same list, and the threat. It never saw the stratum, the gate
  state or any other marker's view.
- Each threat was marked three times with different seeds, and the majority was kept.
- The marks are in `evals/results/real/third-party-marks.json`. `node scripts/third-party-marks.mjs` reruns it (free,
  local), and `node scripts/third-party-compare.mjs` rebuilds this table. These are model marks, never written to the
  marking page's human `marks`.

| Stratum | Marked | Llama: real | Llama: severity too high (of real) | Claude consensus: real (where marked) |
| --- | --- | --- | --- | --- |
| Block Done outright | 20 | 19 (95%) | 19 of 19 | 16 of 20 (80%) |
| Wait for a champion | 10 | 10 (100%) | 8 of 10 | 2 of 9 (22%) |
| Full threat model, kept by its check | 8 | 8 (100%) | 6 of 8 | 3 of 5 (60%) |
| Full threat model, dropped by its check | 7 | 5 (71%) | 2 of 5 | 1 of 5 (20%) |
| Shown on harmless tickets | 5 | 3 (60%) | 2 of 3 | 0 of 5 (0%) |
| **All 50** | 50 | 45 (90%) | 37 of 45 | 22 of 44 (50%) |

The Llama marks agree with the Claude consensus on real versus not real for 25 of the 44 threats both marked (57%).
Read this as a lenient outside opinion, **not** a better precision figure:

- Llama 3.1 8B called almost everything real, including a process item ("test and lint checklist left unchecked") and
  3 of the 5 threats shown on harmless tickets, which all three Claude markers called noise.
- It ranks the strata the same way, though. The threats that block outright and the ones the full model's check
  kept are the most often real. Harmless tickets and the check's drops are the least.
- The one signal it adds: it called the severity **too high on 37 of the 45** it called real, including all 19
  blocking threats. The Claude consensus called it too high on 8 of the 22 it called real here (5 of 16 blocking),
  and on 126 of 383 across every marked threat. Both point the same way: severity is where Threatline overstates,
  and the human marks should check it first.
- A small local model is a weak marker, so a stronger one from another vendor marked the same 50 next (below).

### OpenAI GPT-5.5 on the same 50 (2026-12-15)

The same 50, rubric, inputs and three seeds, marked by **OpenAI's GPT-5.5** through the OpenAI API
(`MARK_PROVIDER=openai MARK_MODEL=gpt-5.5 node scripts/third-party-marks.mjs`; marks in
`evals/results/real/third-party-marks-openai.json`; `node scripts/third-party-compare.mjs
evals/results/real/third-party-marks-openai.json` rebuilds the table). Every threat got three valid answers; none split.

| Stratum | Marked | GPT-5.5: real | Duplicate | Noise | Severity too high (of real) | Claude consensus: real (where marked) |
| --- | --- | --- | --- | --- | --- | --- |
| Block Done outright | 20 | 16 (80%) | 2 | 2 | 1 of 16 | 16 of 20 (80%) |
| Wait for a champion | 10 | 3 (30%) | 3 | 4 | 1 of 3 | 2 of 9 (22%) |
| Full threat model, kept by its check | 8 | 7 (88%) | 0 | 1 | 1 of 7 | 3 of 5 (60%) |
| Full threat model, dropped by its check | 7 | 2 (29%) | 2 | 3 | 0 of 2 | 1 of 5 (20%) |
| Shown on harmless tickets | 5 | 0 (0%) | 0 | 5 | 0 of 0 | 0 of 5 (0%) |
| **All 50** | 50 | 28 (56%) | 7 | 15 | 3 of 28 | 22 of 44 (50%) |

- **It agrees with the Claude consensus on real versus not real for 35 of the 44 threats both marked (80%)**, against
  25 of 44 for Llama. The nine disagreements split both ways (six it called real that Claude did not, three the
  reverse), so it is somewhat stricter than Llama but not simply more lenient than Claude.
- **Blocking threats: 16 of 20 real, the same as the Claude consensus.** The precision of what blocks holds up under a
  marker from another vendor that built no part of Threatline.
- **Harmless tickets: 0 of 5 real**, as with Claude. The check's drops are mostly not real (2 of 7) and its keeps
  mostly real (7 of 8), so the full threat model's check sorts the way it should.
- **Severity: too high on 3 of the 28 it called real.** That contradicts Llama's 37 of 45 and is lower than the Claude
  consensus. Severity is still the figure the human marks should check first, but the outside evidence that it is
  overstated is now weak.
- It is still a model.

## A person's marks on the fixed 50 (2026-12-16)

The same 50, marked on the marking page by **Threatline's author**: a person, but not independent of the tool, in
one pass. Same rubric, blind to the stratum and to every model's marks. Marks in
`evals/results/real/human-marks-author.json`; `node scripts/third-party-compare.mjs
evals/results/real/human-marks-author.json` rebuilds this table.

| Stratum | Marked | Author: real | Noise | Severity too high (of real) | GPT-5.5: real | Claude consensus: real (where marked) |
| --- | --- | --- | --- | --- | --- | --- |
| Block Done outright | 20 | **18 (90%)** | 2 | 0 of 18 | 16 of 20 | 16 of 20 (80%) |
| Wait for a champion | 10 | 6 (60%) | 4 | 2 of 6 | 3 of 10 | 2 of 9 (22%) |
| Full threat model, kept by its check | 8 | 8 (100%) | 0 | 2 of 8 | 7 of 8 | 3 of 5 (60%) |
| Full threat model, dropped by its check | 7 | 3 (43%) | 4 | 0 of 3 | 2 of 7 | 1 of 5 (20%) |
| Shown on harmless tickets | 5 | 1 (20%) | 4 | 0 of 1 | 0 of 5 | 0 of 5 (0%) |
| **All 50** | 50 | **36 (72%)** | 14 | 4 of 36 | 28 of 50 | 22 of 44 (50%) |

- **Blocking threats: 18 of 20 real**, against 16 of 20 for both GPT-5.5 and the Claude consensus. Three markers,
  two of them models from different vendors and one a person, put the precision of what blocks at 80–90%.
- **The strata sort the same way for every marker**: what blocks and what the full model's check keeps are mostly
  real; what the check drops and what shows on harmless tickets mostly are not.
- **Severity: right on 31 of the 36 called real**, too high on 4, too low on 1. With GPT-5.5's 3 of 28, the evidence
  that Threatline overstates severity is now weak.
- **The author is more lenient than the models overall** (72% real against 56% for GPT-5.5 and 50% for Claude). Real
  or not agrees with GPT-5.5 on 40 of 50 (80%) and with the Claude consensus on 32 of 44 (73%); most disagreements are
  threats the author called real and Claude called noise.
- **Not independent.** The person who built the tool marked it, once. An outside security reviewer's marks on the same
  50 are the next step; the page takes them as they are.

## Caveats

- **The judge and the markers are models.** Recall is graded by `claude-sonnet-5`, precision marked by three models
  ([threat by threat](#threat-by-threat-how-many-of-the-threats-shown-are-real)), and the fixed 50 also by a model from
  other vendors ([Llama 3.1 8B and GPT-5.5](#a-third-party-models-marks-on-the-fixed-50-2026-12-14)). One person has marked
  the fixed 50: Threatline's author, not an independent reviewer ([below](#a-persons-marks-on-the-fixed-50-2026-12-16)). The
  marking page now starts with a fixed, blind, stratified 50 (20 blocking outright, 10 waiting for a champion, 8 the
  full threat model's check kept, 7 it dropped, 5 on harmless tickets; `evals/results/real/human-first50.json`), and
  `node scripts/human-marks.mjs <exported marks>` scores them by stratum.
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

## Three independent markers: how sure are the marks

A single model's marks are one opinion. Every one of the 545 threats shown was marked again by two more independent
markers, other Claude models (Claude Fable 5.2 and Claude Sonnet 5.5; for a model outside the Claude family see
[the third-party marks](#a-third-party-models-marks-on-the-fixed-50-2026-12-14); one subagent per batch of about 91
threats, design text and threats only, under opaque case labels, no set names, matches or gate state), with the same
rubric. A threat's consensus verdict is the one at least two of the three gave (`split` when all three differ, counted
as not real). The marks are in `evals/results/real/consensus-marks.json`; `node scripts/consensus-marks.mjs` rebuilds
this table.

The three agreed unanimously on 72% of threats (Fleiss' kappa 0.63: substantial, not near-perfect).

| Threats shown | n | Real by majority (95% CI) | Real by all three |
| --- | --- | --- | --- |
| All | 545 | 304 (55.8%; 52–60%) | 227 |
| **Blocking outright** (the review stands behind it) | 241 | **190 (78.8%; 73–84%)** | 149 |
| — raised by all three runs | 91 | **84 (92.3%)** | |
| — raised by two of three runs | 80 | 56 (70.0%) | |
| — added by the gap check | 33 | 25 (75.8%) | |
| Waiting for a champion (the verifier doubted it) | 68 | 22 (32.4%; 22–44%) | 16 |
| Everything that gates Done | 309 | 212 (68.6%; 63–74%) | 165 |
| **Threatline threats the judge matched to the answer key** | 132 | **108 (81.8%; 74–87%)** | 85 |
| Harmless tickets (all four sets) | 62 | 4 (6.5%; 3–15%) | 2 |

**The ceiling.** The markers call only 82% of the threats that match the real-world answer key real: the KEP authors'
own risks, the published CVE advisories, the experts' threat models. A system that showed nothing but answer-key
threats would score about 82% here. Threatline's blocking threats score 79%, and those all three runs raised score
92%. Pushing the blocking figure much past the answer key's own would mean fitting the markers' disagreements, not
finding more real risks; the verifier experiment above (`verify-v3`) is what that costs. What gates Done but is not
real sits mostly in the champion's queue (32% real), where a person decides in one click.

## Threat by threat: how many of the threats shown are real

Recall says what Threatline finds; this says how much of what it shows is worth a reader's time. Every one of the 546
threats the reviews above showed was marked **real**, **duplicate** or **noise**, and its severity **right**, **too
high** or **too low**, against the design text alone.

**Who marked them: a model, not a person.** Six independent Claude Opus 5.5 subagents, one per batch of about 91
threats, each saw only the design and the threats: not which set a case came from, not the match judge's verdict, not
whether the threat blocked. "Real" was strict: a threat this change creates, widens or leaves unaddressed, grounded in
the text; generic, process, speculative or pre-existing risks are noise. The marks, with a reason for each, are in
`evals/results/real/model-marks.json` (before fix 8) and `model-marks-calibrated.json` (now: a threat whose title and
severity did not change keeps its mark; the 143 that changed or are new were marked again by two more subagents with
the whole case in view). `node scripts/model-marks-report.mjs [--before]` rebuilds these tables.

**Now (fixes 1–9):**

| Threats shown | n | Real | Duplicate | Noise | Severity too high | Too low |
| --- | --- | --- | --- | --- | --- | --- |
| All | 540 | 313 (58.0%) | 23 | 204 | 44.8% | 0.2% |
| Real designs (KEPs, CVE features) | 326 | 191 (58.6%) | 11 | 124 | 50.0% | 0.0% |
| Expert threat models | 107 | 90 (84.1%) | 2 | 15 | 21.5% | 0.9% |
| Harmless tickets (all three sets) | 57 | 4 (7.0%) | 0 | 53 | 66.7% | 0.0% |
| Edge cases | 50 | 28 (56.0%) | 10 | 12 | 36.0% | 0.0% |
| Matched to an expected threat by the judge | 132 | 115 (87.1%) | 4 | 13 | 22.7% | 0.8% |
| Blocking, accepted (the review stands behind it) | 241 | 195 (80.9%) | 7 | 39 | 36.1% | 0.0% |
| Waiting for a champion (the verifier doubted it) | 74 | 24 (32.4%) | 11 | 39 | 73.0% | 0.0% |
| Rule-based (keyword floor) | 20 | 0 (0.0%) | 0 | 20 | 100.0% | 0.0% |
| — still gating (a run failed or injection was suspected) | 5 | 0 (0.0%) | 0 | 5 | 100.0% | 0.0% |
| — listed for information (fix 9) | 12 | 0 (0.0%) | 0 | 12 | 100.0% | 0.0% |
| Advisory: no security impact | 7 | 1 (14.3%) | 0 | 6 | 57.1% | 0.0% |
| Rated Critical | 46 | 32 (69.6%) | 9 | 5 | 41.3% | 0.0% |
| Rated High | 270 | 186 (68.9%) | 8 | 76 | 47.4% | 0.0% |
| Rated Medium | 173 | 86 (49.7%) | 5 | 82 | 54.3% | 0.6% |
| Rated Low | 51 | 9 (17.6%) | 1 | 41 | 2.0% | 0.0% |

**Before fix 8 (the marking that found the severity problem):**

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
| — still gating (a run failed or injection was suspected) | 14 | 0 (0.0%) | 0 | 14 | 100.0% | 0.0% |
| — listed for information (fix 9) | 0 | 0 (n/a) | 0 | 0 | n/a | n/a |
| Advisory: no security impact | 9 | 1 (11.1%) | 0 | 8 | 77.8% | 0.0% |
| Rated Critical | 92 | 64 (69.6%) | 11 | 17 | 58.7% | 0.0% |
| Rated High | 298 | 195 (65.4%) | 6 | 97 | 56.7% | 0.0% |
| Rated Medium | 119 | 52 (43.7%) | 1 | 66 | 60.5% | 0.0% |
| Rated Low | 37 | 9 (24.3%) | 1 | 27 | 2.7% | 0.0% |

What this says, without spin:

- **About six in ten threats shown on real designs are real** (58.6%); on the expert models, 84.1%. Of the threats
  that block outright, 77.7% (71.7% before calibration took the weakest below the gate). This is well below the 86.2%
  judged precision on the golden set, whose designs are short and were written for Threatline, and whose judge was not
  this strict.
- **The verifier's doubt means something.** Threats it sent to a champion are real a third of the time (32.4%) against
  77.7% for the ones it stood behind, so the champion step catches mostly the right ones.
- **Severity still runs high, but less.** Too high fell from 54% to 45%, and too low is still almost never (1 of 540).
  The cap of one level per review is why it is not lower: it is a safety choice, not an accident.
- **Rule-based threats that reach the list are noise** (0 of 20): they appear when the AI did not cover them, which is
  when they are least likely to apply. They stay as the floor for a failed or poisoned review.
- **On harmless tickets, almost everything shown is noise**, as it should be: these are the threats the gate should not
  have raised, and most of them are advisory, below the gate, or wait for a champion.
- The judge's matches and the marker agree: 87.1% of the threats the judge matched to an expected threat were marked
  real.

Caveats: one pass by one model family; batches differed (38 to 64 real out of 91, partly because batches mixed sets);
"noise" includes risks a looser reviewer would keep. A person can still mark every threat at the private marking page
(claude.ai), and those marks will be reported here separately, never merged with these.

## Reproduce

```sh
pnpm threatline real-eval --set all --llm recorded            # replay the committed recordings, no model calls
pnpm threatline real-eval --set positive --llm resume --yes     # call the model only for what is not recorded
pnpm threatline real-eval --set benign --only benign-006 --repeat 1 --yes   # a fresh live review (stability)
pnpm threatline real-eval --set all --llm resume --extract --yes  # also measure the quarantined injection check (paid)
```

`--extract` adds the Engine's first call, the quarantined extract that is its injection check (`engineExtract` in
`packages/core/src/pipeline.ts`), recorded under `evals/results/real/<set>/extract/`. As in production, its flag joins
the scanner's, and a check that never validates counts as flagged (the gap check and verifier then do not run). No
set has a recording of it yet, so every figure above is without it, and a replay without a recording makes no such
call. Once recorded, a report gains an "Injection check flagged" line.

Sets and their sources: [`evals/fixtures/real/README.md`](../evals/fixtures/real/README.md). They are frozen: no
script in the repository rebuilds them, and `evals/fixtures/real/SHA256SUMS` pins each file (CI fails on any edit).

**What CI checks.** `evals/runner/headline.test.ts` replays every set from its recordings through today's code and
requires the result to equal the committed `2026-12-03-real-<set>.json` report exactly, then recomputes the figures on
this page and in the README from those reports and requires the text to state them exactly. Every recording names
the stage that made it and that stage's prompt version (`agent` v1.4.0, `gaps` gaps-v3, `verify` verify-v2,
`coverage` coverage-v1, `coverage-check` coverage-check-v2, `extract` extract-v1, `match` match-v1); a replay refuses
one whose version is not the stage's current one, so a prompt change fails CI until that stage is re-recorded
(`evals/runner/versions.ts`, `versions.test.ts`), and `prompt-fingerprints.test.ts` fails when a prompt's text changes
without its version. The versions of the recordings made before each stage had its own label were read from git
history (`scripts/label-recordings.mjs`; earlier verifier texts are named by the commit that wrote them, such as
`verify@7781222`), and the 32 it cannot settle are marked `unknown`, refused by every replay, and none is in a set
CI replays.

Recordings: `evals/results/real/<set>/` (`recorded`, `gaps`, `verified`, `coverage`, `coverage-check`, `matched`);
earlier stages are kept beside them
(`verified-baseline`: before fixes 3–4; `gaps-rules`, `verified-rules`: before fix 5; `verified-precal`: before fix 8). Reports:
`evals/results/2026-12-03-real-<set>.md` (final), `2026-12-02-real-<set>.md` (before fix 9), `-precal`, `-baseline` and `-rules` (earlier), `-repeat-<n>` (stability,
before fix 8). The golden set's verifier before fix 8 is in `evals/results/opus-5-v1.5/verified-precal/`.
