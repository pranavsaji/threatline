# Threatline real-world eval — post2026 (2026-12-14)

_17 of 17 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/post2026.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 84.1% (53 of 63; 95% CI 73–91%) |
| — by the review alone (without the full threat model) | 74.6% (47 of 63) |
| — post2026 | 84.1% (53 of 63) over 17 cases; blocked 16 |
| High-severity recall (source-rated) | n/a (0 of 0) |
| Severity vs source (found, rated) | 0 higher, 0 same, 0 lower |
| Would block the change | 16 of 17 |
| Threats shown per case | 15.76 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 17 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 39.5 | 62.7% |
| Three runs, 2-of-3 vote | 33 | 52.4% |
| Three runs, every threat kept for the verifier | 47 | 74.6% |
| + gap check | 53 | 84.1% |
| + rule-based floor (what the review showed) | 53 | 84.1% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| post2026-001 | 3/5 | 17 | 7 | — |
| post2026-002 | 3/3 | 15 | 6 | — |
| post2026-003 | 3/4 | 14 | 3 | — |
| post2026-004 | 1/1 | 10 | 2 | — |
| post2026-005 | 2/2 | 17 | 7 | — |
| post2026-006 | 3/6 | 17 | 6 | — |
| post2026-007 | 2/2 | 13 | 3 | — |
| post2026-008 | 4/4 | 18 | 7 | — |
| post2026-009 | 2/2 | 13 | 3 | — |
| post2026-010 | 1/1 | 16 | 4 | — |
| post2026-011 | 6/7 | 19 | 5 | — |
| post2026-012 | 6/6 | 18 | 6 | — |
| post2026-013 | 7/7 | 21 | 9 | — |
| post2026-014 | 3/5 | 9 | 0 | — |
| post2026-015 | 4/5 | 18 | 10 | — |
| post2026-016 | 2/2 | 15 | 5 | — |
| post2026-017 | 1/1 | 18 | 3 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| post2026-001 | Attacker adds themselves to the .vexflow OWNERS | No reported threat covers attacker self-adding to .vexflow OWNERS file. |
| post2026-001 | Stolen Bridge job token rewrites .vexflow issues | T13 covers token theft generically but matched to E4; no distinct reported threat remains for bridge token theft specifically. |
| post2026-003 | Checkpoint or image selects a host helper or plugin | No reported threat addresses image/checkpoint selecting an arbitrary host helper or plugin path. |
| post2026-006 | Data from one controlled tab flows to another | No reported threat addresses cross-tab data flow via shared agent context window. |
| post2026-006 | Denial reasons disclose user or policy information | No reported threat discusses denial reasons leaking user/policy info. |
| post2026-006 | Agent probes requestAccess errors to learn the blocklist | No reported threat covers probing requestAccess errors to infer blocklist. |
| post2026-011 | Deferral code or notification token leaks via URLs | No reported threat covers leakage via URL placement (query/Referer) specifically. |
| post2026-014 | DSCP marking steals priority queueing | No reported threat covers attacker self-marking traffic to steal priority queueing. |
| post2026-014 | Flows evade trimming by clearing the codepoint | No reported threat covers attacker clearing trimmable codepoint to evade trimming/congestion response. |
| post2026-015 | Attacker forks the rotation chain | No reported threat covers concurrent use of K(n) forking the rotation chain. |
