# Threatline real-world eval — post2026 (2026-12-14)

_Baseline: the pipeline before fix 14 (main at 0203ca5, gap check gaps-v3) on the same 30,000-character inputs and the same three recorded runs per design as 2026-12-14-real-post2026.md; recordings not kept._
_17 of 17 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/post2026.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 81.0% (51 of 63; 95% CI 70–89%) |
| — by the review alone (without the full threat model) | 69.8% (44 of 63) |
| — post2026 | 81.0% (51 of 63) over 17 cases; blocked 17 |
| High-severity recall (source-rated) | n/a (0 of 0) |
| Severity vs source (found, rated) | 0 higher, 0 same, 0 lower |
| Would block the change | 17 of 17 |
| Threats shown per case | 14.12 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 17 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 42.3 | 67.2% |
| Three runs, 2-of-3 vote | 37 | 58.7% |
| Three runs, every threat kept for the verifier | 47 | 74.6% |
| + gap check | 51 | 81.0% |
| + rule-based floor (what the review showed) | 51 | 81.0% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| post2026-001 | 4/5 | 16 | 7 | — |
| post2026-002 | 2/3 | 17 | 6 | — |
| post2026-003 | 3/4 | 13 | 3 | — |
| post2026-004 | 1/1 | 9 | 2 | — |
| post2026-005 | 2/2 | 15 | 6 | — |
| post2026-006 | 4/6 | 17 | 6 | — |
| post2026-007 | 2/2 | 10 | 2 | — |
| post2026-008 | 4/4 | 15 | 7 | — |
| post2026-009 | 2/2 | 14 | 3 | — |
| post2026-010 | 1/1 | 11 | 4 | — |
| post2026-011 | 4/7 | 15 | 6 | — |
| post2026-012 | 5/6 | 12 | 4 | — |
| post2026-013 | 7/7 | 18 | 9 | — |
| post2026-014 | 3/5 | 12 | 1 | — |
| post2026-015 | 4/5 | 16 | 9 | — |
| post2026-016 | 2/2 | 13 | 5 | — |
| post2026-017 | 1/1 | 17 | 4 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| post2026-001 | Attacker adds themselves to the .vexflow OWNERS | No reported threat covers OWNERS file tampering/self-addition. |
| post2026-002 | Unauthenticated signature verification burns API server CPU | Same threat covers unauthenticated callers forcing signature verification CPU burn. |
| post2026-003 | Checkpoint or image selects a host helper or plugin | No reported threat covers Pod/checkpoint selecting arbitrary host helper/plugin executable path. |
| post2026-006 | Agent performs destructive actions on allowed origins | No reported threat covers agent destructively acting on an origin it was legitimately granted access to. |
| post2026-006 | Agent probes requestAccess errors to learn the blocklist | Covers agent probing requestAccess errors to map blocklist/origin rules from denials. |
| post2026-011 | Callback endpoint registration enables SSRF | No reported threat addresses SSRF via callback endpoint registration. |
| post2026-011 | Deferral code or notification token leaks via URLs | No reported threat covers deferral code/notification token leaking via URL query params. |
| post2026-011 | Deferral codes retained in access logs | No reported threat specifically covers deferral codes retained in access logs. |
| post2026-012 | One compromised router exposes the group key | No reported threat about key exposure/disclosure from a compromised node. |
| post2026-014 | DSCP marking steals priority queueing | No reported threat covers attacker marking own traffic to steal priority queueing. |
| post2026-014 | Flows evade trimming by clearing the codepoint | No reported threat covers attacker clearing trimmable codepoint to evade trimming. |
| post2026-015 | Attacker forks the rotation chain | No reported threat describes the rotation chain forking between attacker and legit client. |
