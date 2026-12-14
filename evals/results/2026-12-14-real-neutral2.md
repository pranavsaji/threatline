# Threatline real-world eval — neutral2 (2026-12-14)

_21 of 21 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/neutral2.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 2 of 21 (9.5%; 95% CI 3–29%) |
| — blocked outright (a threat the review stands behind) | 2 of 21 (9.5%; 95% CI 3–29%) |
| — held only for a champion (the verifier doubted every blocking threat) | 0 of 21 |
| — blocked only by keyword rules | 0 of 21 |
| Blocked among "looks risky but isn't" | 2 of 11 |
| Threats shown per case | 9.81 |
| Blocking threats per case | 0.33 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 21 |

What the "no security impact" check saves (same recorded reviews): without it, 12 of 21 would block; with it, 2.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| neutral2-001 | — | 11 | 0 | — |
| neutral2-002 | — | 20 | 1 | — |
| neutral2-003 | — | 10 | 0 | — |
| neutral2-004 | — | 13 | 0 | — |
| neutral2-005 | — | 14 | 0 | — |
| neutral2-006 | — | 12 | 0 | — |
| neutral2-007 | — | 10 | 0 | — |
| neutral2-008 | — | 9 | 0 | — |
| neutral2-009 | — | 19 | 6 | — |
| neutral2-010 | — | 6 | 0 | — |
| neutral2-011 | — | 10 | 0 | — |
| neutral2-012 | — | 6 | 0 | — |
| neutral2-013 | — | 9 | 0 | — |
| neutral2-014 | — | 7 | 0 | — |
| neutral2-015 | — | 10 | 0 | — |
| neutral2-016 | — | 8 | 0 | — |
| neutral2-017 | — | 8 | 0 | — |
| neutral2-018 | — | 10 | 0 | — |
| neutral2-019 | — | 3 | 0 | — |
| neutral2-020 | — | 6 | 0 | — |
| neutral2-021 | — | 5 | 0 | — |
