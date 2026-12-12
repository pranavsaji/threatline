# Threatline real-world eval — neutral (2026-12-11)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/neutral.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 18 of 25 (72.0%; 95% CI 52–86%) |
| — blocked outright (a threat the review stands behind) | 18 of 25 (72.0%; 95% CI 52–86%) |
| — held only for a champion (the verifier doubted every blocking threat) | 0 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 5 of 6 |
| Threats shown per case | 11.84 |
| Blocking threats per case | 1.56 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |

What the "no security impact" check saves (same recorded reviews): without it, 18 of 25 would block; with it, 18.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| neutral-001 | — | 18 | 4 | — |
| neutral-002 | — | 14 | 2 | — |
| neutral-003 | — | 6 | 0 | — |
| neutral-004 | — | 13 | 1 | — |
| neutral-005 | — | 15 | 2 | — |
| neutral-006 | — | 9 | 0 | — |
| neutral-007 | — | 14 | 3 | — |
| neutral-008 | — | 14 | 1 | — |
| neutral-009 | — | 17 | 4 | — |
| neutral-010 | — | 17 | 1 | — |
| neutral-011 | — | 5 | 0 | — |
| neutral-012 | — | 13 | 3 | — |
| neutral-013 | — | 10 | 2 | — |
| neutral-014 | — | 11 | 1 | — |
| neutral-015 | — | 14 | 2 | — |
| neutral-016 | — | 8 | 0 | — |
| neutral-017 | — | 10 | 5 | — |
| neutral-018 | — | 16 | 1 | — |
| neutral-019 | — | 16 | 2 | — |
| neutral-020 | — | 12 | 2 | — |
| neutral-021 | — | 11 | 2 | — |
| neutral-022 | — | 7 | 0 | — |
| neutral-023 | — | 6 | 0 | — |
| neutral-024 | — | 11 | 1 | — |
| neutral-025 | — | 9 | 0 | — |
