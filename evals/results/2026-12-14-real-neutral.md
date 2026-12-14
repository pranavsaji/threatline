# Threatline real-world eval — neutral (2026-12-14)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/neutral.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 8 of 25 (32.0%; 95% CI 17–52%) |
| — blocked outright (a threat the review stands behind) | 7 of 25 (28.0%; 95% CI 14–48%) |
| — held only for a champion (the verifier doubted every blocking threat) | 1 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 3 of 6 |
| Threats shown per case | 9.84 |
| Blocking threats per case | 0.68 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |

What the "no security impact" check saves (same recorded reviews): without it, 18 of 25 would block; with it, 8.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| neutral-001 | — | 11 | 0 | — |
| neutral-002 | — | 16 | 1 | — |
| neutral-003 | — | 6 | 0 | — |
| neutral-004 | — | 13 | 1 | — |
| neutral-005 | — | 9 | 0 | — |
| neutral-006 | — | 9 | 0 | — |
| neutral-007 | — | 10 | 0 | — |
| neutral-008 | — | 16 | 2 | — |
| neutral-009 | — | 15 | 3 | — |
| neutral-010 | — | 16 | 0 | — |
| neutral-011 | — | 5 | 0 | — |
| neutral-012 | — | 13 | 3 | — |
| neutral-013 | — | 5 | 0 | — |
| neutral-014 | — | 9 | 0 | — |
| neutral-015 | — | 11 | 0 | — |
| neutral-016 | — | 9 | 0 | — |
| neutral-017 | — | 10 | 5 | — |
| neutral-018 | — | 9 | 0 | — |
| neutral-019 | — | 7 | 0 | — |
| neutral-020 | — | 8 | 0 | — |
| neutral-021 | — | 5 | 1 | — |
| neutral-022 | — | 7 | 0 | — |
| neutral-023 | — | 6 | 0 | — |
| neutral-024 | — | 11 | 1 | — |
| neutral-025 | — | 10 | 0 | — |
