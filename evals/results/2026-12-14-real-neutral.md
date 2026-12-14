# Threatline real-world eval — neutral (2026-12-14)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/neutral.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 6 of 25 (24.0%; 95% CI 11–43%) |
| — blocked outright (a threat the review stands behind) | 6 of 25 (24.0%; 95% CI 11–43%) |
| — held only for a champion (the verifier doubted every blocking threat) | 0 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 2 of 6 |
| Threats shown per case | 10.88 |
| Blocking threats per case | 0.64 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |

What the "no security impact" check saves (same recorded reviews): without it, 16 of 25 would block; with it, 6.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| neutral-001 | — | 11 | 0 | — |
| neutral-002 | — | 15 | 1 | — |
| neutral-003 | — | 6 | 0 | — |
| neutral-004 | — | 17 | 2 | — |
| neutral-005 | — | 10 | 0 | — |
| neutral-006 | — | 10 | 0 | — |
| neutral-007 | — | 11 | 0 | — |
| neutral-008 | — | 19 | 2 | — |
| neutral-009 | — | 19 | 4 | — |
| neutral-010 | — | 15 | 0 | — |
| neutral-011 | — | 7 | 0 | — |
| neutral-012 | — | 14 | 3 | — |
| neutral-013 | — | 5 | 0 | — |
| neutral-014 | — | 10 | 0 | — |
| neutral-015 | — | 12 | 0 | — |
| neutral-016 | — | 14 | 0 | — |
| neutral-017 | — | 15 | 4 | — |
| neutral-018 | — | 9 | 0 | — |
| neutral-019 | — | 7 | 0 | — |
| neutral-020 | — | 8 | 0 | — |
| neutral-021 | — | 5 | 0 | — |
| neutral-022 | — | 7 | 0 | — |
| neutral-023 | — | 7 | 0 | — |
| neutral-024 | — | 10 | 0 | — |
| neutral-025 | — | 9 | 0 | — |
