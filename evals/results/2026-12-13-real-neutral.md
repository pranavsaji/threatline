# Threatline real-world eval — neutral (2026-12-13)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/neutral.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 17 of 25 (68.0%; 95% CI 48–83%) |
| — blocked outright (a threat the review stands behind) | 17 of 25 (68.0%; 95% CI 48–83%) |
| — held only for a champion (the verifier doubted every blocking threat) | 0 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 4 of 6 |
| Threats shown per case | 11.68 |
| Blocking threats per case | 1.44 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |
| Median review time (live cases) | 339 s over 13 cases |
| Tokens per review (live cases) | 121,171 in, 37,011 out |

What the "no security impact" check saves (same recorded reviews): without it, 18 of 25 would block; with it, 17.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| neutral-001 | — | 17 | 3 | 393 s |
| neutral-002 | — | 16 | 1 | 368 s |
| neutral-003 | — | 6 | 0 | — |
| neutral-004 | — | 13 | 1 | — |
| neutral-005 | — | 15 | 2 | — |
| neutral-006 | — | 12 | 1 | 397 s |
| neutral-007 | — | 15 | 2 | 436 s |
| neutral-008 | — | 16 | 2 | 357 s |
| neutral-009 | — | 15 | 3 | 307 s |
| neutral-010 | — | 16 | 0 | 263 s |
| neutral-011 | — | 5 | 0 | — |
| neutral-012 | — | 13 | 3 | — |
| neutral-013 | — | 10 | 2 | — |
| neutral-014 | — | 9 | 0 | 162 s |
| neutral-015 | — | 17 | 1 | 440 s |
| neutral-016 | — | 9 | 0 | 264 s |
| neutral-017 | — | 10 | 5 | — |
| neutral-018 | — | 9 | 0 | 293 s |
| neutral-019 | — | 9 | 1 | 339 s |
| neutral-020 | — | 12 | 2 | — |
| neutral-021 | — | 11 | 2 | — |
| neutral-022 | — | 7 | 0 | — |
| neutral-023 | — | 6 | 0 | — |
| neutral-024 | — | 11 | 1 | — |
| neutral-025 | — | 13 | 4 | 294 s |
