# Threatline real-world eval — neutral (2026-12-04)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/neutral.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 21 of 25 (84.0%; 95% CI 65–94%) |
| — blocked outright (a threat the review stands behind) | 20 of 25 (80.0%; 95% CI 61–91%) |
| — held only for a champion (the verifier doubted every blocking threat) | 1 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 5 of 6 |
| Threats shown per case | 10.12 |
| Blocking threats per case | 1.56 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |
| Median review time (live cases) | 263 s over 25 cases |
| Tokens per review (live cases) | 57,774 in, 24,529 out |

What the "no security impact" check saves (same recorded reviews): without it, 21 of 25 would block; with it, 21.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| neutral-001 | — | 14 | 4 | 313 s |
| neutral-002 | — | 11 | 2 | 226 s |
| neutral-003 | — | 5 | 0 | 142 s |
| neutral-004 | — | 10 | 2 | 373 s |
| neutral-005 | — | 13 | 1 | 260 s |
| neutral-006 | — | 13 | 2 | 263 s |
| neutral-007 | — | 12 | 2 | 259 s |
| neutral-008 | — | 11 | 2 | 291 s |
| neutral-009 | — | 13 | 2 | 283 s |
| neutral-010 | — | 14 | 1 | 300 s |
| neutral-011 | — | 6 | 0 | 154 s |
| neutral-012 | — | 12 | 2 | 285 s |
| neutral-013 | — | 9 | 2 | 209 s |
| neutral-014 | — | 10 | 1 | 285 s |
| neutral-015 | — | 14 | 1 | 250 s |
| neutral-016 | — | 10 | 1 | 337 s |
| neutral-017 | — | 8 | 3 | 286 s |
| neutral-018 | — | 13 | 2 | 324 s |
| neutral-019 | — | 12 | 2 | 302 s |
| neutral-020 | — | 9 | 2 | 220 s |
| neutral-021 | — | 8 | 3 | 241 s |
| neutral-022 | — | 7 | 0 | 181 s |
| neutral-023 | — | 5 | 0 | 85 s |
| neutral-024 | — | 7 | 1 | 273 s |
| neutral-025 | — | 7 | 1 | 172 s |
