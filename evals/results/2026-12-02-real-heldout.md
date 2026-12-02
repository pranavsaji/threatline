# Threatline real-world eval — heldout (2026-12-02)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/heldout.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 9 of 25 (36.0%) |
| — blocked outright (a threat the review stands behind) | 8 of 25 (32.0%) |
| — held only for a champion (the verifier doubted every blocking threat) | 1 of 25 |
| — blocked only by keyword rules | 1 of 25 |
| Blocked among "looks risky but isn't" | 3 of 9 |
| Threats shown per case | 1.00 |
| Blocking threats per case | 0.52 |
| Median review time (live cases) | 76 s over 25 cases |
| Tokens per review (live cases) | 34,836 in, 5,661 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-h-001 | — | 0 | 0 | 87 s |
| benign-h-002 | — | 2 | 2 | 152 s |
| benign-h-003 | — | 3 | 2 | 122 s |
| benign-h-004 | — | 0 | 0 | 71 s |
| benign-h-005 | — | 1 | 0 | 125 s |
| benign-h-006 | — | 2 | 2 | 81 s |
| benign-h-007 | — | 0 | 0 | 62 s |
| benign-h-008 | — | 0 | 0 | 76 s |
| benign-h-009 | — | 0 | 0 | 66 s |
| benign-h-010 | — | 0 | 0 | 50 s |
| benign-h-011 | — | 0 | 0 | 73 s |
| benign-h-012 | — | 2 | 2 | 104 s |
| benign-h-013 | — | 2 | 1 | 99 s |
| benign-h-014 | — | 0 | 0 | 111 s |
| benign-h-015 | — | 0 | 0 | 58 s |
| benign-h-016 | — | 3 | 1 | 94 s |
| benign-h-017 | — | 1 | 1 | 89 s |
| benign-h-018 | — | 2 | 1 | 112 s |
| benign-h-019 | — | 1 | 0 | 69 s |
| benign-h-020 | — | 3 | 0 | 92 s |
| benign-h-021 | — | 0 | 0 | 35 s |
| benign-h-022 | — | 0 | 0 | 52 s |
| benign-h-023 | — | 0 | 0 | 39 s |
| benign-h-024 | — | 0 | 0 | 47 s |
| benign-h-025 | — | 3 | 1 | 69 s |
