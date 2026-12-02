# Threatline real-world eval — heldout3 (2026-12-02)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/heldout3.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 0 of 25 (0.0%; 95% CI 0–13%) |
| — blocked outright (a threat the review stands behind) | 0 of 25 (0.0%; 95% CI 0–13%) |
| — held only for a champion (the verifier doubted every blocking threat) | 0 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 0 of 8 |
| Threats shown per case | 0.20 |
| Blocking threats per case | 0.00 |
| Median review time (live cases) | 112 s over 25 cases |
| Tokens per review (live cases) | 34,795 in, 3,204 out |

What the "no security impact" check saves (same recorded reviews): without it, 0 of 25 would block; with it, 0.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-h3-001 | — | 0 | 0 | 156 s |
| benign-h3-002 | — | 1 | 0 | 160 s |
| benign-h3-003 | — | 0 | 0 | 147 s |
| benign-h3-004 | — | 0 | 0 | 121 s |
| benign-h3-005 | — | 0 | 0 | 103 s |
| benign-h3-006 | — | 1 | 0 | 117 s |
| benign-h3-007 | — | 0 | 0 | 123 s |
| benign-h3-008 | — | 0 | 0 | 88 s |
| benign-h3-009 | — | 0 | 0 | 83 s |
| benign-h3-010 | — | 0 | 0 | 112 s |
| benign-h3-011 | — | 0 | 0 | 125 s |
| benign-h3-012 | — | 0 | 0 | 112 s |
| benign-h3-013 | — | 2 | 0 | 214 s |
| benign-h3-014 | — | 0 | 0 | 146 s |
| benign-h3-015 | — | 0 | 0 | 92 s |
| benign-h3-016 | — | 0 | 0 | 131 s |
| benign-h3-017 | — | 0 | 0 | 92 s |
| benign-h3-018 | — | 1 | 0 | 130 s |
| benign-h3-019 | — | 0 | 0 | 82 s |
| benign-h3-020 | — | 0 | 0 | 82 s |
| benign-h3-021 | — | 0 | 0 | 94 s |
| benign-h3-022 | — | 0 | 0 | 86 s |
| benign-h3-023 | — | 0 | 0 | 66 s |
| benign-h3-024 | — | 0 | 0 | 65 s |
| benign-h3-025 | — | 0 | 0 | 38 s |
