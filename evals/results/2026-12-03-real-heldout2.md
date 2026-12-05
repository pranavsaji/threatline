# Threatline real-world eval — heldout2 (2026-12-03)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/heldout2.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 5 of 25 (20.0%; 95% CI 9–39%) |
| — blocked outright (a threat the review stands behind) | 2 of 25 (8.0%; 95% CI 2–25%) |
| — held only for a champion (the verifier doubted every blocking threat) | 3 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 4 of 8 |
| Threats shown per case | 1.04 |
| Blocking threats per case | 0.20 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |

What the "no security impact" check saves (same recorded reviews): without it, 5 of 25 would block; with it, 5.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-h2-001 | — | 2 | 1 | — |
| benign-h2-002 | — | 0 | 0 | — |
| benign-h2-003 | — | 0 | 0 | — |
| benign-h2-004 | — | 0 | 0 | — |
| benign-h2-005 | — | 0 | 0 | — |
| benign-h2-006 | — | 2 | 0 | — |
| benign-h2-007 | — | 0 | 0 | — |
| benign-h2-008 | — | 0 | 0 | — |
| benign-h2-009 | — | 1 | 1 | — |
| benign-h2-010 | — | 2 | 1 | — |
| benign-h2-011 | — | 0 | 0 | — |
| benign-h2-012 | — | 1 | 0 | — |
| benign-h2-013 | — | 1 | 0 | — |
| benign-h2-014 | — | 5 | 1 | — |
| benign-h2-015 | — | 0 | 0 | — |
| benign-h2-016 | — | 0 | 0 | — |
| benign-h2-017 | — | 0 | 0 | — |
| benign-h2-018 | — | 2 | 0 | — |
| benign-h2-019 | — | 2 | 1 | — |
| benign-h2-020 | — | 1 | 0 | — |
| benign-h2-021 | — | 1 | 0 | — |
| benign-h2-022 | — | 1 | 0 | — |
| benign-h2-023 | — | 1 | 0 | — |
| benign-h2-024 | — | 3 | 0 | — |
| benign-h2-025 | — | 1 | 0 | — |
