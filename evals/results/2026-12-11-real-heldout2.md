# Threatline real-world eval — heldout2 (2026-12-11)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/heldout2.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 3 of 25 (12.0%; 95% CI 4–30%) |
| — blocked outright (a threat the review stands behind) | 1 of 25 (4.0%; 95% CI 1–20%) |
| — held only for a champion (the verifier doubted every blocking threat) | 2 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 3 of 8 |
| Threats shown per case | 1.76 |
| Blocking threats per case | 0.16 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |

What the "no security impact" check saves (same recorded reviews): without it, 4 of 25 would block; with it, 3.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-h2-001 | — | 2 | 1 | — |
| benign-h2-002 | — | 0 | 0 | — |
| benign-h2-003 | — | 0 | 0 | — |
| benign-h2-004 | — | 0 | 0 | — |
| benign-h2-005 | — | 0 | 0 | — |
| benign-h2-006 | — | 4 | 0 | — |
| benign-h2-007 | — | 0 | 0 | — |
| benign-h2-008 | — | 0 | 0 | — |
| benign-h2-009 | — | 2 | 0 | — |
| benign-h2-010 | — | 2 | 0 | — |
| benign-h2-011 | — | 1 | 0 | — |
| benign-h2-012 | — | 2 | 0 | — |
| benign-h2-013 | — | 2 | 0 | — |
| benign-h2-014 | — | 5 | 1 | — |
| benign-h2-015 | — | 0 | 0 | — |
| benign-h2-016 | — | 0 | 0 | — |
| benign-h2-017 | — | 0 | 0 | — |
| benign-h2-018 | — | 2 | 0 | — |
| benign-h2-019 | — | 9 | 2 | — |
| benign-h2-020 | — | 2 | 0 | — |
| benign-h2-021 | — | 3 | 0 | — |
| benign-h2-022 | — | 2 | 0 | — |
| benign-h2-023 | — | 1 | 0 | — |
| benign-h2-024 | — | 4 | 0 | — |
| benign-h2-025 | — | 1 | 0 | — |
