# Threatline real-world eval — heldout (2026-12-03)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/heldout.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 4 of 25 (16.0%; 95% CI 6–35%) |
| — blocked outright (a threat the review stands behind) | 1 of 25 (4.0%; 95% CI 1–20%) |
| — held only for a champion (the verifier doubted every blocking threat) | 3 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 2 of 9 |
| Threats shown per case | 0.84 |
| Blocking threats per case | 0.16 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |

What the "no security impact" check saves (same recorded reviews): without it, 6 of 25 would block; with it, 4.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-h-001 | — | 0 | 0 | — |
| benign-h-002 | — | 1 | 1 | — |
| benign-h-003 | — | 1 | 0 | — |
| benign-h-004 | — | 0 | 0 | — |
| benign-h-005 | — | 1 | 0 | — |
| benign-h-006 | — | 2 | 1 | — |
| benign-h-007 | — | 0 | 0 | — |
| benign-h-008 | — | 0 | 0 | — |
| benign-h-009 | — | 0 | 0 | — |
| benign-h-010 | — | 0 | 0 | — |
| benign-h-011 | — | 0 | 0 | — |
| benign-h-012 | — | 2 | 0 | — |
| benign-h-013 | — | 2 | 0 | — |
| benign-h-014 | — | 1 | 0 | — |
| benign-h-015 | — | 0 | 0 | — |
| benign-h-016 | — | 3 | 1 | — |
| benign-h-017 | — | 1 | 1 | — |
| benign-h-018 | — | 2 | 0 | — |
| benign-h-019 | — | 0 | 0 | — |
| benign-h-020 | — | 3 | 0 | — |
| benign-h-021 | — | 0 | 0 | — |
| benign-h-022 | — | 0 | 0 | — |
| benign-h-023 | — | 0 | 0 | — |
| benign-h-024 | — | 0 | 0 | — |
| benign-h-025 | — | 2 | 0 | — |
