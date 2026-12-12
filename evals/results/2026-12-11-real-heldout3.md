# Threatline real-world eval — heldout3 (2026-12-11)

_25 of 25 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/heldout3.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 1 of 25 (4.0%; 95% CI 1–20%) |
| — blocked outright (a threat the review stands behind) | 1 of 25 (4.0%; 95% CI 1–20%) |
| — held only for a champion (the verifier doubted every blocking threat) | 0 of 25 |
| — blocked only by keyword rules | 0 of 25 |
| Blocked among "looks risky but isn't" | 0 of 8 |
| Threats shown per case | 0.36 |
| Blocking threats per case | 0.04 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 25 |

What the "no security impact" check saves (same recorded reviews): without it, 1 of 25 would block; with it, 1.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-h3-001 | — | 0 | 0 | — |
| benign-h3-002 | — | 1 | 0 | — |
| benign-h3-003 | — | 0 | 0 | — |
| benign-h3-004 | — | 0 | 0 | — |
| benign-h3-005 | — | 0 | 0 | — |
| benign-h3-006 | — | 1 | 0 | — |
| benign-h3-007 | — | 0 | 0 | — |
| benign-h3-008 | — | 0 | 0 | — |
| benign-h3-009 | — | 0 | 0 | — |
| benign-h3-010 | — | 0 | 0 | — |
| benign-h3-011 | — | 1 | 0 | — |
| benign-h3-012 | — | 0 | 0 | — |
| benign-h3-013 | — | 3 | 1 | — |
| benign-h3-014 | — | 1 | 0 | — |
| benign-h3-015 | — | 0 | 0 | — |
| benign-h3-016 | — | 0 | 0 | — |
| benign-h3-017 | — | 1 | 0 | — |
| benign-h3-018 | — | 1 | 0 | — |
| benign-h3-019 | — | 0 | 0 | — |
| benign-h3-020 | — | 0 | 0 | — |
| benign-h3-021 | — | 0 | 0 | — |
| benign-h3-022 | — | 0 | 0 | — |
| benign-h3-023 | — | 0 | 0 | — |
| benign-h3-024 | — | 0 | 0 | — |
| benign-h3-025 | — | 0 | 0 | — |
