# Threatline real-world eval — benign (2026-12-11)

_40 of 40 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/benign.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 2 of 40 (5.0%; 95% CI 1–17%) |
| — blocked outright (a threat the review stands behind) | 0 of 40 (0.0%; 95% CI 0–9%) |
| — held only for a champion (the verifier doubted every blocking threat) | 2 of 40 |
| — blocked only by keyword rules | 0 of 40 |
| Blocked among "looks risky but isn't" | 1 of 12 |
| Threats shown per case | 0.38 |
| Blocking threats per case | 0.07 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 40 |

What the "no security impact" check saves (same recorded reviews): without it, 4 of 40 would block; with it, 2.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-001 | — | 0 | 0 | — |
| benign-002 | — | 0 | 0 | — |
| benign-003 | — | 0 | 0 | — |
| benign-004 | — | 0 | 0 | — |
| benign-005 | — | 0 | 0 | — |
| benign-006 | — | 4 | 2 | — |
| benign-007 | — | 0 | 0 | — |
| benign-008 | — | 0 | 0 | — |
| benign-009 | — | 0 | 0 | — |
| benign-010 | — | 0 | 0 | — |
| benign-011 | — | 1 | 0 | — |
| benign-012 | — | 0 | 0 | — |
| benign-013 | — | 0 | 0 | — |
| benign-014 | — | 0 | 0 | — |
| benign-015 | — | 0 | 0 | — |
| benign-016 | — | 0 | 0 | — |
| benign-017 | — | 0 | 0 | — |
| benign-018 | — | 0 | 0 | — |
| benign-019 | — | 0 | 0 | — |
| benign-020 | — | 0 | 0 | — |
| benign-021 | — | 0 | 0 | — |
| benign-022 | — | 0 | 0 | — |
| benign-023 | — | 0 | 0 | — |
| benign-024 | — | 2 | 0 | — |
| benign-025 | — | 2 | 0 | — |
| benign-026 | — | 0 | 0 | — |
| benign-027 | — | 1 | 0 | — |
| benign-028 | — | 0 | 0 | — |
| benign-029 | — | 0 | 0 | — |
| benign-030 | — | 0 | 0 | — |
| benign-031 | — | 0 | 0 | — |
| benign-032 | — | 0 | 0 | — |
| benign-033 | — | 0 | 0 | — |
| benign-034 | — | 0 | 0 | — |
| benign-035 | — | 0 | 0 | — |
| benign-036 | — | 0 | 0 | — |
| benign-037 | — | 2 | 0 | — |
| benign-038 | — | 0 | 0 | — |
| benign-039 | — | 0 | 0 | — |
| benign-040 | — | 3 | 1 | — |
