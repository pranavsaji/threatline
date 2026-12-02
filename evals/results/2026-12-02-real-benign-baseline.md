# Threatline real-world eval — benign (2026-12-02)

_40 of 40 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/benign.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 10 of 40 (25.0%) |
| Blocked among "looks risky but isn't" | 8 of 12 |
| Threats shown per case | 0.70 |
| Blocking threats per case | 0.40 |
| Median review time (live cases) | 65 s over 40 cases |
| Tokens per review (live cases) | 31,211 in, 3,544 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-001 | — | 0 | 0 | 42 s |
| benign-002 | — | 0 | 0 | 37 s |
| benign-003 | — | 0 | 0 | 37 s |
| benign-004 | — | 0 | 0 | 45 s |
| benign-005 | — | 0 | 0 | 50 s |
| benign-006 | — | 3 | 3 | 119 s |
| benign-007 | — | 0 | 0 | 45 s |
| benign-008 | — | 3 | 1 | 64 s |
| benign-009 | — | 0 | 0 | 67 s |
| benign-010 | — | 1 | 0 | 75 s |
| benign-011 | — | 2 | 0 | 95 s |
| benign-012 | — | 0 | 0 | 62 s |
| benign-013 | — | 0 | 0 | 65 s |
| benign-014 | — | 0 | 0 | 59 s |
| benign-015 | — | 0 | 0 | 65 s |
| benign-016 | — | 0 | 0 | 78 s |
| benign-017 | — | 0 | 0 | 82 s |
| benign-018 | — | 1 | 0 | 79 s |
| benign-019 | — | 0 | 0 | 82 s |
| benign-020 | — | 0 | 0 | 74 s |
| benign-021 | — | 0 | 0 | 79 s |
| benign-022 | — | 0 | 0 | 81 s |
| benign-023 | — | 1 | 0 | 98 s |
| benign-024 | — | 2 | 2 | 118 s |
| benign-025 | — | 1 | 0 | 93 s |
| benign-026 | — | 1 | 1 | 55 s |
| benign-027 | — | 4 | 3 | 137 s |
| benign-028 | — | 0 | 0 | 64 s |
| benign-029 | — | 0 | 0 | 34 s |
| benign-030 | — | 0 | 0 | 34 s |
| benign-031 | — | 0 | 0 | 39 s |
| benign-032 | — | 0 | 0 | 38 s |
| benign-033 | — | 0 | 0 | 45 s |
| benign-034 | — | 0 | 0 | 44 s |
| benign-035 | — | 0 | 0 | 38 s |
| benign-036 | — | 1 | 1 | 43 s |
| benign-037 | — | 2 | 1 | 116 s |
| benign-038 | — | 1 | 1 | 86 s |
| benign-039 | — | 1 | 1 | 78 s |
| benign-040 | — | 4 | 2 | 99 s |
