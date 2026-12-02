# Threatline real-world eval — benign (2026-12-02)

_2 of 2 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/benign.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 1 of 2 (50.0%) |
| — blocked outright (a threat the review stands behind) | 1 of 2 (50.0%) |
| — held only for a champion (the verifier doubted every blocking threat) | 0 of 2 |
| — blocked only by keyword rules | 0 of 2 |
| Blocked among "looks risky but isn't" | 0 of 1 |
| Threats shown per case | 2.50 |
| Blocking threats per case | 1.50 |
| Median review time (live cases) | 73 s over 2 cases |
| Tokens per review (live cases) | 36,389 in, 7,731 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-006 | — | 3 | 3 | 73 s |
| benign-040 | — | 2 | 0 | 64 s |
