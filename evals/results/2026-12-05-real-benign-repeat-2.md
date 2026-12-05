# Threatline real-world eval — benign (2026-12-05)

_2 of 2 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/benign.json)._

| Metric | Value |
| --- | --- |
| Blocked (at least one blocking threat) | 1 of 2 (50.0%; 95% CI 9–91%) |
| — blocked outright (a threat the review stands behind) | 0 of 2 (0.0%; 95% CI 0–66%) |
| — held only for a champion (the verifier doubted every blocking threat) | 1 of 2 |
| — blocked only by keyword rules | 0 of 2 |
| Blocked among "looks risky but isn't" | 0 of 1 |
| Threats shown per case | 1.50 |
| Blocking threats per case | 0.50 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 2 |
| Median review time (live cases) | 102 s over 2 cases |
| Tokens per review (live cases) | 45,800 in, 8,233 out |

What the "no security impact" check saves (same recorded reviews): without it, 1 of 2 would block; with it, 1.

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| benign-006 | — | 2 | 1 | 102 s |
| benign-040 | — | 1 | 0 | 76 s |
