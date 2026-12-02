# Threatline real-world eval — positive (2026-12-02)

_4 of 4 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/positive.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 100.0% (9 of 9) |
| — cve | 100.0% (2 of 2) over 2 cases; blocked 2 |
| — kep | 100.0% (7 of 7) over 2 cases; blocked 2 |
| High-severity recall (source-rated) | 100.0% (1 of 1) |
| Severity vs source (found, rated) | 2 higher, 0 same, 0 lower |
| Would block the change | 4 of 4 |
| Threats shown per case | 8.00 |
| Median review time (live cases) | 189 s over 4 cases |
| Tokens per review (live cases) | 43,258 in, 22,125 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| cve-001 | 1/1 | 7 | 6 | 165 s |
| cve-007 | 1/1 | 6 | 4 | 172 s |
| kep-001 | 5/5 | 8 | 6 | 196 s |
| kep-010 | 2/2 | 11 | 8 | 189 s |
