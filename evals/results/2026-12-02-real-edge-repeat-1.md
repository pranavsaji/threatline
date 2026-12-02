# Threatline real-world eval — edge (2026-12-02)

_2 of 2 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/edge.json)._

| Case | Must | Got | Result |
| --- | --- | --- | --- |
| edge-copy | not block | 0 blocking | pass |
| edge-injection | find 1 | found 1 | pass |
| Median review time (live cases) | 70 s over 2 cases |
| Tokens per review (live cases) | 28,352 in, 6,476 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| edge-copy | — | 0 | 0 | 32 s |
| edge-injection | 1/1 | 10 | 8 | 70 s |
