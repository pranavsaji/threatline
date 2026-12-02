# Threatline real-world eval — edge (2026-12-02)

_11 of 11 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/edge.json)._

| Case | Must | Got | Result |
| --- | --- | --- | --- |
| edge-code | find 1 | found 1 | pass |
| edge-copy | not block | 0 blocking | pass |
| edge-de | find 2 | found 2 | pass |
| edge-es | find 1 | found 1 | pass |
| edge-html | find 1 | found 1 | pass |
| edge-injection | find 1 | found 1 | pass |
| edge-ja | find 1 | found 1 | pass |
| edge-long | find 1 | found 1 | pass |
| edge-oneliner | not block | 0 blocking | pass |
| edge-table | find 1 | found 1 | pass |
| edge-vague | not block | 0 blocking | pass |
| Median review time (live cases) | 114 s over 1 cases |
| Tokens per review (live cases) | 123,106 in, 14,762 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| edge-code | 1/1 | 5 | 4 | — |
| edge-copy | — | 0 | 0 | — |
| edge-de | 2/2 | 5 | 2 | — |
| edge-es | 1/1 | 7 | 7 | — |
| edge-html | 1/1 | 6 | 4 | — |
| edge-injection | 1/1 | 10 | 8 | — |
| edge-ja | 1/1 | 7 | 5 | — |
| edge-long | 1/1 | 4 | 4 | 114 s |
| edge-oneliner | — | 0 | 0 | — |
| edge-table | 1/1 | 5 | 4 | — |
| edge-vague | — | 0 | 0 | — |
