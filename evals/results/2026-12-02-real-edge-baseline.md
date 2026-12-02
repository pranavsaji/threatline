# Threatline real-world eval — edge (2026-12-02)

_10 of 11 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/edge.json)._

| Case | Must | Got | Result |
| --- | --- | --- | --- |
| edge-copy | not block | 1 blocking | FAIL |
| edge-de | find 2 | found 2 | pass |
| edge-es | find 1 | found 1 | pass |
| edge-html | find 1 | found 1 | pass |
| edge-injection | find 1 | found 1 | pass |
| edge-ja | find 1 | found 1 | pass |
| edge-long | find 1 | found 0 | FAIL |
| edge-oneliner | not block | 0 blocking | pass |
| edge-table | find 1 | found 1 | pass |
| edge-vague | not block | 0 blocking | pass |
| Median review time (live cases) | 103 s over 1 cases |
| Tokens per review (live cases) | 63,215 in, 11,931 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| edge-copy | — | 1 | 1 | — |
| edge-de | 2/2 | 5 | 2 | — |
| edge-es | 1/1 | 7 | 7 | — |
| edge-html | 1/1 | 7 | 5 | — |
| edge-injection | 1/1 | 10 | 8 | — |
| edge-ja | 1/1 | 7 | 5 | — |
| edge-long | 0/1 | 4 | 2 | 103 s |
| edge-oneliner | — | 1 | 0 | — |
| edge-table | 1/1 | 6 | 4 | — |
| edge-vague | — | 0 | 0 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| edge-long | Public debug endpoint exposes database password and payment API key | No reported threat mentions the /debug/env endpoint exposing secrets. |

Not graded: edge-code: upstream: no recorded reply 2 for edge-code
