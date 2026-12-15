# Threatline real-world eval — positive (2026-12-14)

_44 of 44 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/positive.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 91.7% (66 of 72; 95% CI 83–96%) |
| — by the review alone (without the full threat model) | 88.9% (64 of 72) |
| — cve | 78.9% (15 of 19) over 19 cases; blocked 19 |
| — kep | 96.2% (51 of 53) over 25 cases; blocked 25 |
| High-severity recall (source-rated) | 72.7% (8 of 11) |
| Severity vs source (found, rated) | 4 higher, 8 same, 3 lower |
| Would block the change | 44 of 44 |
| Threats shown per case | 16.45 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 44 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 51.3 | 71.3% |
| Three runs, 2-of-3 vote | 53 | 73.6% |
| Three runs, every threat kept for the verifier | 59 | 81.9% |
| + gap check | 60 | 83.3% |
| + attacker-lens reads | 66 | 91.7% |
| + rule-based floor (what the review showed) | 66 | 91.7% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| cve-001 | 1/1 | 17 | 6 | — |
| cve-002 | 1/1 | 9 | 4 | — |
| cve-003 | 0/1 | 15 | 4 | — |
| cve-004 | 1/1 | 17 | 4 | — |
| cve-005 | 1/1 | 13 | 3 | — |
| cve-006 | 1/1 | 15 | 8 | — |
| cve-007 | 1/1 | 12 | 4 | — |
| cve-008 | 0/1 | 18 | 4 | — |
| cve-009 | 1/1 | 10 | 4 | — |
| cve-010 | 1/1 | 15 | 2 | — |
| cve-011 | 1/1 | 22 | 3 | — |
| cve-012 | 1/1 | 15 | 1 | — |
| cve-013 | 1/1 | 15 | 3 | — |
| cve-014 | 1/1 | 15 | 7 | — |
| cve-015 | 1/1 | 17 | 1 | — |
| cve-016 | 0/1 | 15 | 4 | — |
| cve-017 | 1/1 | 16 | 4 | — |
| cve-018 | 0/1 | 13 | 5 | — |
| cve-019 | 1/1 | 9 | 3 | — |
| kep-001 | 5/5 | 19 | 8 | — |
| kep-002 | 2/2 | 15 | 8 | — |
| kep-003 | 1/1 | 18 | 3 | — |
| kep-004 | 1/1 | 15 | 2 | — |
| kep-005 | 1/1 | 19 | 5 | — |
| kep-006 | 1/1 | 14 | 3 | — |
| kep-007 | 2/2 | 19 | 4 | — |
| kep-008 | 2/3 | 14 | 3 | — |
| kep-009 | 2/2 | 20 | 1 | — |
| kep-010 | 2/2 | 19 | 2 | — |
| kep-011 | 2/2 | 18 | 6 | — |
| kep-012 | 2/2 | 18 | 3 | — |
| kep-013 | 1/1 | 20 | 7 | — |
| kep-014 | 3/3 | 21 | 3 | — |
| kep-015 | 3/3 | 14 | 3 | — |
| kep-016 | 1/1 | 19 | 3 | — |
| kep-017 | 2/2 | 20 | 7 | — |
| kep-018 | 3/3 | 21 | 7 | — |
| kep-019 | 4/4 | 18 | 5 | — |
| kep-020 | 5/5 | 18 | 4 | — |
| kep-021 | 3/3 | 13 | 2 | — |
| kep-022 | 1/1 | 14 | 6 | — |
| kep-023 | 1/1 | 20 | 6 | — |
| kep-024 | 1/1 | 18 | 8 | — |
| kep-025 | 0/1 | 22 | 4 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| cve-003 | Encryption metadata injection via replication headers on ordinary uploads | No reported threat covers header injection into extractMetadataFromMime for crafted X-Minio-Replication-* headers. |
| cve-008 | Request-selected GPU video decoder bypasses VRAM reservation | No reported threat covers request-time backend selection bypassing static startup memory reservation. |
| cve-016 | Path traversal in git resolver reads arbitrary pod files | No reported threat covers pathInRepo path traversal reading arbitrary pod files/tokens. |
| cve-018 | Remote content served at the app origin via the native HTTP proxy path | No reported threat describes path-only navigation guard letting proxy path be treated as in-app origin. |
| kep-008 | Memory-backed Secret volumes paged to disk | No reported threat addresses tmpfs/memory-backed volumes being paged to disk despite guarantees. |
| kep-025 | User-namespace escape to host root | No reported threat covers kernel userns-escape vulnerability granting host root directly. |
