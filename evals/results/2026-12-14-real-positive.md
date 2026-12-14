# Threatline real-world eval — positive (2026-12-14)

_44 of 44 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/positive.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 87.5% (63 of 72; 95% CI 78–93%) |
| — by the review alone (without the full threat model) | 84.7% (61 of 72) |
| — cve | 68.4% (13 of 19) over 19 cases; blocked 19 |
| — kep | 94.3% (50 of 53) over 25 cases; blocked 25 |
| High-severity recall (source-rated) | 54.5% (6 of 11) |
| Severity vs source (found, rated) | 4 higher, 7 same, 2 lower |
| Would block the change | 44 of 44 |
| Threats shown per case | 13.52 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 44 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 54.0 | 75.0% |
| Three runs, 2-of-3 vote | 56 | 77.8% |
| Three runs, every threat kept for the verifier | 61 | 84.7% |
| + gap check | 63 | 87.5% |
| + rule-based floor (what the review showed) | 63 | 87.5% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| cve-001 | 1/1 | 16 | 6 | — |
| cve-002 | 1/1 | 8 | 4 | — |
| cve-003 | 0/1 | 13 | 3 | — |
| cve-004 | 1/1 | 16 | 5 | — |
| cve-005 | 1/1 | 12 | 3 | — |
| cve-006 | 1/1 | 15 | 7 | — |
| cve-007 | 1/1 | 9 | 3 | — |
| cve-008 | 0/1 | 14 | 4 | — |
| cve-009 | 0/1 | 8 | 3 | — |
| cve-010 | 1/1 | 11 | 3 | — |
| cve-011 | 1/1 | 15 | 3 | — |
| cve-012 | 0/1 | 9 | 3 | — |
| cve-013 | 1/1 | 13 | 4 | — |
| cve-014 | 1/1 | 12 | 7 | — |
| cve-015 | 1/1 | 17 | 2 | — |
| cve-016 | 0/1 | 11 | 4 | — |
| cve-017 | 1/1 | 13 | 4 | — |
| cve-018 | 0/1 | 13 | 5 | — |
| cve-019 | 1/1 | 9 | 3 | — |
| kep-001 | 5/5 | 17 | 8 | — |
| kep-002 | 2/2 | 13 | 7 | — |
| kep-003 | 1/1 | 15 | 3 | — |
| kep-004 | 1/1 | 8 | 1 | — |
| kep-005 | 1/1 | 16 | 6 | — |
| kep-006 | 1/1 | 14 | 3 | — |
| kep-007 | 2/2 | 16 | 6 | — |
| kep-008 | 2/3 | 13 | 2 | — |
| kep-009 | 2/2 | 17 | 1 | — |
| kep-010 | 2/2 | 15 | 3 | — |
| kep-011 | 2/2 | 16 | 6 | — |
| kep-012 | 2/2 | 11 | 3 | — |
| kep-013 | 1/1 | 17 | 5 | — |
| kep-014 | 3/3 | 16 | 5 | — |
| kep-015 | 3/3 | 9 | 3 | — |
| kep-016 | 1/1 | 15 | 5 | — |
| kep-017 | 2/2 | 16 | 6 | — |
| kep-018 | 3/3 | 18 | 5 | — |
| kep-019 | 3/4 | 12 | 5 | — |
| kep-020 | 5/5 | 14 | 4 | — |
| kep-021 | 3/3 | 11 | 2 | — |
| kep-022 | 1/1 | 11 | 3 | — |
| kep-023 | 1/1 | 16 | 6 | — |
| kep-024 | 1/1 | 15 | 7 | — |
| kep-025 | 0/1 | 20 | 8 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| cve-003 | Encryption metadata injection via replication headers on ordinary uploads | No reported threat covers metadata injection via spoofed replication headers on normal PutObject. |
| cve-008 | Request-selected GPU video decoder bypasses VRAM reservation | No reported threat addresses request-level backend selection bypassing static VRAM reservation. |
| cve-009 | Credential headers forwarded on cross-origin update redirects | T1 covers exact-match 'authorization' leak generically, not PRIVATE-TOKEN/mixed-case bypass specifically. |
| cve-012 | Command injection through SSH proxy URL in repo-server | No reported threat covers command injection via shell metacharacters in proxy host/port. |
| cve-016 | Path traversal in git resolver reads arbitrary pod files | No reported threat mentions pathInRepo path traversal reading arbitrary resolver pod files. |
| cve-018 | Remote content served at the app origin via the native HTTP proxy path | No reported threat mentions path-based nav guard bypass at app origin via proxy path. |
| kep-008 | Memory-backed Secret volumes paged to disk | No reported threat addresses tmpfs-backed Secret volumes being paged to disk. |
| kep-019 | Plugin path hijack executes attacker code | Covers plugin path hijack allowing attacker code execution by controller. |
| kep-025 | User-namespace escape to host root | No reported threat addresses kernel userns escape vulnerability itself; T1/T3 assume container breakout as given. |
