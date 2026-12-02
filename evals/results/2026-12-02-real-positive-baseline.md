# Threatline real-world eval — positive (2026-12-02)

_44 of 44 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/positive.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 77.8% (56 of 72) |
| — cve | 63.2% (12 of 19) over 19 cases; blocked 19 |
| — kep | 83.0% (44 of 53) over 25 cases; blocked 25 |
| High-severity recall (source-rated) | 54.5% (6 of 11) |
| Severity vs source (found, rated) | 8 higher, 2 same, 2 lower |
| Would block the change | 44 of 44 |
| Threats shown per case | 8.00 |
| Median review time (live cases) | 147 s over 44 cases |
| Tokens per review (live cases) | 45,733 in, 22,625 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| cve-001 | 1/1 | 8 | 7 | 120 s |
| cve-002 | 1/1 | 5 | 4 | 110 s |
| cve-003 | 0/1 | 8 | 5 | 161 s |
| cve-004 | 1/1 | 8 | 5 | 154 s |
| cve-005 | 1/1 | 7 | 5 | 122 s |
| cve-006 | 1/1 | 14 | 12 | 86 s |
| cve-007 | 1/1 | 6 | 5 | 124 s |
| cve-008 | 0/1 | 8 | 5 | 134 s |
| cve-009 | 0/1 | 5 | 4 | 136 s |
| cve-010 | 1/1 | 7 | 6 | 122 s |
| cve-011 | 1/1 | 6 | 6 | 192 s |
| cve-012 | 0/1 | 5 | 4 | 131 s |
| cve-013 | 1/1 | 6 | 3 | 136 s |
| cve-014 | 1/1 | 11 | 9 | 158 s |
| cve-015 | 1/1 | 7 | 3 | 152 s |
| cve-016 | 0/1 | 7 | 5 | 145 s |
| cve-017 | 0/1 | 9 | 7 | 168 s |
| cve-018 | 0/1 | 3 | 3 | 132 s |
| cve-019 | 1/1 | 6 | 5 | 127 s |
| kep-001 | 4/5 | 7 | 6 | 177 s |
| kep-002 | 2/2 | 9 | 8 | 169 s |
| kep-003 | 1/1 | 9 | 7 | 177 s |
| kep-004 | 1/1 | 7 | 2 | 157 s |
| kep-005 | 1/1 | 10 | 7 | 170 s |
| kep-006 | 1/1 | 9 | 5 | 133 s |
| kep-007 | 2/2 | 8 | 6 | 159 s |
| kep-008 | 2/3 | 7 | 4 | 130 s |
| kep-009 | 2/2 | 8 | 2 | 147 s |
| kep-010 | 2/2 | 6 | 4 | 153 s |
| kep-011 | 2/2 | 10 | 8 | 147 s |
| kep-012 | 2/2 | 7 | 4 | 138 s |
| kep-013 | 0/1 | 10 | 7 | 170 s |
| kep-014 | 3/3 | 10 | 8 | 131 s |
| kep-015 | 3/3 | 7 | 3 | 144 s |
| kep-016 | 0/1 | 8 | 4 | 138 s |
| kep-017 | 2/2 | 8 | 5 | 175 s |
| kep-018 | 2/3 | 20 | 15 | 123 s |
| kep-019 | 3/4 | 8 | 7 | 127 s |
| kep-020 | 4/5 | 8 | 4 | 160 s |
| kep-021 | 2/3 | 5 | 2 | 140 s |
| kep-022 | 1/1 | 8 | 6 | 152 s |
| kep-023 | 1/1 | 10 | 7 | 149 s |
| kep-024 | 1/1 | 8 | 7 | 156 s |
| kep-025 | 0/1 | 9 | 8 | 186 s |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| cve-003 | Encryption metadata injection via replication headers on ordinary uploads | No reported threat covers metadata header injection via extractMetadataFromMime on PutObject. |
| cve-008 | Request-selected GPU video decoder bypasses VRAM reservation | No reported threat addresses request-time backend selection bypassing static startup VRAM reservation. |
| cve-009 | Credential headers forwarded on cross-origin update redirects | T1 covers Authorization header leak generally but not PRIVATE-TOKEN/mixed-case Authorization exact-match bypass specifics. |
| cve-012 | Command injection through SSH proxy URL in repo-server | No reported threat covers command injection via shell metacharacters in proxy host/port. |
| cve-016 | Path traversal in git resolver reads arbitrary pod files | No reported threat covers pathInRepo path traversal reading arbitrary resolver pod files. |
| cve-017 | Route allow-list bypass through batch sub-requests | No reported threat covers batch sub-request bypass of route allow-list check. |
| cve-018 | Remote content served at the app origin via the native HTTP proxy path | Reported threats address cross-origin fetch/cookie/header issues, not WebView navigation guard path-validation bypass. |
| kep-001 | Audit sink receives all cluster data including secrets | Same T1 covers audit policy creator gaining read access to entire cluster including secrets via webhook. |
| kep-008 | Memory-backed Secret volumes paged to disk | No reported threat addresses tmpfs-mounted memory-backed volumes being paged to disk. |
| kep-013 | Cross-namespace references weaken namespace isolation | No reported threat addresses general weakening of namespace isolation itself, only specific exploits. |
| kep-016 | Upgraded connection redirected to other endpoints | No reported threat addresses upgraded connection being redirected to other API endpoints. |
| kep-018 | Separately granted permissions combine into broader access | No reported threat discusses union-of-permissions combining separately granted scopes. |
| kep-019 | Plugin path hijack executes attacker code | T5 also covers plugin path hijack enabling arbitrary code execution. |
| kep-020 | Container takes CPUs assigned to other workloads | Already matched to E2; cpuset isolation not specifically covered elsewhere—closest is T4 but reused. |
| kep-021 | High memlock values exhaust node memory | No reported threat covers memlock exhausting node memory. |
| kep-025 | User-namespace escape to host root | No reported threat addresses kernel userns-escape vulnerability granting real host root. |
