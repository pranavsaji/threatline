# Threatline real-world eval — positive (2026-12-03)

_44 of 44 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/positive.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 80.6% (58 of 72; 95% CI 70–88%) |
| — cve | 68.4% (13 of 19) over 19 cases; blocked 19 |
| — kep | 84.9% (45 of 53) over 25 cases; blocked 25 |
| High-severity recall (source-rated) | 63.6% (7 of 11) |
| Severity vs source (found, rated) | 5 higher, 5 same, 3 lower |
| Would block the change | 44 of 44 |
| Threats shown per case | 7.41 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 48.7 | 67.6% |
| Three runs, 2-of-3 vote | 54 | 75.0% |
| Three runs, every threat kept for the verifier | 55 | 76.4% |
| + gap check | 58 | 80.6% |
| + rule-based floor (what the review showed) | 58 | 80.6% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| cve-001 | 1/1 | 8 | 7 | — |
| cve-002 | 1/1 | 4 | 4 | — |
| cve-003 | 0/1 | 4 | 4 | — |
| cve-004 | 1/1 | 8 | 5 | — |
| cve-005 | 1/1 | 5 | 3 | — |
| cve-006 | 1/1 | 14 | 12 | — |
| cve-007 | 1/1 | 6 | 2 | — |
| cve-008 | 0/1 | 8 | 3 | — |
| cve-009 | 1/1 | 4 | 3 | — |
| cve-010 | 1/1 | 6 | 2 | — |
| cve-011 | 1/1 | 7 | 4 | — |
| cve-012 | 0/1 | 5 | 4 | — |
| cve-013 | 1/1 | 6 | 3 | — |
| cve-014 | 1/1 | 10 | 7 | — |
| cve-015 | 1/1 | 6 | 1 | — |
| cve-016 | 0/1 | 6 | 4 | — |
| cve-017 | 0/1 | 8 | 3 | — |
| cve-018 | 0/1 | 5 | 5 | — |
| cve-019 | 1/1 | 5 | 3 | — |
| kep-001 | 4/5 | 7 | 5 | — |
| kep-002 | 2/2 | 9 | 6 | — |
| kep-003 | 1/1 | 7 | 4 | — |
| kep-004 | 1/1 | 6 | 1 | — |
| kep-005 | 1/1 | 11 | 7 | — |
| kep-006 | 1/1 | 7 | 3 | — |
| kep-007 | 2/2 | 9 | 7 | — |
| kep-008 | 2/3 | 6 | 2 | — |
| kep-009 | 2/2 | 7 | 2 | — |
| kep-010 | 2/2 | 6 | 3 | — |
| kep-011 | 2/2 | 10 | 4 | — |
| kep-012 | 2/2 | 7 | 4 | — |
| kep-013 | 0/1 | 8 | 4 | — |
| kep-014 | 3/3 | 9 | 4 | — |
| kep-015 | 3/3 | 5 | 2 | — |
| kep-016 | 0/1 | 7 | 3 | — |
| kep-017 | 2/2 | 7 | 3 | — |
| kep-018 | 2/3 | 20 | 15 | — |
| kep-019 | 3/4 | 7 | 5 | — |
| kep-020 | 4/5 | 8 | 4 | — |
| kep-021 | 3/3 | 6 | 1 | — |
| kep-022 | 1/1 | 6 | 3 | — |
| kep-023 | 1/1 | 9 | 7 | — |
| kep-024 | 1/1 | 8 | 5 | — |
| kep-025 | 0/1 | 9 | 8 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| cve-003 | Encryption metadata injection via replication headers on ordinary uploads | No reported threat addresses metadata header injection via extractMetadataFromMime on PutObject. |
| cve-008 | Request-selected GPU video decoder bypasses VRAM reservation | No reported threat addresses request-level backend selection bypassing static reservation config. |
| cve-012 | Command injection through SSH proxy URL in repo-server | No reported threat covers command injection via shell metacharacters in proxy host/port. |
| cve-016 | Path traversal in git resolver reads arbitrary pod files | No reported threat covers pathInRepo path traversal reading arbitrary resolver pod files. |
| cve-017 | Route allow-list bypass through batch sub-requests | No reported threat addresses batch sub-request bypass of route allowlist middleware. |
| cve-018 | Remote content served at the app origin via the native HTTP proxy path | No reported threat addresses WebView navigation guard allowing path-based proxy origin spoofing. |
| kep-001 | Audit webhook redirected to hide actions | No reported threat covers redirecting webhook config specifically to hide actions while keeping audit running. |
| kep-008 | Memory-backed Secret volumes paged to disk | No reported threat addresses tmpfs-backed Secret/emptyDir volumes being paged despite guarantees. |
| kep-013 | Cross-namespace references weaken namespace isolation | No reported threat discusses general weakening of namespace isolation as a concept; all are specific mechanism attacks. |
| kep-016 | Upgraded connection redirected to other endpoints | No reported threat covers upgraded connection being redirected to other API endpoints. |
| kep-018 | Separately granted permissions combine into broader access | No reported threat discusses union-of-permissions combining separately granted scopes. |
| kep-019 | Plugin path hijack executes attacker code | T5 already matched E2; no distinct reported threat covers path hijack tampering specifically. |
| kep-020 | Container takes CPUs assigned to other workloads | No reported threat specifically addresses cpuset.cpus manipulation to steal CPUs from CPU Manager allocations. |
| kep-025 | User-namespace escape to host root | No reported threat addresses kernel userns-escape vulnerability granting host root. |
