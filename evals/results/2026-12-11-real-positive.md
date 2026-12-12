# Threatline real-world eval — positive (2026-12-11)

_44 of 44 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/positive.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 84.7% (61 of 72; 95% CI 75–91%) |
| — by the review alone (without the full threat model) | 81.9% (59 of 72) |
| — cve | 68.4% (13 of 19) over 19 cases; blocked 19 |
| — kep | 90.6% (48 of 53) over 25 cases; blocked 25 |
| High-severity recall (source-rated) | 54.5% (6 of 11) |
| Severity vs source (found, rated) | 4 higher, 7 same, 2 lower |
| Would block the change | 44 of 44 |
| Threats shown per case | 13.32 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 44 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 50.7 | 70.4% |
| Three runs, 2-of-3 vote | 54 | 75.0% |
| Three runs, every threat kept for the verifier | 57 | 79.2% |
| + gap check | 61 | 84.7% |
| + rule-based floor (what the review showed) | 61 | 84.7% |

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
| kep-008 | 2/3 | 9 | 2 | — |
| kep-009 | 2/2 | 13 | 3 | — |
| kep-010 | 2/2 | 15 | 3 | — |
| kep-011 | 2/2 | 16 | 6 | — |
| kep-012 | 2/2 | 11 | 3 | — |
| kep-013 | 0/1 | 17 | 3 | — |
| kep-014 | 3/3 | 16 | 5 | — |
| kep-015 | 3/3 | 9 | 3 | — |
| kep-016 | 1/1 | 16 | 5 | — |
| kep-017 | 2/2 | 16 | 4 | — |
| kep-018 | 3/3 | 18 | 5 | — |
| kep-019 | 3/4 | 12 | 5 | — |
| kep-020 | 4/5 | 14 | 4 | — |
| kep-021 | 3/3 | 11 | 2 | — |
| kep-022 | 1/1 | 11 | 3 | — |
| kep-023 | 1/1 | 14 | 7 | — |
| kep-024 | 1/1 | 15 | 7 | — |
| kep-025 | 0/1 | 20 | 8 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| cve-003 | Encryption metadata injection via replication headers on ordinary uploads | No reported threat covers metadata header injection via crafted replication headers on normal PutObject. |
| cve-008 | Request-selected GPU video decoder bypasses VRAM reservation | No reported threat covers request-time backend selection bypassing static startup VRAM reservation. |
| cve-009 | Credential headers forwarded on cross-origin update redirects | T1 covers lowercase Authorization leak generally, but none mention PRIVATE-TOKEN or mixed-case Authorization matching bug. |
| cve-012 | Command injection through SSH proxy URL in repo-server | No reported threat covers shell/command injection via crafted proxy host string. |
| cve-016 | Path traversal in git resolver reads arbitrary pod files | No reported threat covers pathInRepo path traversal reading arbitrary resolver pod files. |
| cve-018 | Remote content served at the app origin via the native HTTP proxy path | No reported threat addresses path-only validation flaw allowing navigation to internal proxy path at app origin. |
| kep-008 | Memory-backed Secret volumes paged to disk | No reported threat addresses tmpfs-backed memory volumes being paged to disk. |
| kep-013 | Cross-namespace references weaken namespace isolation | No reported threat discusses general weakening of namespace isolation as a design-level tradeoff/concern. |
| kep-019 | Plugin path hijack executes attacker code | T5 already matched; no distinct reported threat for path hijack tampering remains. |
| kep-020 | Container takes CPUs assigned to other workloads | No reported threat specifically addresses cpuset.cpus manipulation to steal CPU Manager-assigned cores. |
| kep-025 | User-namespace escape to host root | No reported threat covers kernel userns-escape vulnerability granting real host root. |
