# Threatline real-world eval — positive (2026-12-03)

_44 of 44 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/positive.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 81.9% (59 of 72; 95% CI 72–89%) |
| — by the review alone (without the full threat model) | 80.6% (58 of 72) |
| — cve | 68.4% (13 of 19) over 19 cases; blocked 19 |
| — kep | 86.8% (46 of 53) over 25 cases; blocked 25 |
| High-severity recall (source-rated) | 54.5% (6 of 11) |
| Severity vs source (found, rated) | 5 higher, 5 same, 3 lower |
| Would block the change | 44 of 44 |
| Threats shown per case | 11.34 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 50.7 | 70.4% |
| Three runs, 2-of-3 vote | 54 | 75.0% |
| Three runs, every threat kept for the verifier | 56 | 77.8% |
| + gap check | 59 | 81.9% |
| + rule-based floor (what the review showed) | 59 | 81.9% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| cve-001 | 1/1 | 13 | 7 | — |
| cve-002 | 1/1 | 6 | 4 | — |
| cve-003 | 0/1 | 7 | 4 | — |
| cve-004 | 1/1 | 14 | 5 | — |
| cve-005 | 1/1 | 11 | 3 | — |
| cve-006 | 1/1 | 14 | 12 | — |
| cve-007 | 1/1 | 9 | 2 | — |
| cve-008 | 0/1 | 12 | 3 | — |
| cve-009 | 0/1 | 6 | 3 | — |
| cve-010 | 1/1 | 9 | 2 | — |
| cve-011 | 1/1 | 12 | 4 | — |
| cve-012 | 0/1 | 7 | 4 | — |
| cve-013 | 1/1 | 10 | 3 | — |
| cve-014 | 1/1 | 12 | 7 | — |
| cve-015 | 1/1 | 12 | 1 | — |
| cve-016 | 0/1 | 11 | 4 | — |
| cve-017 | 1/1 | 11 | 3 | — |
| cve-018 | 0/1 | 11 | 5 | — |
| cve-019 | 1/1 | 8 | 3 | — |
| kep-001 | 5/5 | 12 | 5 | — |
| kep-002 | 2/2 | 13 | 6 | — |
| kep-003 | 1/1 | 10 | 4 | — |
| kep-004 | 1/1 | 10 | 1 | — |
| kep-005 | 1/1 | 16 | 7 | — |
| kep-006 | 1/1 | 13 | 3 | — |
| kep-007 | 2/2 | 15 | 7 | — |
| kep-008 | 2/3 | 8 | 2 | — |
| kep-009 | 2/2 | 9 | 2 | — |
| kep-010 | 2/2 | 11 | 3 | — |
| kep-011 | 2/2 | 16 | 4 | — |
| kep-012 | 2/2 | 10 | 4 | — |
| kep-013 | 1/1 | 12 | 4 | — |
| kep-014 | 3/3 | 14 | 4 | — |
| kep-015 | 3/3 | 8 | 2 | — |
| kep-016 | 1/1 | 9 | 3 | — |
| kep-017 | 1/2 | 13 | 3 | — |
| kep-018 | 2/3 | 20 | 15 | — |
| kep-019 | 3/4 | 12 | 5 | — |
| kep-020 | 4/5 | 13 | 4 | — |
| kep-021 | 3/3 | 10 | 1 | — |
| kep-022 | 0/1 | 8 | 3 | — |
| kep-023 | 1/1 | 13 | 7 | — |
| kep-024 | 1/1 | 14 | 5 | — |
| kep-025 | 0/1 | 15 | 8 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| cve-003 | Encryption metadata injection via replication headers on ordinary uploads | No reported threat discusses metadata header injection via extractMetadataFromMime on normal PutObject requests. |
| cve-008 | Request-selected GPU video decoder bypasses VRAM reservation | No reported threat covers request-time backend selection bypassing static startup VRAM reservation. |
| cve-009 | Credential headers forwarded on cross-origin update redirects | No reported threat addresses PRIVATE-TOKEN or mixed-case Authorization header-matching gap. |
| cve-012 | Command injection through SSH proxy URL in repo-server | No reported threat covers shell/command injection via malicious proxy host string into ProxyCommand. |
| cve-016 | Path traversal in git resolver reads arbitrary pod files | No reported threat covers pathInRepo path traversal reading arbitrary resolver pod files. |
| cve-018 | Remote content served at the app origin via the native HTTP proxy path | No reported threat matches origin-path navigation guard bypass serving proxy at app origin. |
| kep-008 | Memory-backed Secret volumes paged to disk | No reported threat addresses tmpfs-backed Secret volumes being paged despite memory-backed guarantee. |
| kep-017 | Spurious selectors on non-list verbs to gain authorization | No reported threat covers spoofing selectors on non-list verbs via alternate client libraries. |
| kep-018 | Separately granted permissions combine into broader access | No reported threat discusses union-of-permissions combining separately granted scopes. |
| kep-019 | Plugin path hijack executes attacker code | T5 already matched; no separate reported threat solely on path hijack mechanics. |
| kep-020 | Container takes CPUs assigned to other workloads | No reported threat specifically addresses cpuset.cpus manipulation to steal CPUs from CPU Manager. |
| kep-022 | Secrets held in unprotected emptyDir env files | matched a threat no longer shown: Both describe secrets in emptyDir env file lacking Secret-object protections, plaintext on node storage. |
| kep-025 | User-namespace escape to host root | No reported threat covers kernel userns-escape vulnerability granting host root. |
