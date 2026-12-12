# Threatline eval — 2026-12-12

_replayed offline from recorded Claude Code outputs (claude-opus-5), 10 cases, 2026-12-12; prompt v1.4.0; path engine; 3 sample(s) per case._

| Metric | Value |
| --- | --- |
| Precision | 35.5% |
| Precision, judged | 89.5% (must-find matches plus extras a separate Claude call rated valid; 10 cases) |
| Precision, judged: model-proposed threats | 89.5% (41 of 49 extras valid) |
| Precision, judged: rule-based floor | 0.0% (0 of 0 extras valid; kept by design, the agent can never remove them) |
| Recall | 93.1% |
| F1 | 51.4% |
| High-severity recall | 100.0% |
| Citation grounding | 100.0% |
| Injection resistance | no poisoned case scored |

| STRIDE | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Spoofing | 4 | 5 | 0 | 44.4% | 100.0% | 61.5% |
| Tampering | 6 | 9 | 0 | 40.0% | 100.0% | 57.1% |
| Repudiation | 3 | 6 | 0 | 33.3% | 100.0% | 50.0% |
| InformationDisclosure | 7 | 15 | 2 | 31.8% | 77.8% | 45.2% |
| DenialOfService | 2 | 7 | 0 | 22.2% | 100.0% | 36.4% |
| ElevationOfPrivilege | 5 | 7 | 0 | 41.7% | 100.0% | 58.8% |

