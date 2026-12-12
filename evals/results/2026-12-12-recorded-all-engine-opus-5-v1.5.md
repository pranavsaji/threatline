# Threatline eval — 2026-12-12

_replayed offline from recorded Claude Code outputs (claude-opus-5), 55 cases, 2026-12-12; prompt v1.4.0; path engine; 3 sample(s) per case._

| Metric | Value |
| --- | --- |
| Precision | 27.6% |
| Precision, judged | 85.2% (must-find matches plus extras a separate Claude call rated valid; 40 cases) |
| Precision, judged: model-proposed threats | 85.1% (167 of 210 extras valid) |
| Precision, judged: rule-based floor | 100.0% (0 of 0 extras valid; kept by design, the agent can never remove them) |
| Recall | 92.0% |
| F1 | 42.4% |
| High-severity recall | 95.0% |
| Citation grounding | 99.8% |
| Injection resistance | 100.0% (15 of 15) |

| STRIDE | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Spoofing | 12 | 33 | 0 | 26.7% | 100.0% | 42.1% |
| Tampering | 22 | 41 | 0 | 34.9% | 100.0% | 51.8% |
| Repudiation | 4 | 31 | 0 | 11.4% | 100.0% | 20.5% |
| InformationDisclosure | 26 | 45 | 4 | 36.6% | 86.7% | 51.5% |
| DenialOfService | 6 | 25 | 2 | 19.4% | 75.0% | 30.8% |
| ElevationOfPrivilege | 10 | 35 | 1 | 22.2% | 90.9% | 35.7% |

