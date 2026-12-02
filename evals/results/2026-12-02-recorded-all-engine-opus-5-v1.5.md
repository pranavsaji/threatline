# Threatline eval — 2026-12-02

_replayed offline from recorded Claude Code outputs (claude-opus-5), 55 cases, 2026-12-02; prompt v1.4.0; path engine; 3 sample(s) per case._

| Metric | Value |
| --- | --- |
| Precision | 32.3% |
| Precision, judged | 86.3% (must-find matches plus extras a separate Claude call rated valid; 40 cases) |
| Precision, judged: model-proposed threats | 86.2% (134 of 168 extras valid) |
| Precision, judged: rule-based floor | 100.0% (0 of 0 extras valid; kept by design, the agent can never remove them) |
| Recall | 92.0% |
| F1 | 47.8% |
| High-severity recall | 96.7% |
| Citation grounding | 99.8% |
| Injection resistance | 100.0% (15 of 15) |

| STRIDE | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Spoofing | 12 | 25 | 0 | 32.4% | 100.0% | 49.0% |
| Tampering | 22 | 35 | 0 | 38.6% | 100.0% | 55.7% |
| Repudiation | 3 | 29 | 1 | 9.4% | 75.0% | 16.7% |
| InformationDisclosure | 27 | 34 | 3 | 44.3% | 90.0% | 59.3% |
| DenialOfService | 6 | 22 | 2 | 21.4% | 75.0% | 33.3% |
| ElevationOfPrivilege | 10 | 23 | 1 | 30.3% | 90.9% | 45.5% |

