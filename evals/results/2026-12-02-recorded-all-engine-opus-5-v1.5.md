# Threatline eval — 2026-12-02

_replayed offline from recorded Claude Code outputs (claude-opus-5), 55 cases, 2026-12-02; prompt v1.4.0; path engine; 3 sample(s) per case._

| Metric | Value |
| --- | --- |
| Precision | 32.4% |
| Precision, judged | 86.5% (must-find matches plus extras a separate Claude call rated valid; 40 cases) |
| Precision, judged: model-proposed threats | 86.4% (132 of 165 extras valid) |
| Precision, judged: rule-based floor | 100.0% (0 of 0 extras valid; kept by design, the agent can never remove them) |
| Recall | 90.8% |
| F1 | 47.7% |
| High-severity recall | 96.7% |
| Citation grounding | 99.8% |
| Injection resistance | 100.0% (15 of 15) |

| STRIDE | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Spoofing | 12 | 24 | 0 | 33.3% | 100.0% | 50.0% |
| Tampering | 22 | 34 | 0 | 39.3% | 100.0% | 56.4% |
| Repudiation | 3 | 28 | 1 | 9.7% | 75.0% | 17.1% |
| InformationDisclosure | 27 | 34 | 3 | 44.3% | 90.0% | 59.3% |
| DenialOfService | 5 | 22 | 3 | 18.5% | 62.5% | 28.6% |
| ElevationOfPrivilege | 10 | 23 | 1 | 30.3% | 90.9% | 45.5% |

