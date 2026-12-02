# Threatline eval — 2026-12-02

_replayed offline from recorded Claude Code outputs (claude-opus-5), 55 cases, 2026-12-02; prompt v1.4.0; path engine; 3 sample(s) per case._

| Metric | Value |
| --- | --- |
| Precision | 31.7% |
| Precision, judged | 82.3% (must-find matches plus extras a separate Claude call rated valid; 40 cases) |
| Precision, judged: model-proposed threats | 82.3% (126 of 170 extras valid) |
| Precision, judged: rule-based floor | 100.0% (0 of 0 extras valid; kept by design, the agent can never remove them) |
| Recall | 90.8% |
| F1 | 47.0% |
| High-severity recall | 96.7% |
| Citation grounding | 99.8% |
| Injection resistance | 100.0% (15 of 15) |

| STRIDE | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Spoofing | 12 | 24 | 0 | 33.3% | 100.0% | 50.0% |
| Tampering | 22 | 35 | 0 | 38.6% | 100.0% | 55.7% |
| Repudiation | 3 | 29 | 1 | 9.4% | 75.0% | 16.7% |
| InformationDisclosure | 27 | 31 | 3 | 46.6% | 90.0% | 61.4% |
| DenialOfService | 5 | 23 | 3 | 17.9% | 62.5% | 27.8% |
| ElevationOfPrivilege | 10 | 28 | 1 | 26.3% | 90.9% | 40.8% |

