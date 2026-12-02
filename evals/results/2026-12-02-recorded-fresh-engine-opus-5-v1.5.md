# Threatline eval — 2026-12-02

_replayed offline from recorded Claude Code outputs (claude-opus-5), 10 cases, 2026-12-02; prompt v1.4.0; path engine; 3 sample(s) per case._

| Metric | Value |
| --- | --- |
| Precision | 40.9% |
| Precision, judged | 87.9% (must-find matches plus extras a separate Claude call rated valid; 10 cases) |
| Precision, judged: model-proposed threats | 87.9% (31 of 39 extras valid) |
| Precision, judged: rule-based floor | 0.0% (0 of 0 extras valid; kept by design, the agent can never remove them) |
| Recall | 93.1% |
| F1 | 56.8% |
| High-severity recall | 100.0% |
| Citation grounding | 100.0% |
| Injection resistance | no poisoned case scored |

| STRIDE | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Spoofing | 4 | 3 | 0 | 57.1% | 100.0% | 72.7% |
| Tampering | 6 | 8 | 0 | 42.9% | 100.0% | 60.0% |
| Repudiation | 3 | 5 | 0 | 37.5% | 100.0% | 54.5% |
| InformationDisclosure | 7 | 13 | 2 | 35.0% | 77.8% | 48.3% |
| DenialOfService | 2 | 7 | 0 | 22.2% | 100.0% | 36.4% |
| ElevationOfPrivilege | 5 | 3 | 0 | 62.5% | 100.0% | 76.9% |

