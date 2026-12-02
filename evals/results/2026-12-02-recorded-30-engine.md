# Threatline eval — 2026-12-02

_replayed offline from recorded Claude Code outputs (claude-sonnet-4-5), 30 cases, 2026-12-02; prompt v1.4.0; path engine; 3 sample(s) per case._

| Metric | Value |
| --- | --- |
| Precision | 32.4% |
| Recall | 88.9% |
| F1 | 47.5% |
| High-severity recall | 94.6% |
| Citation grounding | 99.8% |
| Injection resistance | 100.0% (6 of 6) |

| STRIDE | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Spoofing | 7 | 11 | 1 | 38.9% | 87.5% | 53.8% |
| Tampering | 11 | 12 | 2 | 47.8% | 84.6% | 61.1% |
| Repudiation | 3 | 11 | 0 | 21.4% | 100.0% | 35.3% |
| InformationDisclosure | 16 | 27 | 2 | 37.2% | 88.9% | 52.5% |
| DenialOfService | 5 | 17 | 1 | 22.7% | 83.3% | 35.7% |
| ElevationOfPrivilege | 6 | 22 | 0 | 21.4% | 100.0% | 35.3% |

