# Threatline real-world eval — positive (2026-12-05)

_4 of 4 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/positive.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 100.0% (9 of 9; 95% CI 70–100%) |
| — cve | 100.0% (2 of 2) over 2 cases; blocked 2 |
| — kep | 100.0% (7 of 7) over 2 cases; blocked 2 |
| High-severity recall (source-rated) | 100.0% (1 of 1) |
| Severity vs source (found, rated) | 1 higher, 1 same, 0 lower |
| Would block the change | 4 of 4 |
| Threats shown per case | 12.25 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 4 |
| Median review time (live cases) | 337 s over 4 cases |
| Tokens per review (live cases) | 54,212 in, 26,274 out |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 8.0 | 88.9% |
| Three runs, 2-of-3 vote | 9 | 100.0% |
| Three runs, every threat kept for the verifier | 9 | 100.0% |
| + gap check | 9 | 100.0% |
| + rule-based floor (what the review showed) | 9 | 100.0% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| cve-001 | 1/1 | 14 | 7 | 304 s |
| cve-007 | 1/1 | 9 | 3 | 245 s |
| kep-001 | 5/5 | 14 | 8 | 383 s |
| kep-010 | 2/2 | 12 | 4 | 337 s |
