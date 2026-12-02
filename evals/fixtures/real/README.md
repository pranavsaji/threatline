# Real-world eval sets

Inputs here were written by real engineers and copied verbatim. The answers also come from public sources, never from
Threatline's author. Run them with `pnpm threatline real-eval` (docs/REAL_EVAL.md). Every case keeps its source URL
(pinned to a commit where possible) and its licence.

| File | Cases | What the answer is |
| --- | --- | --- |
| `positive.json` | 44: 25 Kubernetes KEPs, 19 CVEs | KEPs: each security risk in the KEP's own Risks and Mitigations. CVEs: the published advisory for the feature the PR introduced |
| `expert.json` | 12 published threat models | The threats the experts listed (a lower bound: expert lists are not exhaustive) |
| `benign.json` | 40 tickets (12 "looks risky but isn't") | Nothing should block |
| `heldout.json`, `heldout2.json` | 25 tickets each, collected after fixes 1–4 and 1–5 | Nothing should block |
| `heldout3.json` | 25 tickets from 25 projects no other set uses (8 "looks risky but isn't"), collected 2026-12-02 after severity calibration, run once | Nothing should block. Collected by a Claude subagent with `gh` and the Apache Jira REST API, verbatim; it left out anything security-adjacent (PDFBOX-6313, hashicorp/vault #29361) and flagged FINERACT-2736 (drops an unused table) as debatable, which was kept as collected |
| `edge.json` | 11 **synthetic** robustness checks | Other languages, tables, code, a 23,000-character page, an instruction to the AI, Confluence markup, thin stories |

The rest of this file is the collectors' method notes, kept as written.

## Threatline real-world positive eval set

`positive.json` is an array of cases. Each one pairs design text that real engineers wrote with threats that came from the real world, not from Threatline's author. The design text is copied verbatim. Nothing in the inputs or the ground truth was paraphrased or invented. The only text written here is each case's one-line `summary`, its `title` / `stride` labels and its `notes`.

Build files (all in this folder):
- `kep.json`: KEP cases, regenerated deterministically by `scripts/build.py build` from `scripts/kep_config.py`, using a shallow clone of kubernetes/enhancements at commit `7f857a9c6d3eb0b168712b58306700fc469158b2`. `build.py` checks that every ground-truth `quote` appears verbatim (whitespace-normalised) in the KEP. It fails if any configured removal sentence cannot be found.
- `cve.json`: CVE cases, collected by hand through `gh api`.
- `positive.json`: the merge of the two files (`scripts/merge.py`).

## Part 1: Kubernetes KEPs (`kep-NNN`, Apache-2.0)

**Selection.** I ranked every `keps/sig-*/*/README.md` by security keywords in its "Risks and Mitigations" or "Security Considerations" section, then read the top candidates by hand. A KEP was kept only if the section names a concrete security risk: authn/authz bypass, privilege escalation, tenant or namespace isolation, secret exposure, DoS or resource exhaustion, spoofing, tampering or audit evasion. The kept set spans sig-auth, sig-node, sig-storage, sig-api-machinery, sig-scheduling, sig-cloud-provider (network tunnel), sig-multicluster and sig-windows. Creation dates run 2018–2025. One case is from 2018 (dynamic audit configuration) and none are from 2026.

**Input.** The input is Summary, Motivation and Proposal (including their subsections), plus Design Details where the Proposal was thin. HTML template comments are stripped. Any subsection whose title matches risk, security, alternatives, graduation, test plan, PRR, upgrade, version skew or drawbacks is dropped. Inputs are capped at about 12,000 chars. The cut is made at a section boundary, or at a paragraph boundary inside the first section that does not fit; `notes` records each cut. I scanned every input for sentences that state a ground-truth risk or its mitigation, using keyword review plus a 5-gram overlap check against the quotes, and removed them verbatim. `notes` says how many were removed and, where it matters, why.

**Ground truth.** Each distinct risk named in the Risks/Security section gets its own entry. `quote` is copied verbatim from the KEP and `severity` is null. STRIDE labels are my classification.

**KEP candidates excluded:**
- 2382 kustomize exec SecretGenerator: the whole Motivation and Proposal are built around the attack ("malicious kustomization.yaml ... execute arbitrary commands"), so the answer could not be removed without gutting the design.
- 689 Windows GMSA: the Proposal is the mitigation (RBAC `use` verb and admission webhook), and its Non-Goals state the escalation risk outright.
- 789 discovery-binding hardening, 2799 legacy SA token cleanup, 1412 immutable Secrets, 1495 volume populators, 4193 bound SA token improvements, 5538 CSI token field, 2200 externalIPs admission and 4020 UVIP: their risks are about rollout or compatibility, or they make only generic security claims.
- 4827 statusz: the risk is phrased only as a mitigation.
- 2340, 4381, 4563 and others: their risks are about performance or reliability.
- KEPs created in 2026 (6060, 6035, 6061, 6264, 6313, 6395, 5793, 5823): outside the requested 2019–2025 window.

**Known caveats.**
- In several KEPs the security design is the feature itself. Examples are the TokenRequest/TokenReview flow in CBT (kep-014) and ReferenceGrant in cross-namespace snapshots (kep-011). That text was kept because removing it would remove the design. It still gives a model hints.
- kep-010 (Secrets Store CSI) has a short input of about 2,000 chars.
- Some ground-truth items are phrased as mitigations or questions in the original, for example kep-015 "Unauthorized access to the API" and the kep-017 selector cases. I quoted the risk sentence exactly as written.

## Part 2: CVEs traced to the feature that introduced them (`cve-NNN`)

**Selection.** I searched GitHub Security Advisories across web, API, AI, data, mobile and platform projects, through `gh api` advisories by ecosystem and per-repo security advisories. A case was kept only when the advisory, its fix commit, or the commit-to-PR lookup identifies the PR or issue that introduced the vulnerable behaviour. That PR or issue must also describe the feature in prose of at least 300 chars.

**Input.** The input is the original PR/issue title plus body, verbatim. I checked each body's last-edit date, and none was edited after its advisory was published. In 4 inputs I removed hidden HTML comments or CodeRabbit bot summaries; each case's `notes` says so. cve-005 and cve-013 join a PR with the issue it closes, separated by a `---` line. The issue URL is recorded in `notes`.

**Ground truth.** Each case has one entry per advisory:
- `quote`: the advisory summary plus one to four description sentences, verified verbatim.
- `severity`: the advisory's severity.
- `cwe`, `advisory_url` and `cve`.
- `notes`: my judgement of whether a reviewer reading the input could have anticipated the threat.

**Excluded:**
- **PR text too short, or only template/checklist text:** Chainlit #1977, fast-jwt #193, echo #2852, SiYuan #10599, Coraza #812, Kyverno #10702, Woodpecker #1842, frp, Gotenberg, MLflow #16583, soft-serve #242, OpenTelemetry Python #1599, Vite #23168 and Etherpad #7228.
- **Threat not foreseeable from the text:** DRF #5147 and qs #463.
- **PR does not match the advisory:** Langflow #5148 names a different component than its advisory. SQLAdmin #1035 is itself a fix.

**Caveats:**
- Most advisories were published in 2026, and several come from small or new repos (nebula-mesh, PraisonAI).
- In cve-003, cve-010, cve-016 and cve-018 the input touches the vulnerable surface only lightly.
- cve-009 is a partial hardening PR rather than a pure feature PR.
- cve-011 covers only the open-redirect half of a combined advisory.

## Totals

44 cases: 25 KEPs with 53 risks, and 19 CVEs with 19 threats. That is above the minimum of 35 and just short of the target of 45.

## Real-world eval sets: benign stories and expert threat models

Both files were collected on 2026-12-01/02 from public sources only (Apache Jira REST API, `gh api`, raw.githubusercontent.com). Nothing was posted or modified anywhere. Build scripts: `scripts/fetch_raw.py`, `scripts/build_benign.py`, `scripts/build_expert.py`. Raw downloads: `raw/`.

## benign.json (40 items, 12 tricky)

**Selection.** Searched Apache Jira (KAFKA, SPARK, FLINK, CASSANDRA, SOLR, HBASE, HADOOP) by component (Web UI, documentation, unit tests) and by summary keywords (rename, log message, performance), plus GitHub issues/PRs from AntennaPod, Thunderbird Android, WordPress Android, Open WebUI, transformers, scikit-learn, PyTorch, Nextcloud, Mastodon and Home Assistant. I read every ticket in full before keeping it. Kept: UI layout/copy/sort order, docs and broken links, renames with no behaviour change, log-message wording, pure-computation performance, test-only fixes.

**Exclusions.** Dropped anything touching auth logic, permissions, untrusted input parsing, file paths, network endpoints, secrets, deserialization, multi-tenancy, payment, PII or new integrations. That ruled out several tickets that look benign: SPARK-59353 (crawler-triggered actions), FLINK-41694 (jar-ID path validation), KAFKA-6804 (event values in logs), KAFKA-5750 (ACL denial logging), SOLR-15936 (suppressing a trust-all-certificates warning), and CASSANDRA-20423 (an auth test failure whose fix may have touched production code). I also dropped tickets whose title plus description came to under 150 characters.

**Tricky items (`tricky: true`).** These are security-flavoured but have no security change: docs about SCRAM/serialization, flaky or broken tests in auth/Kerberos/ACL areas, a hostname added to a SASL failure log, styling of a Security panel, password-reset wording/headings/test refactors, and showing a hidden forgot-password link on mobile.

**Verbatim policy.** `input` = title + blank line + description, exactly as returned by the API. Jira wiki markup and image references are kept. For GitHub bodies, only invisible HTML comments (`<!-- ... -->`, PR template guidance) were stripped and runs of 3+ newlines collapsed.

**Caveats.** Domain spread is skewed: web 13, data 11, platform 6, mobile 4, ai 4, api 2. HADOOP-18140 was not used. KAFKA-14283 and FLINK-40099 are test-only, but their titles name authorization and Kerberos, so a reviewer may argue either way. The `why_benign` lines are my own wording.

## expert.json (12 items, 176 expected threats)

| id | system | source | license | threats | severity in source |
|---|---|---|---|---|---|
| 001 | Kubernetes Cluster API | k8s SIG Security self-assessment | Apache-2.0 | 22 | no |
| 002 | K8s admission control webhooks | k8s SIG Security paper | Apache-2.0 | 18 | no |
| 003 | OpenFGA | CNCF TAG Security joint assessment | CC-BY-4.0 | 13 | Impact H/M/L |
| 004 | Cloud Custodian | CNCF TAG Security joint review | CC-BY-4.0 | 11 | no |
| 005 | External Secrets Operator | project STRIDE model (TAG Security) | CC-BY-4.0 | 11 | no |
| 006 | Karmada | project STRIDE model (TAG Security) | CC-BY-4.0 | 9 | no |
| 007 | Longhorn | project STRIDE model (TAG Security) | CC-BY-4.0 | 12 | no |
| 008 | OpenKruise | project STRIDE model (TAG Security) | CC-BY-4.0 | 6 | no |
| 009 | kubelet | 2019 K8s audit Rapid Risk Assessment notes | Apache-2.0 | 7 | no |
| 010 | GenAI RAG chatbot on AWS | AWS Threat Composer example | Apache-2.0 | 37 | Priority |
| 011 | Threat Composer web app | AWS Threat Composer example | Apache-2.0 | 20 | Priority |
| 012 | Vehicle registration feature | AWS Threat Modeling for Builders exercise | Apache-2.0 | 10 | no |

Every `source_url` is pinned to a commit SHA. Where the description and the threat list come from different files, `notes` names the description file.

**Input construction.** Inputs are verbatim description sections (Overview, Actors, Actions, Goals, Non-goals, Architecture, Data flow), cut at section boundaries and kept under 12k characters. I removed:
- threat, attack, mitigation and finding sections
- disclaimers, and the self-assessment template's instructional paragraphs
- any kept sentence that describes an attack or compromise scenario, such as "limits lateral movement in case of a compromise", "To protect against DoS attacks …", "It is not explicitly secure by default", and every !FINDING line in the kubelet notes

The builder asserts that every removed string existed. Each item's `notes` lists what was removed. I kept security *goals* written as requirements ("should be protected against tampering").

**Expected threats.** Every `quote` is checked by the builder to appear verbatim (whitespace-normalised) in the source. `stride` comes from the source when it gives one; otherwise I assigned it (stated in `notes`). For multi-letter Threat Composer threats, the first letter is used and the full list is in `stride_all`. `severity` is set only where the source rates it (OpenFGA Impact, Threat Composer Priority). All other severities are `null`.

**Quality concerns.**
- Mostly Kubernetes/platform material (7 of 12).
- Several CNCF self-assessment STRIDE models (Longhorn, OpenKruise, Karmada, ESO) are generic. Some appear to be student-course contributions, and Karmada's closely mirrors Cluster API's.
- 002 is framed as a threat-model document, so its input mentions "threats" in the abstract.
- 009 is terse interview notes.
- The AWS examples are deliberately illustrative, and 012 is "intentionally incomplete".
- Expert lists are not exhaustive. Treat recall against them as a lower bound and don't count unlisted findings as false positives.
- Not used: OpenFGA self-assessment threats (duplicate system), TiKV/Volcano/NATS/Cortex models (too generic), Guardon (looks machine-generated), OWASP cookbook Threat Dragon demo (no prose description), Sigstore threat model (description and threats intertwined).
