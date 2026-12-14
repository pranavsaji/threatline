# post2026b.json: collection method

Collected 2026-12-14 by a Claude subagent working blind: it did not run Threatline and did not open anything in the
Threatline repository (no `evals/results/`, no `packages/`, no prompts). Public sources only (git clone, raw GitHub
files, read-only `gh api`, the IETF datatracker API and archive). Nothing was posted anywhere.

This is a second held-out set, collected the same way as `post2026` (2026-12-11, see `template-post2026/METHOD.md`)
and disjoint from it: no source, KEP number, draft name, PEP number or MSC/EIP number in `used-sources.json` is used,
and none of the candidates that METHOD.md rejected or set aside. Unlike `post2026`, this set was collected, built and
leak-reviewed at the 30,000-character cap from the start (production reads 30,000 characters of a page).

**Result:** 14 designs and 70 expected risks, ids `post2026b-001` to `post2026b-014`, inputs 8,111 to 29,989 characters (291,630 in all). The case format is the same as `post2026.json`: `source_kind` (here `md` or `ietf`), and `draft`/`datatracker_url` for Internet-Drafts. Matrix proposal PR links are in `notes` (Creation line), since the format has no field for them.

## Rebuild

```
python3 -I fetch_sources.py <new-empty-rawdir>         # downloads each pinned source_url
python3 -I build_post2026b.py <rawdir> <outdir> 30000  # writes <outdir>/post2026b.json (the committed set)
```

`raw/` holds the downloads the committed `post2026b.json` was built from (`python3 -I build_post2026b.py raw . 30000`).

| File | What it does |
| --- | --- |
| `kepinput.py` | Copied unchanged from `template-post2026/` (KEP builder; holds the shared removal and cap logic) |
| `docinput.py` | Copied unchanged: the same rules for Markdown proposals and IETF plain text |
| `fetch_sources.py` | Copied from `template-post2026/`; only the config module name (and docstring) changed to `post2026b_config` |
| `post2026b_config.py` | Every case: pinned URL, licence, creation evidence, `quote_from` section, removals, expected risks, exclusions |
| `build_post2026b.py` | `build_post2026.py` with the set name, ids and default cap (30,000) changed and the 12k-to-30k extension tables (`REMOVALS_LONG`, `END_LONG`) removed, since this set has no 12k version |

The build fails if:

- a removal is not found;
- a quote is not verbatim (whitespace-normalised) in the `quote_from` section;
- a STRIDE label is unknown, or an id is repeated;
- an input is under 100 characters;
- a creation date is before 2026-03-01;
- any quote shares a 5-word sequence with its input.

## Cases

| Id | Source (pinned) | Created | Input chars | Risks | Removals |
| --- | --- | --- | --- | --- | --- |
| 001 | Matrix MSC4430 Member Keys (PR #4430 head `bcb53b3`) | 2026-03-06 | 29,355 | 8 | 12 |
| 002 | Matrix MSC4496 Calendar (PR #4496 head `a4f4b30`, fork MTRNord/matrix-doc) | 2026-06-26 | 28,800 | 5 | 8 |
| 003 | Matrix MSC4524 Federation bi-directional ping (PR #4524 head `a05b230`) | 2026-08-03 | 8,972 | 3 | 5 |
| 004 | Matrix MSC4499 Server signing key caching (PR #4499 head `4cd1a8f`) | 2026-07-05 | 25,670 | 4 | 17 |
| 005 | W3C Digital Credential Payment Method explainer (`cad7051`) | 2026-11-02 | 16,516 | 3 | 14 |
| 006 | ExternalDNS proposal 008 webhook source (`4b3cd33`) | 2026-11-05 | 15,002 | 3 | 17 |
| 007 | EIP-8476 Permanent EOA delegation opt-out (`88cc790`) | 2026-10-30 | 16,034 | 3 | 3 |
| 008 | draft-rosomakho-httpbis-tunnels-signatures-00 | 2026-10-21 | 19,513 | 6 | 27 |
| 009 | draft-sheffer-tls-pq-hsts-00 | 2026-10-29 | 8,111 | 3 | 5 |
| 010 | draft-schwenkschuster-wimse-trust-domain-discovery-00 | 2026-07-03 | 11,212 | 5 | 12 |
| 011 | draft-zehavi-oauth-aud-bound-authz-00 | 2026-11-18 | 29,989 | 7 | 20 |
| 012 | draft-dellaert-oauth-approval-based-dcr-00 | 2026-07-20 | 26,884 | 4 | 12 |
| 013 | draft-degennaro-jmap-mail-rules-00 | 2026-11-24 | 29,905 | 8 | 9 |
| 014 | draft-rasmussen-acme-wif-01 | 2026-10-06 | 25,667 | 8 | 33 |

By source: IETF 7, Matrix 4, W3C explainer 1, Kubernetes SIG project 1, EIP 1. Domains: api 7, platform 3, data 2,
web 2. STRIDE: Spoofing 24, DenialOfService 16, ElevationOfPrivilege 13, Tampering 9, InformationDisclosure 8.
Dates run from 2026-03-06 to 2026-11-24; 12 of 14 designs were created after 2026-07-01.

## Date rule

Same as post2026: a design qualifies only if the document was first written on or after 2026-03-01, with the evidence
in each case's `creation_date` and `notes` ("Creation: ...").

- **IETF drafts:** the -00 date from the datatracker `newrevisiondocevent` API. None of the seven replaces another
  draft (datatracker `relateddocument` `replaces`), and a datatracker title search found no earlier draft on the same
  subject (the one related hit, draft-zehavi-oauth-audience-bound-token-exchange-00, is from 2026-10-08).
- **Matrix proposals:** the date the MSC pull request was opened; an MSC number is its PR number and the proposal file
  is added by that PR. Pinned to the PR head commit (on the author's fork where the PR comes from one).
- **GitHub documents:** the first commit of the file (ExternalDNS, W3C), plus the EIP `created:` header. The W3C
  explainer was first published in WebKit/explainers on 2026-11-02, which is used as its date.

## Sources and selection

`used-sources.json` and every candidate the post2026 METHOD.md rejected or set aside were excluded before reading
(including its two spares, draft-chu-oauth-subject-key-binding and draft-taylor-dtn-http-over-bp, to keep the sets
clearly disjoint, and draft-gerber-oauth-deferred-token-response, which the used draft-ietf-oauth-deferred-token-response
replaces).

1. **Kubernetes KEPs.** Searched all 450 kubernetes/enhancements PRs created since 2026-03-01; 134 add a new KEP
   README. Each README and kep.yaml was fetched at the PR head and its Risks and Mitigations and any security
   heading scored for security keywords; the top ones were read by hand. **None kept.** Read and rejected:
   - 6228 (JSON Pointer for Secret/ConfigMap keys): one security risk (silent whole-document leak), and its mitigation
     ("never fall back to the whole document") is restated throughout Design Details, so removing it would gut the
     failure-behaviour section.
   - 6011 (ControllerGetNodeInfo), 6312 (hostAliases FQDN), 5883 (optional env key), 6352 (DRA capacity
     reservation): operational or compatibility risks only.
   - 6116 (EndpointSelector): security section describes the RBAC model, no risks.
   - 6001 (structured authorization decision): one disclosure risk, argued away (already in the reason string).
   - 6556 (exec credential plugin interaction): no risks section.
   The rest had empty, boilerplate or non-security Risks sections, or are in `used-sources.json`.
2. **IETF Internet-Drafts.** Listed every -00 posted since 2026-03-01 (10,751 events; 2,966 drafts with metadata),
   downloaded each latest revision, and scored its Security Considerations section. 675 drafts scored at least 8
   security keywords; drafts that replace an earlier draft whose -00 predates March (from the `replaces` relation),
   -bis documents, and used or rejected drafts were filtered out, leaving 619. Candidates were then picked by hand as
   in post2026 (individual drafts aimed at a working group, known authors, specific risks); the many AI-agent
   protocol submissions from unaffiliated authors were passed over. Kept seven (rosomakho, sheffer, schwenkschuster,
   zehavi, dellaert, degennaro, rasmussen). Read and rejected:
   - draft-hardt-email-verification-02: its text derives from the WICG Email Verification Protocol explainer
     (WICG/email-verification, created 2025-04-12), the same reason post2026 rejected webbotauth-httpsig-protocol.
   - draft-ietf-dconn-domainconnect-async-00: the asynchronous flow comes from the pre-2026 Domain Connect
     specification; also only two risks.
   - draft-sury-dnsop-parent-centric-resolver-03: the security section lists benefits; its residual risks (forged
     glue, Phoenix-domain T2) are existing DNS risks, not the design's.
   - draft-davidben-lamps-turducken-certs-03: a transition analysis; quantum-vulnerable legacy services are the
     starting state, not an attack on the design.
3. **Python PEPs.** PEPs created since March 2026 (828 to 852 and 8108): every Security Implications section read
   (830, 831, 835, 839, 842, 844, 852, 823 and others) says "none" or "no impact"; 829, 833, 836, 837, 847, 850 were
   used or rejected by post2026. **None kept.**
4. **Web platform explainers.** WICG repositories created in 2026 are all used or rejected by post2026, or were
   created before March (speculative_load_measurement 2026-02-01, dbsc-sso 2026-02-18, webrtc-diagnostic-logging
   2026-02-24). MSEdgeExplainers files added since March: ImagePreview (security section is fetch rules and bounded
   decoding, no attack), ConditionalTracing for LoAF (questionnaire answers "No"), WebInstall install-url-version,
   PlatformProvidedBehaviors, LinkTagModuleImport (no security section or a stub), and CSS/editing/accessibility
   explainers with no security content. W3C repositories created since March: kept digital-credential-payment-method;
   threat-model-webmcp, rdf-threat-model and sparql-threat-model are threat models, not designs.
5. **CNCF and Kubernetes SIG projects.** Partial clones of 45 repositories (Argo CD/Workflows/Rollouts, cert-manager,
   Flux, Cilium CFPs, Gateway API, Cluster API, Crossplane, Backstage, OpenTelemetry, Dapr, Tekton, containerd,
   external-secrets, KubeVirt, Envoy Gateway, Karmada, Volcano, Harbor, Falco, Kubeflow, Metal3, KubeEdge, OpenKruise,
   Kueue, JobSet, ExternalDNS, agent-sandbox, kube-agentic-networking, Gateway API inference extension, wg-ai-gateway,
   kro, Kubebuilder, secrets-store CSI driver, SPIRE, KEDA, Knative, Istio enhancements, Karpenter, Gatekeeper,
   kubernetes/community); design and proposal files added since March were scored and the true first-commit date
   checked with the GitHub API. Kept ExternalDNS proposal 008. Rejected:
   - ExternalDNS 007 target-from-resource: one narrow residual risk, argued away.
   - Harbor Custom-Project-Roles: "security" is a progress checklist, no risks.
   - Dapr 20260304 MCP server, Gateway API GEPs 3965/4359/4768/5075/5093/5224, OTEPs 4665/4719/4738/4815/4931/4947/
     5109/5233/5321: no security section.
   - Crossplane pipeline inspector (2026-01-16), Cilium CFP-33716 (2024), Metal3 hostclaim multitenancy (2024): older
     than March (the shallow clone had shown them as added).
6. **Matrix spec proposals** (well-known open-source design proposals, Apache-2.0). Fetched all 152 proposal files
   added by matrix-spec-proposals PRs opened since 2026-03-01 and scored their Security considerations. Kept 4430,
   4496, 4524, 4499. Read and not used:
   - 4587 (relaxed reauthentication): its threats are the spec's existing threat model (token theft, malicious
     client) that the proposal relaxes, not risks of a new design.
   - 4526 (refresh-token errors): its main attack is the current behaviour it fixes.
   - 4500 (state accumulators): risks argued away (remote digests never authoritative).
   - 4597 (post-quantum server keys), 4602 (TOFU sync), 4501 (social media): two or three risks each; left out to keep
     Matrix at four cases (4501 also calls itself a successor of an older MSC). Either of the first two could be added.
7. **Ethereum EIPs/ERCs.** 184 EIPs/ERCs with `created:` on or after 2026-03-01 were scored. Kept EIP-8476. Read and
   rejected EIP-8243 (batched attestations: its spam and signature-theft risks are argued away). Not used after reading
   the titles and scores: 8441, 8483, 8530 (post-quantum parameter discussions), 8259, 8350 (AI agent registries),
   8309, 8369.

**Rejected after individual reading or a date check: 66 candidates** (KEP 8, IETF 4, PEP 8, explainers and W3C 11,
CNCF 21, Matrix 6, EIP 8), plus 3 drafts excluded up front by lineage (the two post2026 spares and
draft-gerber-oauth-deferred-token-response), on top of the automated screening above.

## Input and ground-truth rules (same as post2026)

**Input.** `docinput.build_doc` keeps every section in document order except subtrees whose heading matches the
widened KEP drop rule (risk, security, alternatives, graduation, test plan, PRR, upgrade, version skew, drawbacks,
privacy, IANA, references, acknowledgements, change logs, backwards compatibility, rejected ideas, open issues,
threat model, FAQ, questionnaire, IETF front matter). HTML comments are stripped. Inputs are capped at **30,000**
characters at a section or paragraph boundary; `notes` records where each was cut. Format-specific additions, all
through `drop_headings`:

- Matrix proposals drop "Potential issues", the template's drawbacks section.
- The W3C explainer drops its "Contents" link list, which names the security subsections.
- EIP-8476 drops "Test Cases" (the template's test section) and starts at Abstract (skipping the YAML front matter).

The heading rule also dropped, as it would anywhere: "6.3. HTTP/1.1 WebSocket Upgrade" (008, contains "Upgrade"),
"4.1 Privacy model" (002), "Relationship to Secure Payment Confirmation" (005, contains "Secur").

**Ground truth.** Entries come only from the authors' own security section (`quote_from`: IETF "Security
Considerations", Matrix "Security considerations", EIP/explainer/ExternalDNS "Security Considerations"). One entry per
distinct concrete attack or security failure, a verbatim quote (IETF line-end hyphenation kept, e.g. "attacker-
controlled"), `severity: null`, my own STRIDE label and title. Performance, compatibility, reliability, purely
normative and out-of-scope items are left out and listed in each case's notes ("Risks in the section not used as
ground truth").

## Leak care and removals

1. **5-gram check.** The first build found four quote 5-grams in inputs:
   - 006: the design restated "with `--policy=sync` an empty list deletes" owned records, with its mitigation. The three
     sentences were removed (the 3 "other" removals of 006).
   - 001 ("the server signing key is"), 004 ("unverifiable to peers that never"), 010 ("for the trust domain name"):
     generic phrases, not statements of the risk. As in post2026, the quotes were shortened to the clause that carries
     the risk.
2. **Full read.** Six separate Claude reviewers read every built input in full against its answer key only (no
   Threatline output, nothing in the Threatline repository), two or three cases each, and flagged every passage that
   states an expected risk, describes its attack, or states its specific mitigation, flagging when in doubt. **All
   190 flags were removed** (`REVIEW_REMOVALS` in the config). Every flagged passage was checked to occur verbatim.
3. **Second reading.** The removals let new text in at the end of the four capped designs (001, 002, 011, 013;
   about 9,000 characters). I read it against the answer keys and removed 2 more passages (001: the sentence that the
   proposal cannot revoke keys; 011: the introspection paragraph restating that the relationship does not decide what
   is disclosed). The text those let in (011: three bullet items on what other specifications define; 001: none) was
   read too and is clean.
4. The final build has zero 5-word overlaps between any quote and its input.

Removals per case (total; reviewer flags + other):

| Case | Total | Reviewer | Other |
| --- | --- | --- | --- |
| 001 | 12 | 11 | 1 (second reading) |
| 002 | 8 | 8 | 0 |
| 003 | 5 | 5 | 0 |
| 004 | 17 | 17 | 0 |
| 005 | 14 | 14 | 0 |
| 006 | 17 | 14 | 3 (5-gram) |
| 007 | 3 | 3 | 0 |
| 008 | 27 | 27 | 0 |
| 009 | 5 | 5 | 0 |
| 010 | 12 | 12 | 0 |
| 011 | 20 | 19 | 1 (second reading) |
| 012 | 12 | 12 | 0 |
| 013 | 9 | 9 | 0 |
| 014 | 33 | 33 | 0 |
| **All** | **194** | **190** | **4** |

Removals are MUST/SHOULD sentences and design rationale; removing them leaves some protocol sections with gaps (e.g. an
empty step "4." in 011's introspection steps, replay-state rules gone from 008's validation procedure, the static
audience safeguards gone from 014). That only makes the set harder, but it also makes these inputs a less complete
design than their authors wrote.

## Debatable points

- **Heavy removals.** 008 (27), 014 (33), 004 (17) and 006 (17) lost much of their normative safety text, because
  those designs build their mitigations into the protocol. Reviewers flagged borderline items when in doubt (marked
  as such in their reports) and all were removed. A gentler reading would keep perhaps a third of them.
- **Mitigations argued as prevented.** The W3C explainer (005) names its attacks as things the design prevents
  (merchant spoofing, amount reuse, credential substitution). They are concrete attacks, so they are ground truth,
  but the design's checks (instrumentHandle, signed amount) are the design itself; the sentences stating their
  purpose were removed and the mechanisms kept.
- **Problem statements versus risks.** EIP-8476 is a defence: the batched-authorization attack is its Motivation, so
  only residual risks (malicious opt-out, preemption, chain_id 0) are ground truth.
- **Open proposals.** The four MSCs are open PRs pinned to head commits (three on forks) and may change before
  acceptance. The IETF drafts are individual submissions, not WG documents.
- **Older concepts, new text.** MSC4496 says it supersedes MSC1116 (2018), an abandoned calendar proposal; the text
  and design are new. MSC4430 cites MSC4345/4348 as inspiration.
- **Thin and short cases.** Five designs have three risks (003, 005, 006, 007, 009). 003 and 009 are short inputs
  (about 9k and 8k characters).
- **Judgement calls in the answer key.** 013 counts "rules without conditions can lose or disclose all mail" (a misuse
  risk) and the forged Authentication-Results header as separate entries; 014 counts algorithm confusion, stated
  normatively under its own heading; 008 counts both server-side replay state and on-path replay without TLS.
- **No KEP or PEP case.** Every new KEP and PEP since March was checked; none names a usable security risk that
  post2026 had not already used.
- **CI.** Adding `post2026b.json` to `evals/fixtures/real/` will need the same `REAL_SETS` and `SHA256SUMS` updates
  that post2026 needed; nothing in the repository was touched.

