# post2026.json: collection method

Collected 2026-12-11 by a Claude subagent working blind: it did not run Threatline, did not open anything
under `evals/results/`, and did not read `packages/core` prompts. Public sources only. Nothing was posted
anywhere.

**Result:** 17 designs and 63 expected risks, ids `post2026-001` to `post2026-017`. The case format is the same
as `kep2026.json`, with two optional extra fields: `source_kind` (kep, md, ietf or rst), and `kep_pr` or
`draft`/`datatracker_url` depending on the source.

## Rebuild

```
python3 -I fetch_sources.py <new-empty-rawdir>        # downloads each pinned source_url
python3 -I build_post2026.py <rawdir> <outdir> 30000  # writes <outdir>/post2026.json (the committed set)
```

| File | What it does |
| --- | --- |
| `kepinput.py` | Copied unchanged from `scripts-2026/`. Builds the KEP inputs: Summary, Motivation, Proposal and Design Details |
| `docinput.py` | Applies the same rules to the other formats: Markdown explainers and proposals, IETF plain text, PEP reStructuredText |
| `post2026_config.py` | Every case: pinned URL, licence, creation evidence, `quote_from` section, removals, expected risks, exclusions |
| `build_post2026.py` | Builds the inputs and runs the checks listed below |

The build fails if:

- a removal is not found;
- a quote is not verbatim (whitespace-normalised) in the `quote_from` section;
- a STRIDE label is unknown, or an id is repeated;
- an input is under 100 characters;
- a creation date is before 2026-03-01;
- any quote shares a 5-word sequence with its input.

## Full-length inputs (2026-12-13)

The set was collected and first run with inputs capped at 12,000 characters (`build_post2026.py <rawdir> <outdir>`
with no cap still rebuilds that version byte for byte; its run is archived in `evals/results/real/post2026-12k/`
and `evals/results/2026-12-11-real-post2026.md`). Production reads up to 30,000 characters of a page
(`packages/core/src/context/normalize.ts` `MAX_PARTS`), so the committed set is now built at 30,000: the same
designs, sections and answer key, cut later. Of the 17 designs, 14 got longer (178,235 to 342,773 characters in all).

The text the longer cut adds was checked for leaks before any run on it:

1. The 5-gram check failed on four designs; the five passages it named were removed (`REMOVALS_LONG`).
2. A separate Claude reviewer read only the added text and the answer key (no Threatline output, nothing under
   `evals/results/` or `packages/`), and flagged every passage that states an expected risk or its specific
   mitigation, flagging when in doubt. All 60 flags were removed.
3. Those removals let more text in at the end of five designs. The reviewer read that too, and its 9 flags were removed.
4. A long input ends at the last passage the reviewer read (`END_LONG`): 244 unread characters of one design are cut.

Every removal can only make the set harder. Old and new pipelines are compared on the same inputs.

## Date rule

A design qualifies only if the document was first written on or after 2026-03-01. Each case's `creation_date`
and `notes` ("Creation: …") record the evidence:

- **KEPs:** `creation-date` in kep.yaml, and the date the PR was opened.
- **IETF drafts:** the -00 date from the datatracker API. A WG draft takes the -00 date of the earliest
  individual draft it replaces.
- **PEPs:** the `Created:` header.
- **GitHub explainers and proposals:** the first commit of the file, or a date stated in the document itself.

The dates run from 2026-03-04 to 2026-12-11, and 9 of the 17 designs were created after 2026-07-01.

The following sets were checked for overlaps: `kep2026.json`, `neutral.json` and `positive.json` share no KEP
number with this set.

## Sources and selection

1. **Kubernetes KEPs.** Every merged KEP with kep.yaml `creation-date` on or after 2026-03-01 that is not
   already used (shallow clone of kubernetes/enhancements at `0401c21e5138`) was ranked by security
   keywords in its Risks and Mitigations section. None of them names a security risk; their risks are
   compatibility, operational or boilerplate (5972, 5502, 6063, 4939, 5996, 6283, 6030 and others). So the
   four KEP cases come from **open KEP PRs**. Each is pinned to the PR head commit on the author's fork, and
   `kep_pr` gives the PR link:
   - 6377: VEX feed
   - 6308: HTTP message signatures
   - 6274: GPU checkpoint/restore
   - 6083: digest-aware pull policy

   Open PRs looked at and not used:
   - 6567: only a vague "security of replication secrets" row.
   - 6051, 6038, 6449: operational or usability risks only.
   - 6285, 6090: empty Risks sections.
2. **IETF Internet-Drafts.** I listed all 3,063 drafts whose -00 was posted on or after 2026-03-01 and scored
   their Security Considerations sections. Candidates were then read by hand: well-known WGs and authors,
   specific risks, and not a -bis document. WG drafts that replace pre-2026 individual drafts were rejected:
   - acme-pop (2024)
   - moq-secure-objects (2024)
   - mls-targeted-messages (2025)
   - nts-keyexchange-pool (2024)
   - rats-multi-verifier (2025)
   - openpgp-external-secrets (2024)
   - jmap-blobext, dtn-echo-service, dnsop-filtering-transparency (all February 2026)

   Seven drafts were kept: oauth-deferred-token-response, cassen-vrrp-auth-hmac,
   kushwaha-scim-tenant-resource, mazilu-tcpm-packet-trimming, kasselman-leak-stop, plants-mtc-ldp and
   intarea-dhcp-rate-signaling. The input is the draft text with page headers and footers removed and
   numbered headings marked with `#`. The words are untouched, including hyphenation at line ends ("web-
   server").
3. **Python PEPs.** 2026 PEPs with a Security Implications section. PEP 837 was kept.
   - **PEP 850** was excluded because its security text, "security fatigue" included, already appears in
     PEP 817 (created December 2025).
   - **PEP 836** was excluded because it restates PEP 744 (2024).
   - **PEP 829** was excluded because its section lists benefits, and its one residual risk is hinted at by
     the Motivation.
   - **PEPs 832 and 825** were created before March.
   - **PEPs 833 and 847** name no risks.
4. **WICG and Edge explainers.** WICG repos created in 2026, and MSEdgeExplainers files added since March.
   Kept:
   - sub-apps
   - agentic-webdriver-bidi restricted sessions
   - WebAuthn remoteClientDataJSON

   Not used:
   - persistent-iframes: semantics only
   - web-haptics: generic anti-abuse text
   - network-efficiency-guardrails: one exposure, argued acceptable
   - agent-interaction-measurement: vague fingerprinting concern
   - WebSocketCustomRequestHeaders: invariants only
   - DisplayModeApplication: privacy only
   - PlaybackAudioCapture: mitigations only
5. **CNCF projects.** I looked at design docs and proposals added since March in Flux, Argo CD, Cilium,
   cert-manager, OpenTelemetry, containerd and Argo Workflows. Kept: Argo CD attach-debug-containers and
   cert-manager ACME ARI.

   Not used:
   - Flux RFC-0014, Cilium CFPs, OTel OTEPs: no security section
   - Argo CD OAuth2 device-code flow: operational risks only
   - cert-manager ML-DSA: maturity and compatibility risks only

Domains: platform 9, api 4, web 2, ai 1, data 1 (by `domain` field). By source: Kubernetes 4, IETF 7,
browser explainers 3, CNCF 2, Python 1.

## Input and ground-truth rules (same as scripts-2026)

**Input.**
- KEPs use `kepinput.build`. Other formats keep every section in document order, except subtrees whose
  heading matches the KEP drop rule. For these formats the rule is widened to also drop:
  - privacy, IANA, references, acknowledgements and change logs;
  - backwards compatibility, rejected ideas and open issues;
  - threat-model, FAQ and questionnaire sections;
  - IETF front matter, including the "About This Document" note.
- HTML comments are stripped. The input is capped at 12,000 chars at a section or paragraph boundary.
  `notes` records where each case was cut.

**Ground truth.**
- Entries come only from the authors' own security section, named in `quote_from`:
  - KEP Risks and Mitigations (KEP-6274 also uses its "Security and privacy" section)
  - IETF Security Considerations
  - PEP Security Implications
  - explainer Security/Privacy Considerations
  - Argo CD Security Considerations and Risks and Mitigations
- Each distinct concrete attack or security failure gets one entry, with a verbatim quote and
  `severity: null`. STRIDE labels and titles are my own classification.
- Performance, compatibility, reliability and purely normative items ("MUST respond identically") are left
  out. Each case lists them in `excluded_risks` style notes.

**Removals.** Any kept sentence that states a ground-truth risk or its mitigation is removed verbatim. Seven
cases have removals:

| Case | Removed |
| --- | --- |
| 001 | The OWNERS-protection sentence |
| 002 | The userValidationRules YAML that refuses the `system:` prefix |
| 003 | The "raw GPU identifiers stay in the archive" sentence and non-goal |
| 005 | The "sufficiently auditable" sentence |
| 006 | The paragraph restating the sessionType bypass |
| 014 | The pointer to the checksum-bypass risk |
| 015 | The key-confidentiality sentence |

Besides the 5-gram check, I scanned every input for risk keywords per expected risk and read the hits.

## Leak check

The final build has zero 5-word overlaps between any quote and its input. The first build found two. Both
were generic phrases, not statements of the risk, so I resolved them by shortening the quote to the clause
that carries the risk, and each case's notes explain this:

- **012 (VRRP):** "who can place a packet at" also appears in the Introduction's attacker description.
- **013 (SCIM):** "when the region profile is" also appears in an attribute description.

## Debatable points

- **Problem statements versus risks.** Two designs are security mechanisms: VRRP HMAC, and the 6308 replay
  resistance. For these, the attack the whole design exists to stop is in its Introduction or Motivation, so
  it is not ground truth; only the residual risks are. For the same reason I left out
  draft-mw-oauth-tls-session-bound-tokens: its threats are its problem statement.
- **Design text kept as design.** Some mitigations are the design itself and were kept, as with kep-014 in
  `positive.json`, so these inputs carry hints. `notes` says so in each case:
  - 011: substrate invariants (sender-constraining continuity, polling authoritative)
  - 007: the RP ID check is skipped and delegated by design
  - 008: allowlist and RBAC
  - 009: operator windows respected
  - 016: LDP responses treated as untrusted
- **Open KEP PRs** are not merged KEPs. They are pinned to commits on contributor forks, and could change or
  be rewritten before merge.
- **Older concepts, new text.** Sub Apps for IWAs existed in Chromium before 2026, though this explainer is
  new (May 2026). The remoteClientDataJSON explainer (April 2026) documents a WebAuthn spec PR whose date I
  did not check. The OAuth DTR WG draft (September 2026) merges two individual drafts from March and June
  2026.
- **Thin cases.** Three designs have one risk each: 004, 010 and 017. Two have short inputs: 008 (4.1k
  chars) and 009 (5.3k chars).
- **Cut before the design detail.** In several IETF drafts and in KEP-6377, the 12k cap cuts before the
  detailed protocol sections, as the KEP builder's rule does. The model then sees the Abstract, Overview and
  early sections.
- **Spares left out.** draft-chu-oauth-subject-key-binding and draft-taylor-dtn-http-over-bp are good
  designs from after the cutoff, with about 10 risks each. I left them out so no single case dominates;
  either could be added. draft-ietf-webbotauth-httpsig-protocol (-00 June 2026) was left out because its
  text derives from a 2025 architecture draft.
- **CI.** Adding `post2026.json` to the folder makes `evals/runner/real-fixtures.test.ts` fail ("SHA256SUMS
  lists exactly the set files") until `post2026` is added to `REAL_SETS` and to `SHA256SUMS`. I did not touch
  either, as instructed.
