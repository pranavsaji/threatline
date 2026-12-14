# post2026c.json: collection method

Collected 2026-12-14 by a Claude subagent working blind. It did not run Threatline and did not open anything in the
Threatline repository: no `evals/results/`, no `packages/`, no prompts, no fixtures. It used public sources only: git
clone, raw GitHub and Codeberg files, read-only `gh api`, and the IETF datatracker API and archive. Nothing was posted
anywhere.

This is a third held-out set. It was collected the same way as `post2026` (see `template-post2026/METHOD.md`) and
`post2026b` (see `post2026b/METHOD.md`), and is disjoint from both. Nothing in `used-sources.json` is used: no source,
KEP number, draft name, PEP number or MSC/EIP number. Nothing used in `post2026b/` or `neutral2/` is used either, nor
any candidate that either METHOD.md rejected or set aside. That excludes the post2026 spares, the post2026b spares
MSC4597 and MSC4602, and every MSC, EIP, PEP, KEP and draft that post2026b named. Like post2026b, this set was built
and leak-reviewed at the 30,000-character cap from the start.

**Result:** 16 designs and 93 expected risks, ids `post2026c-001` to `post2026c-016`. Inputs run from 6,150 to
29,949 characters, 372,665 in all. The case format is the same as `post2026b.json`. `source_kind` is `ietf` or `md`,
and Internet-Drafts also carry `draft` and `datatracker_url`. Links to Matrix, Keycloak and SPIFFE pull requests are
in `notes` (the Creation line), since the format has no field for them.

## Rebuild

```
python3 -I fetch_sources.py <new-empty-rawdir>         # downloads each pinned source_url
python3 -I build_post2026c.py <rawdir> <outdir> 30000  # writes <outdir>/post2026c.json (the committed set)
```

`raw/` holds the downloads the committed `post2026c.json` was built from (`python3 -I build_post2026c.py raw . 30000`).
A fresh `fetch_sources.py` download was byte-identical to `raw/`, and building from it gave a byte-identical
`post2026c.json`.

| File | What it does |
| --- | --- |
| `kepinput.py` | Copied unchanged from `template-post2026/`. The KEP builder; it holds the shared removal and cap logic, and no KEP is used here |
| `docinput.py` | Copied unchanged. The same rules for Markdown proposals and IETF plain text |
| `fetch_sources.py` | Copied from `post2026b/`. Only the config module name and the docstring changed, to `post2026c_config` |
| `post2026c_config.py` | Every case: pinned URL, licence, creation evidence, `quote_from` section, removals, expected risks and exclusions. Removals are kept in three tables: `FIVEGRAM_REMOVALS`, `REVIEW_REMOVALS` and `SECOND_READING_REMOVALS` |
| `build_post2026c.py` | `build_post2026b.py` with the set name and ids changed |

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
| 001 | draft-cel-nfsv4-rpc-tls-dane-01 (DANE for RPC-with-TLS) | 2026-09-01 | 29,923 | 8 | 5 |
| 002 | draft-thomson-webpush-sym-00 (symmetric Web Push encryption) | 2026-07-24 | 8,241 | 6 | 4 |
| 003 | draft-mcguinness-oauth-client-instance-assertion-01 | 2026-05-05 | 29,937 | 8 | 7 |
| 004 | draft-bkayranci-x-forwarded-prefix-00 | 2026-11-18 | 26,348 | 5 | 11 |
| 005 | draft-kohbrok-mls-opportunistic-channels-00 | 2026-07-06 | 17,484 | 4 | 7 |
| 006 | draft-li-oauth-policy-based-anonymous-tokens-00 | 2026-08-26 | 29,920 | 5 | 18 |
| 007 | draft-sabadello-did-challenge-sasl-01 | 2026-05-11 | 29,940 | 8 | 5 |
| 008 | draft-manelidis-dnsop-domain-affiliation-01 | 2026-10-21 | 29,931 | 8 | 7 |
| 009 | draft-ietf-ocm-mls-federated-groups-01 (replaces draft-nordin-…, -00 2026-06-15) | 2026-06-15 | 29,949 | 6 | 6 |
| 010 | Matrix MSC4473 Proxied room alias resolution (PR #4473 head `c6602f4`, fork timedoutuk) | 2026-05-16 | 13,461 | 4 | 9 |
| 011 | Matrix MSC4489 Per-room contact state event (PR #4489 head `d1b56d1`, fork ll-SKY-ll) | 2026-06-05 | 6,150 | 3 | 2 |
| 012 | EIP-8205 Withdrawal credentials preregistration (ethereum/EIPs `b65a019`) | 2026-03-26 | 29,903 | 4 | 8 |
| 013 | Content Trust Markers explainer (explainers-by-googlers `380605c`) | 2026-10-16 | 15,927 | 6 | 8 |
| 014 | Keycloak design: native encrypted access tokens (keycloak-community PR #358 head `144834d`) | 2026-08-14 | 28,396 | 7 | 19 |
| 015 | FEP-ae51 Content URL for ActivityPub objects (Codeberg fediverse/fep `a02fa86`) | 2026-12-07 | 29,584 | 5 | 5 |
| 016 | SPIFFE Workload Authorization Grant profile (spiffe/spiffe PR #455 head `be3edae`) | 2026-12-03 | 17,571 | 6 | 6 |

By source: IETF 9 (one of them a WG draft), Matrix 2, EIP 1, web explainer 1, CNCF projects 2 (Keycloak and SPIFFE),
Fediverse FEP 1.

By domain: api 7, platform 3, web 3, data 2, ai 1.

By STRIDE: Spoofing 34, Tampering 21, ElevationOfPrivilege 14, InformationDisclosure 13, DenialOfService 10,
Repudiation 1.

Dates run from 2026-03-26 to 2026-12-07, and 11 of the 16 designs were created after 2026-07-01. Licences:

- IETF drafts: TLP 5.0
- Matrix, Keycloak and SPIFFE: Apache-2.0
- EIP and FEP: CC0-1.0
- The explainer: the W3C Software and Document License

## Date rule

Same as post2026 and post2026b: a design qualifies only if the document was first written on or after 2026-03-01.
The evidence is in each case's `creation_date` and `notes` ("Creation: ...").

- **IETF drafts:** the -00 date from the datatracker `newrevisiondocevent` API.
  - None of the nine has a `replaces` relation except draft-ietf-ocm-mls-federated-groups. It replaces
    draft-nordin-ocm-mls-federated-groups, whose -00 is 2026-06-15 and which replaces nothing itself; that date is
    used.
  - A datatracker title search on each subject found no earlier draft. The search terms were DANE, WebPush, Client
    Instance, Forwarded-Prefix, Opportunistic Channel, Anonymous Access Token, DID-CHALLENGE and Domain Affiliation.
- **Matrix proposals:** the date the MSC pull request was opened. An MSC number is its PR number, and the PR adds the
  proposal file. Each case is pinned to the PR head commit on the author's fork.
- **EIP:** the `created:` header (2026-03-26).
- **FEP:** `dateReceived: 2026-12-07`. The first Codeberg commit of the file, `bc5c8f3`, is the same day.
- **Explainer:** the repository was created 2026-10-16, and README.md's first commit `f3e0d61` is the same day.
- **Keycloak and SPIFFE:** the date the pull request that adds the file was opened. Keycloak's is 2026-08-14 and
  SPIFFE's is 2026-12-03.

## Sources and selection

Exclusions were applied before reading. The identifiers used or named by earlier sets were extracted from
`used-sources.json`, both METHOD.md files, `neutral2/METHOD.md`, `neutral2_config.py` and `post2026b_config.py`, and
every candidate was checked against that text.

1. **IETF Internet-Drafts.** I listed every draft whose -00 was posted since 2026-03-01: 10,782 revision events and
   3,133 drafts. I downloaded each latest revision and scored its Security Considerations section by security
   keywords. After removing used and rejected drafts and -bis documents, I read the top of the ranking by hand
   (about 380 drafts scored 12 or more). As in post2026b, I passed over the many AI-agent protocol submissions from
   unaffiliated authors (the sato-soos-*, das-*, hood-agtp* and similar series). I preferred individual drafts aimed
   at a working group, known authors and specific risks.

   Kept nine:
   - cel-nfsv4-rpc-tls-dane
   - thomson-webpush-sym
   - mcguinness-oauth-client-instance-assertion
   - bkayranci-x-forwarded-prefix
   - kohbrok-mls-opportunistic-channels
   - li-oauth-policy-based-anonymous-tokens
   - sabadello-did-challenge-sasl
   - manelidis-dnsop-domain-affiliation
   - ietf-ocm-mls-federated-groups

   Read and rejected or set aside:
   - draft-thierry-cap-uris-00: the security section is mostly a tutorial on capability design (POLA, attenuation,
     revocation patterns, responsibility tracking). Its concrete risks are generic to bearer URLs.
   - draft-arends-dnsop-ds-link-00: the risks are generic DNSSEC key compromise, two or three of them.
   - draft-tschofenig-emu-pqpake-00: the section restates the CFRG PAKE's properties, and the active attacks fail by
     design.
   - draft-geng-acme-idp-01: it overlaps draft-rasmussen-acme-wif, which post2026b used and which this draft compares
     itself to. Its adversary model also puts IdP and CA compromise out of scope.
   - draft-mcguinness-oauth-domain-authorized-issuer-00: a good design, set aside because it shares author and
     framework with the kept client-instance-assertion. **Spare.**
   - draft-barrett-dnsop-domain-set-01: the same subject as the kept DAC draft. **Spare.**
   - Lineage rejects:
     - draft-hardt-oauth-protected-authorization: it replaces draft-hardt-httpbis-redirect-headers.
     - draft-ietf-lake-authkem-edhoc: it replaces draft-pocero-lake-authkem-edhoc.
     - draft-sanketh-plants-mtc-architecture: it continues the Merkle Tree Certificates work, and plants-mtc-ldp is
       used.
     - draft-meunier-webbotauth-httpsig-protocol: the lineage of the rejected webbotauth-httpsig-protocol.
     - draft-ietf-dtn-bibe: it continues the pre-2026 bundle-in-bundle drafts.
   - Documenting pre-existing protocols: draft-adams-milter-protocol and draft-ietf-nfsv4-nfs-acl.
   - Requirements or problem statement only: draft-sweet-settle-requirements.
2. **Matrix spec proposals.** I fetched all 153 proposal files added by the 172 matrix-spec-proposals PRs opened
   since 2026-03-01 and scored their Security considerations. MSCs used or named by post2026b were excluded: 4430,
   4496, 4499, 4524, 4587, 4526, 4500, 4597, 4602 and 4501. Kept 4473 and 4489.

   Read and rejected:
   - 4458 (JSON handling, merged): two risks, the well-known canonical-JSON parse differentials.
   - 4560 (stripped state over federation): its main flaw is the existing endpoints' "me when I lie" attack, which
     it inherits.
   - 4490 (contacts on rejection): it inherits 4489's risks, and its own spoofing risk is argued as bounded.
   - 4509 (auto-join on knock): its risks are argued away.
   - 4462 (profile links): generic phishing-link advice and a 2k-character input.
   - 4470 (report routing): spam forwarding and reporter privacy only.
   - 4600 (remote signatures on invites): a 4k-character input and no concrete risk.
3. **Ethereum EIPs and ERCs.** I scored the 184 EIPs and ERCs with `created:` on or after 2026-03-01. Those named by
   post2026b were excluded: 8243, 8476, 8259, 8483, 8441, 8350, 8309, 8369 and 8530. Kept EIP-8205.

   Read and rejected:
   - EIP-8321 (hash-chain RANDAO): biasability is unchanged, and its risks are argued away or depend on a
     pre-existing quantum adversary.
   - EIP-8202 (scheme-agile transactions): its items are normative (unknown capabilities), operational (key
     exhaustion, pricing) or pre-existing (the quantum downgrade).
4. **Zcash ZIPs** (zcash/zips PRs since March).
   - **Draft ZIP "Sighash Variant for Deferred Broadcast"** (Created 2026-11-19, PR #1476). It was built as a case and
     then rejected. Its cross-chain replay exposure is the design's deliberate trade-off. It is stated throughout the
     Specification ("Requirements for signing") and Rationale ("Threshold signing with FROST", "Rationale for
     permitting transparent-only transactions"), and the 5-gram check fired on it. Removing it would gut the design,
     and there were only two risks. This is the same reason post2026b rejected KEP-6228.
   - draft-igor-transparent-quantum-recovery (PR #1508): the security analysis argues each attack prevented under
     its assumptions, and the open items are pre-existing.
   - The drafts in PRs 1540, 1530, 1503 and 1499: no security section.
5. **Polkadot Fellowship RFCs** (PRs since March).
   - RFC-0173 (CheckCreatedAtHeight): replay is the problem it solves.
   - RFC-0177 (Snowbridge MMR commitments): its risks are argued away.
   - RFCs 0164, 0165, 0166, 0167, 0171, 0172, 0174, 0175 and 0176: empty or stub security sections.
6. **Solana SIMDs** (PRs since March).
   - SIMD-0674: location lies are left to the consumer.
   - SIMD-0723: a vague risk shift to replacement programs.
   - SIMDs 0675, 0684, 0685, 0688, 0690, 0706, 0709, 0732 and 0759: no or stub security sections.

   None kept.
7. **Fediverse FEPs.** 45 FEPs have `dateReceived` on or after 2026-03-01. FEP-ae51 has the only substantive
   security section and was kept. The others scored 0 to 3 security keywords.
8. **Web platform explainers.** All WICG repositories created in 2026 were used or rejected by earlier sets.

   explainers-by-googlers repositories created since March (28): kept content-trust-markers. Rejected:
   - dbsc-js-api: one DoS risk from malicious extensions, and its other point is argued away.
   - private-verification-tokens: privacy only.
   - prefetch-activation-beacon, ua-image-replacement and chromeos-iwa-apis: security questionnaires only.
   - web-scanning, service-worker-synthetic-response, workers-permissions-policy, decisions-api, vector-store-api,
     semantic-embedder-api, background-work-api and activitypub-service-content-delivery: no security section.
   - sub-apps: already used.

   WebKit/explainers files added since March:
   - phone-number-possession: no security section; phishing is its problem statement.
   - agecheck: no security section.
9. **CNCF and other open-source design proposals.** Kept the Keycloak encrypted-access-token design and the SPIFFE
   WAG profile. Read and rejected:
   - sigstore/architecture-docs PQC design: its threat model covers the current protocol, not new risks.
   - Longhorn LEPs:
     - Secure erase: its title contains "Secure", so the heading rule drops the whole document, and data remanence
       is its problem statement.
     - Client-side backup encryption, API attachment lifecycle and per-node settings: no security section.
   - Kubewarden RFCs 26 and 54: empty security sections.
   - TUF TAP 21 (ML-DSA): a short section with no attack.
   - Strimzi proposals 239, 249, 254, 258, 259, 263 and 264: no security section.
   - Kyverno KDPs 90, 91 and 92: no security section.
   - Prometheus proposals 80, 110 and 121: no security section.
   - Rook designs 18888, 18523 and 18392: no security section.
   - in-toto ITE PR 63: a process change, not a design with risks.
10. **Kubernetes KEPs and Python PEPs.** These were not searched again. post2026b searched every KEP PR and every PEP
    created since March, up to this same day, and found none usable that the earlier sets had not used.

**Rejected after individual reading or a date or lineage check: 91 candidates.** That is IETF 14, Matrix 7, EIP 2,
ZIP 6, Polkadot 11, SIMD 11, web explainers 15 and CNCF/other 25. Two of them, domain-authorized-issuer and
dnsop-domain-set, are spares. All of this is on top of the automated screening above.

## Input and ground-truth rules (same as post2026 and post2026b)

**Input.** `docinput.build_doc` keeps every section in document order except subtrees whose heading matches the
widened KEP drop rule. The rule drops:

- risk, security, alternatives, graduation, test plan, PRR, upgrade, version skew and drawbacks;
- privacy, IANA, references, acknowledgements and change logs;
- backwards compatibility, rejected ideas and open issues;
- threat model, FAQ and questionnaire sections, and IETF front matter.

HTML comments are stripped. Inputs are capped at **30,000** characters at a section or paragraph boundary, and
`notes` records where each was cut. Format-specific additions, all through `drop_headings` or `start_at`:

- Matrix proposals drop "Potential issues", the template's drawbacks section.
- EIP-8205 drops "Test Cases" and starts at Abstract, which skips the YAML front matter.
- The Keycloak design drops "Testing Requirements", its test plan.
- FEP-ae51 starts at its title, which skips the YAML front matter.

The heading rule also dropped some design sections, as it would anywhere:

- 001: "9.1. The security floor"
- 005: "4.4. Transcript Hashes and Proposal References", which contains "Proposal References"
- 006: "5.2. Privacy-Preserving, Rate-Limited API Access" and "17.7. Privacy Pass"
- 014: the design's own "### Security Consideration" note under Multi-Recipient JWE

**Ground truth.** Entries come only from the authors' own security section (`quote_from`): IETF "N. Security
Considerations", Matrix "Security considerations", the EIP, FEP and Keycloak "Security Considerations", the
explainer's "Security and privacy considerations", and SPIFFE "8. Security Considerations".

- There is one entry per distinct concrete attack or security failure.
- Each entry has a verbatim quote (IETF line-end hyphenation kept, e.g. "man-in-the- middle" and "re- registered")
  and `severity: null`. The STRIDE label and the title are my own.
- Performance, compatibility, reliability, purely normative, privacy-only and out-of-scope items are left out. Each
  case lists them in its notes ("Risks in the section not used as ground truth").
- Four designs name more risks than were kept: 001, 003, 007 and 008. I kept at most 8 per case so that no single
  design dominates, and the rest are listed in notes.

## Leak care and removals

1. **5-gram check.** The first build found three overlaps:
   - **008 (DAC):** the design restated, with its mitigation, that a lapsed domain re-registered by someone else
     keeps an unremoved confirmation. Those two sentences were removed (`FIVEGRAM_REMOVALS`).
   - **The deferred-broadcast ZIP:** the replay exposure is stated throughout its specification. The case was
     rejected (see above).
   - **009 (OCM):** "virtual client and the devices" also appears in the Terminology definition, which is generic.
     As in post2026 and post2026b, the quote was shortened to the clause that carries the risk.
2. **Full read.** Eight separate Claude reviewers read every built input in full against its answer key only. They
   saw no Threatline output and nothing in the Threatline repository; each took one to three cases. They flagged
   every passage that states an expected risk, describes its attack or states its specific mitigation, and flagged
   when in doubt. **All 124 flags were removed** (`REVIEW_REMOVALS`), 74 of them marked borderline by the reviewers.
   Every flagged passage was checked to occur verbatim in its input (`check_flags.py`).
3. **Second reading.** The removals let new text in at the end of the eight capped designs: 001, 003, 006, 007, 008,
   009, 012 and 015, about 11,000 characters in all. I read it against the answer keys and removed 2 more passages,
   both in 006 (`SECOND_READING_REMOVALS`):
   - the rule that the RS rejects a PBAT whose policy bytes do not match the bound hash, which is the
     policy-substitution mitigation;
   - the sentence that a client must not reuse a counter and an RS must reject reuse, which is the replay
     mitigation. The first removal had let it in.

   I repeated this until the added text was clean; the last text let in, the end of 006's section 11.2, is clean.
   The rest of the added text is mechanism only. It covers 001's DANE-EE(3) matching rules, 003's spiffe_id
   guidance (an excluded risk) and AS metadata, and the examples and procedures in 006, 007, 008, 009, 012 and 015.
4. The final build has zero 5-word overlaps between any quote and its input.

Removals per case (total; reviewer flags with the borderline ones in brackets; other):

| Case | Total | Reviewer (borderline) | Other |
| --- | --- | --- | --- |
| 001 | 5 | 5 (3) | 0 |
| 002 | 4 | 4 (3) | 0 |
| 003 | 7 | 7 (4) | 0 |
| 004 | 11 | 11 (5) | 0 |
| 005 | 7 | 7 (3) | 0 |
| 006 | 18 | 16 (13) | 2 (second reading) |
| 007 | 5 | 5 (3) | 0 |
| 008 | 7 | 6 (3) | 1 (5-gram) |
| 009 | 6 | 6 (3) | 0 |
| 010 | 9 | 9 (7) | 0 |
| 011 | 2 | 2 (1) | 0 |
| 012 | 8 | 8 (6) | 0 |
| 013 | 8 | 8 (6) | 0 |
| 014 | 19 | 19 (10) | 0 |
| 015 | 5 | 5 (2) | 0 |
| 016 | 6 | 6 (5) | 0 |
| **All** | **127** | **124 (74)** | **3** |

Most removals are MUST/SHOULD sentences and design rationale. Taking them out leaves some sections with gaps:

- 004's trust-boundary and prefix syntax rules lose their stated reasons, and its "Mandatory Security Protections"
  summary is gone.
- 006 loses its replay and anonymity rationale.
- 014 loses most of its RFC 8725 hardening bullets.

That only makes the set harder, but these inputs are a less complete design than their authors wrote.

## Debatable points

- **Heavy removals.** 014 (19), 006 (18) and 004 (11) lost much of their normative safety text. 004 is a header
  specification whose design is largely its security rules, and 006 is a privacy and anti-replay design. Reviewers
  marked 74 of the 124 flags as borderline, and all were removed. A gentler reading would keep perhaps half of the
  borderline ones.
- **Problem statements versus risks.** EIP-8205 exists to stop deposit front-running, so front-running in general is
  its Motivation and is not ground truth. Its ground-truth entry is the residual race in which an attacker deposits
  before the preregistration is processed. One reviewer flagged the Motivation's front-running sentence as borderline,
  and it was removed. The input therefore no longer states the problem the EIP solves in the same words; the
  mechanism still makes it clear.
- **Normative statements counted as risks.** Several Keycloak entries are written as MUSTs that each name a
  concrete failure: silent fallback to an unencrypted token, an inner JWS not validated, trusting `alg`/`enc` from
  headers, and tokens leaking into logs. So are PBAT's policy/ciphersuite substitution and FEP-ae51's content-type
  confusion. They count as ground truth because each names an attack or failure, as post2026b counted algorithm
  confusion in its 014.
- **Attacks argued as prevented.** EIP-8205's invalid-signature deposit, the SPIFFE WAG/SVID confusion and Content
  Trust Markers' injected `trusted` markup are attacks the design stops. They are concrete, so they are ground truth,
  and the design's checks were kept as mechanism; only sentences stating their purpose were removed.
- **Older concepts, new text.** X-Forwarded-Prefix is a de facto proxy header used before 2026; this specification
  of it is new (November 2026), and its risks (open redirect, cache poisoning, SSRF) are well known in general. The
  SPIFFE profile builds on a separate WAG specification whose date I did not check; the profile text is new.
- **Open proposals.** The two MSCs and the Keycloak and SPIFFE designs are open PRs pinned to head commits on forks,
  and they may change. The IETF drafts are individual submissions except ocm-mls-federated-groups, a WG draft. The
  Content Trust Markers explainer is pinned to its repository head.
- **Thin and short cases.** 011 has three risks and a 6k-character input. 002 is 8k characters. 005, 010 and 012
  have four risks each.
- **Cut before the design detail.** At the 30k cap several IETF inputs end before their detailed procedures. 003
  ends in section 6, so its refresh, mode-switch and revocation sections (8 and 12) are not in the input. The tool
  then has to infer those risks from the architecture sections.
- **Same domain twice.** Two kept designs are OAuth token profiles (003, 006) and two are MLS-based (005, 009); the
  designs and their risks differ.
- **CI.** Adding `post2026c.json` to `evals/fixtures/real/` will need the same `REAL_SETS` and `SHA256SUMS` updates
  as post2026 and post2026b. Nothing in the repository was touched.
