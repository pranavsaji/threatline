# Impact: who this helps, by how much, and how we know

Threatline's claim is narrow: **every Jira work item gets a security design review, and the few that need a person
reach one before Done and merge.** This page sets the size of the problem from public sources, then puts Threatline's
own measured numbers next to it. Every number below is either cited or reproducible from this repository.

## The problem, from public sources

| | What the source says | Source |
| --- | --- | --- |
| **Design flaws are their own class of bug** | OWASP Top 10:2025 keeps *Insecure Design* (A06): a missing or ineffective control that a perfect implementation cannot fix. It recommends threat modelling for authentication, access control, business logic and key flows. | [OWASP A06:2025](https://owasp.org/Top10/2025/A06_2025-Insecure_Design/) |
| **Most teams do not review every change** | Fewer than half of the organisations that threat model do it on every release. | [Security Compass, 2025 state of threat modeling](https://www.securitycompass.com/Research%20Reports/The-2025-state-of-threat-modeling-and-security-by-design.pdf) |
| **A manual threat model costs days** | Across 20 projects (2014–2019), threat modelling took about 69 hours per project on average. | Toreon, cited in [Lirias (KU Leuven)](https://lirias.kuleuven.be/retrieve/565533) |
| **Most features have no security impact, and that still has to be said** | For most features (an estimated 60–90%), the threat model is "we considered security and this story has no security impact". | [Shostack + Friends](https://shostack.org/blog/lean-app-sec-announcement/) |
| **Regulation now asks for it** | The EU Cyber Resilience Act requires manufacturers to assess a product's cybersecurity risks and take the result into account in planning, design and development (Art. 13(2)); the assessment is part of the technical documentation. Reporting applies from 11 September 2026, the main obligations from 11 December 2027. | [European Commission, CRA implementation](https://digital-strategy.ec.europa.eu/en/factpages/cyber-resilience-act-implementation); [Art. 13 text](https://www.cyberresilienceact.eu/fr/?p=1030) |

Put together: the review that would catch a design flaw is the one teams skip, because it costs days, most of the
time it finds nothing, and nothing makes it happen before the code ships. That is the gap Threatline fills.

## What Threatline changes, measured

| The problem | What Threatline does | Measured |
| --- | --- | --- |
| Review is skipped on most changes | Every work item in an enabled project is reviewed when it is created or its design changes; nobody has to ask. | A cited threat model in a median **71 s** for a small ticket and **147 s** for a real design (live runs, [real-world eval](REAL_EVAL.md)). |
| A manual model costs days | Three independent AI runs, a gap check and a verifier, each claim quoting the design. | About **$0.65 per review** on Forge LLMs, hard ceiling $3.50 ([pricing](PRICING.md)). |
| Real risks get missed | The review reads the work item, its linked design pages and past incidents. | **80.6%** of 72 risks in 44 real designs (95% CI 70–88%). A single model call would have found about 68% ([what each stage adds](REAL_EVAL.md#results-2026-12-03-final-code-fixes-110-the-full-threat-model-and-its-check)). |
| Flaws ship before anyone looks | Done and the merge are refused until each High or Critical requirement is fixed or knowingly accepted. | **19 of 19** features that later received a CVE would have been blocked at design time, from the PR text written before the bug was known; the advisory's own flaw was named in 13. Read it beside the base rate: Threatline also blocks most long design documents, 21 of 25 security-neutral 2026 KEPs (10 by noise alone), so "blocked" on a long design is weak evidence by itself; on short harmless tickets it blocked 2 of 25 outright and 0 of 25 ([controls](REAL_EVAL.md#two-controls-designs-the-model-cannot-have-seen-and-designs-with-nothing-to-find)). |
| Most changes are harmless, and a gate that cries wolf gets switched off | The verifier drops weak threats; a change with no security impact passes with its threats listed for information. | On 25 harmless tickets collected after the last fix, **none was blocked** (95% CI 0–13%). On an earlier held-out set, **1 of 25 was blocked outright** (4 before severity calibration) and 3 waited for one champion click. |
| A champion cannot read every story | The gate says which few need a person: the champion inbox lists only the threats the verifier doubted. | On the held-out harmless tickets, 3 of 25 needed a champion's click and 18 needed nobody; **Accuracy here** shows how often champions agreed, per project. |
| Auditors ask for evidence | Each decision is written to a hash-chained risk ledger; merges carry a signed attestation for the exact commit. | Ledger proofs verify offline with Node built-ins (`scripts/verify-ledger-proof.mjs`); controls mapped to SOC 2, ISO 27001 and PCI DSS (indicative, [compliance](COMPLIANCE.md)). |

## For whom

- **Developers** get the security requirements for their story before they write the code, as tasks, with the
  sentence of the design each one comes from, and a fix check that says whether the pull request actually fixes them.
- **Security champions** stop chasing every story: the gate tells them which few need a person, and the inbox lets
  them decide in one click.
- **Engineering leads and auditors** see open risk by project and component, how long fixes take, and a record of
  who accepted what, and until when.
- **Teams with no AI on their site** still get the rule-based review and the gate (rule-based mode).
- **Teams that cannot send code or designs out**: nothing leaves Atlassian (neither manifest declares an egress host).

## How it spreads

Install from the Atlassian Marketplace, pick a project and its Done transition in a wizard, click **Add the gate for
me**. No Automation rule, no agent to configure, no group to create. The Bitbucket merge check and the GitHub Action
read the same signed attestation, so the gate holds wherever the code merges.

## What it does not claim

- It does not find implementation bugs the design gives no hint of (most of the 13 missed real risks were of that
  kind); it complements code scanning, it does not replace it.
- The real-world sets are small (72 risks, 25 held-out tickets); the intervals above are wide on purpose.
- A mapped compliance control means the evidence may help, not that the control is met.
- Time and token figures were measured through `claude -p` on a developer machine; production costs are in
  [PRICING.md](PRICING.md).
