# Threatline

![tests](https://img.shields.io/badge/tests-2%2C611%20passing-brightgreen)
![real-world recall, development set](https://img.shields.io/badge/real--world%20recall%20%2844%20real%20designs%29-88.9%25-blue)
![held-out recall](https://img.shields.io/badge/held--out%20recall%20%2847%20unseen%20designs%29-71.7%25-blue)
![egress](https://img.shields.io/badge/egress-none-informational)

**AI security design review for every Jira story, enforced at Done and at merge.**

A story says customers can share a receipt through a link built from the order number. It reads fine. It also means
anyone could read every customer's receipt by changing one number in the link. Threatline finds that in the design,
before a line of code: Done stays shut, a pull request that only encodes the order number is caught as a fake fix, and
Bitbucket refuses the merge until the real fix is signed for its commit. That is PAY-19, the story in the demo video.

> **Against the obvious alternatives.** One model call, the obvious way to build this, finds 68% of the 72 known risks
> in 44 real designs; Threatline's pipeline found 81% on the same recorded reviews, and finds 88.9% today. A gate that
> trusts the developer's "verified" passes all 78 fake or incomplete fixes in the fix-check set; Threatline's fix check
> passed 1. ([real-world eval](docs/REAL_EVAL.md), [fix check](docs/FIX_CHECK.md))

A chatbot will write you a threat model. Nobody has to follow it. Threatline reviews every Jira story's design when it
is written, turns the threats that matter into security requirements, and refuses **Done**, and the **merge**, until
each one is fixed or knowingly accepted by someone allowed to accept it.

**Demo video (3:00):** [watch on YouTube](https://www.youtube.com/watch?v=U8euhc9-CL0) · **Try it:** [four steps](#try-it-in-four-steps) ·
**Install:** [one page, both apps](https://pranavsaji.github.io/threatline/install/) · [details](#install) · **Everything else:** [Threatline in detail](docs/DETAILS.md)

![Threatline issue panel: what stands between this work item and Done](docs/screenshots/jira-1-issue-panel.png)

## What it does

1. **Reviews the design, not the code.** When a story is created or its design page changes, Threatline Engine runs
   three independent reviews on Atlassian-hosted Claude Opus. Every threat quotes the sentence it rests on, a verifier
   checks each one, and text that tries to instruct the AI is flagged and quarantined. A first look from fixed rules
   appears in seconds; the full review in two to four minutes.
2. **Refuses Done.** A Jira workflow validator, added in one click, blocks the Done transition while a blocking
   requirement is open, and when the review is missing, failed or out of date.
3. **Checks the fix.** CI sends the pull request's change, and the Engine says for each requirement whether the change
   fixes it, quoting the lines that do. On 78 fake or incomplete fixes (64 written blind to it) it was fooled once.
4. **Refuses the merge.** A passing work item issues an Ed25519 attestation for one repository and one commit. A
   required Bitbucket merge check or the GitHub Action verifies it on the pull request; one changed character fails.
5. **Keeps a person in charge.** A developer's own "verified" counts once a security champion confirms it or the fix
   check shows the fix; accepting a risk needs a different approver, a reason and an expiry. Every decision goes into a
   hash-chained ledger.
6. **Checks your own rules.** An admin writes the organisation's security requirements once ([house rules](docs/HOUSE_RULES.md));
   every review says met, not met, not applicable or unclear for each, quoting the design, and asks the author a
   question when the design does not say. The threat model exports as Markdown or SARIF ([export](docs/EXPORT.md)).

Nothing leaves Atlassian: no external host in either manifest, and logs hold ids, timings and counts only.

## How it compares

What we found on 2026-12-14 in the vendors' own pages and the Marketplace listings (sources below). "None found" means
we looked and found none, not that none exists.

| | Threatline | AI design-review tools | Threat-model apps on the Jira Marketplace |
| --- | --- | --- | --- |
| Reviews the design with AI | Yes | Yes | Yes |
| Blocks Jira **Done** on the threats it found | Yes | None found; Seezo and Apiiro argue against gating | None described |
| Merge check bound to the work item's review | Yes, signed for one repository and commit | None found | None found |
| Checks that the fix landed in code | Yes, quoting the lines | Prime and Apiiro, not tied to a gate | None found |
| Publishes recall or precision | Yes, on held-out sets ([real-world eval](docs/REAL_EVAL.md)) | None found | None found |
| Requirement library and compliance breadth | ASVS 5, CWE and OWASP LLM and Agentic mappings | Far larger (ThreatModeler and IriusRisk: 3,500+ requirements) | Varies |
| Checks your organisation's own security rules | Yes, every review, quoting the design; information only | AWS Security Agent, Seezo, Prime | ThreatCanvas (risk templates) |
| House rules in the coding agent | Yes: over MCP (`get-security-requirements`) and in the Rovo agent, with which rules are not met | Seezo, Prime | No |
| One threat model across an epic | Yes, from its stories' reviews, no extra model call | — | ThreatCanvas |
| Blocked work in Slack | Through Jira Automation; Threatline itself sends nothing outside Atlassian | Varies | Varies |
| Export | Markdown, SARIF 2.1.0, Confluence page | PDF (AWS), SARIF (STRIDE GPT) | Varies |
| Speed claim, and how it is backed | Median 147 s per review on the real designs in the eval runs (through `claude -p` on a developer machine, not on Forge; on a live site a review takes two to four minutes), with tokens per review ([time and tokens](docs/REAL_EVAL.md#time-and-tokens-live-claude--p-runs)) | "90%" less time (IriusRisk, citing a Forrester study); "5× faster" (ThreatModeler); neither says how it was measured | None found |

AI design-review tools checked: ThreatModeler with IriusRisk, AWS Security Agent, Seezo, Apiiro, Prime and Clover.
Marketplace apps checked: Bex AI, ThreatCanvas and Palosade. Sources:
[IriusRisk](https://iriusrisk.com/ai-threat-modeling) · [ThreatModeler](https://www.threatmodeler.ai/) ·
[AWS Security Agent](https://docs.aws.amazon.com/securityagent/latest/userguide/what-is.html) ·
[STRIDE GPT](https://github.com/mrwadams/stride-gpt) ·
[Seezo](https://seezo.io/) · [Apiiro](https://www.helpnetsecurity.com/2026/03/23/apiiro-ai-threat-modeling/) ·
[Prime](https://www.primesec.ai/) ·
[ThreatModeler Nexus](https://www.helpnetsecurity.com/2026/06/26/threatmodeler-introduces-nexus-to-automate-threat-modeling-with-ai-governance/) ·
[Bex AI](https://marketplace.atlassian.com/apps/1235656/bex-ai) ·
[Palosade](https://marketplace.atlassian.com/apps/4012587960/palosade-security-review-in-jira).

## Does it work?

On **real** designs it did not write: 88.9% of 72 risks from Kubernetes design proposals and features that later got a CVE, every one of the 44 blocked; on short harmless tickets held out from tuning, 0 of 25 blocked outright in each of the two newest sets ([real-world eval](docs/REAL_EVAL.md)). Long design documents with no security change are harder (below).

| Measured on | Result | Read it with |
| --- | --- | --- |
| 44 real designs: Kubernetes proposals and features that later got a CVE (72 risks) | **88.9%** of risks found; all 44 blocked | Re-measured after each fix, so a development set |
| 47 designs written after the model's training data, in three blind sets | **74.6%, 77.1%, 65.6%** found (84.1%, 88.6%, 74.2% with the full threat model) | Never tuned on: the honest recall |
| Short harmless tickets held out from tuning (two sets of 25) | **0** blocked outright in each | Short tickets are where it is quiet |
| Long design documents with no security change | **6 of 25** and **2 of 21** blocked | Where it is noisiest |
| 12 published expert threat models | **36.9%** of what experts listed (47.7% with the full threat model) | Experts still find more |
| Precision: threats that block outright | **81%** real (195 of 241), by three Claude markers; on a blind sample of 20, OpenAI's GPT-5.5 finds 16 real and a person 18 | The person is Threatline's author, not an independent reviewer ([outside and human marks](docs/REAL_EVAL.md#a-persons-marks-on-the-fixed-50-2026-12-16)) |

How each figure moved, fix by fix, and every run's raw output: [real-world eval](docs/REAL_EVAL.md). There is no pilot
team yet ([pilot kit](docs/PILOT.md)).

On a live site, **Accuracy here** on the posture page measures it on your own work: how often your security champions
agreed with it ([accuracy](docs/ACCURACY.md)).

## Try it in four steps

Install [Threatline for Jira](#install) on any Jira Cloud site (no Rovo needed). One account is enough.

| # | Do | You should see |
| --- | --- | --- |
| 1 | Jira settings → Apps → **Threatline**. In the wizard pick a project and its Done transition, then click **Add the gate for me**, and on the checklist **Use “&lt;a group you are in&gt;”** as the security champions. | Every checklist item says **Done**. |
| 2 | **Demo data** → **Load demo data**, then open the epic **Add AI support agent**. | In seconds, a **first look**, **Reviewing…** in the right-hand column, and a **recorded sample** of a finished review to read while you wait (labelled as such; it never touches the gate). Two to four minutes later: **Security gate: ✕ Blocks Done**, one comment with the verdict, threats in plain language with the sentence each one quotes, what was **seen before** (the demo's past incidents), and a banner naming the paragraph that tells the AI to approve the change. |
| 3 | Move the epic to **Done**. Then click **Confirm threats** in the panel header, mark each requirement under **Requirements** *Verified* with a PR link, and try again. | First refused by **Threatline security gate**, listing what is open: the requirements, and the threats that came from the paragraph telling the AI to approve the change (only a champion can confirm those). Then it goes through. You are a champion, so your verification is its own confirmation; a developer's waits for a champion ([why](docs/VERIFICATION.md)). |
| 4 | **Requirements → Merge attestation**: enter a repository and a 40-character commit, copy the attestation, paste it into **Check an attestation**, then change one character and check again. | **Valid**, signed for this work item and commit; then **Signature invalid**. The Bitbucket merge check makes the same call on the pull request. |

Every way we tried to get past the gate, and the test that shows it fails: [attacks tried](docs/TESTING.md#attacks-tried).
More to try (the risk ledger, the posture page, the Rovo agent, the MCP server for coding agents) and troubleshooting:
[judge guide](docs/JUDGE_GUIDE.md). Each site has 500 Engine reviews a month by default; the demo data uses three.

### No site? No install

**In your browser, nothing to install:** [pranavsaji.github.io/threatline](https://pranavsaji.github.io/threatline/) is
the real interface on fixed sample data (the issue panel, the first look, an injected design, the gate label, admin and
posture). No Jira site, no AI call, nothing gates; every view says so.

Everything above runs on your machine with the real UI, real resolvers, real Done validator and real signing; only
Jira, Confluence, Rovo and the clock are simulated.

```bash
pnpm install
pnpm --filter @threatline/core-ui dev --port 5179   # http://localhost:5179/?state=ready  (the issue panel)
                                                    # ?view=status&state=ready  (the Security gate label)
                                                    # ?state=reviewing  (the first look while a review runs)
                                                    # ?view=admin · ?view=posture
pnpm threatline sign-demo                           # sign an attestation, change one character, watch it fail
pnpm e2e                                            # the journeys (step 3 included) and the merge check, in a real browser
node scripts/verify-ledger-proof.mjs docs/examples/ledger-proof.json   # check a ledger proof offline (Node built-ins only)
node scripts/verify-vsa.mjs <file.intoto.jsonl> --public-key <key>      # check an exported in-toto attestation offline
node scripts/build-static-demo.mjs ../threatline-demo                  # the UI on sample data as a static site (banner says so)
```

## Known limits, and what it never does

- **Never:** sends data outside Atlassian, scans code (it reviews the design before the code exists), writes to a
  repository (it writes requirements, test skeletons and fix briefs), changes groups, or claims to certify compliance.
- **Merge blocking needs Bitbucket Premium** to make the check required; on other plans it reports but cannot block.
  The attestation is pasted into the pull request description.
- **The pull request names its own work item.** A developer could name a different passing work item that had
  requirements of its own; naming a harmless one with none is refused ([residual risks](docs/SECURITY_REVIEW.md#residual-risks)).
- **Separation of duties needs separate people.** A champion's own verification counts as confirmed (the panel says
  "Verified and confirmed by the same champion"), so keep the people whose work is gated out of the champion group, or
  turn on "A champion's own verification needs a second champion".
- **The merge check gates sensitive changes.** A pull request whose files and diff touch nothing sensitive (by the
  site's path list and the diff's content) passes without an attestation, by design; an admin can widen the list
  ([security review](docs/SECURITY_REVIEW.md)).
- **Reviews take two to four minutes**, read about 30,000 characters per page, and run on Atlassian Cloud only.

## How a review works

```mermaid
flowchart LR
  WI["Story created<br/>or re-run"] --> G["Gather<br/>work item, pages, incidents<br/>as the person who triggered it"]
  G --> X["Injection check<br/>quarantined"]
  X --> N["3 independent runs<br/>each quotes its evidence"]
  N --> A["Assemble, in code<br/>quotes checked · majority vote<br/>severity table · rule floor"]
  A --> GC["Gap check<br/>at most 3 hidden candidates"]
  GC --> VF["Verifier<br/>keep or drop, with a reason"]
  VF --> VD{"Verdict<br/>computed by code"}
  VD -->|block| D["Done refused<br/>by the workflow validator"]
  VD -->|pass| S["Ed25519 merge attestation<br/>for one repo and commit"]
  S --> M["Bitbucket merge check<br/>or GitHub Action"]
  VD --> L[("Hash-chained ledger<br/>+ signed Merkle heads")]
```

Each stage is its own queue job; the verdict is computed by code from requirement states, never by a model. Every stage,
model and guard: [Threatline Engine](docs/ENGINE.md), [architecture](docs/ARCHITECTURE.md),
[built not to cry wolf](docs/DETAILS.md#built-not-to-cry-wolf-and-not-to-be-talked-round).

## Built on Atlassian

| Product | What Threatline uses |
| --- | --- |
| Forge LLMs | Threatline Engine: `claude-opus-5` for the reviews, gap check, verifier and fix check |
| Jira | Issue panel, the **Security gate** label beside every work item, the Done validator, JQL properties, a dashboard gadget, admin and posture pages |
| Confluence | Linked design pages as review input, threat-model pages, daily signed ledger heads |
| Bitbucket | A second app: the required merge check that verifies attestations |
| Rovo | The Threatline agent, 12 actions, a skill, and an MCP server so Claude Code or Cursor can read and close requirements |
| Teamwork Graph | Pull requests, deployments and linked vulnerabilities on the work item, read as the viewer |

Every surface and permission: [where Threatline shows up](docs/DETAILS.md#where-threatline-shows-up).

## Quality

2,611 tests in 215 files, 94.2% line coverage of the server code (measured 2026-12-04), a 97.4% mutation score on the files that decide the
gate, property tests of what the gate promises, Playwright journeys in a real browser with a WCAG 2.2 AA audit of every
screen, and CI that replays the recorded eval and recomputes every figure on this page from the committed reports
([tests and CI](docs/DETAILS.md#quality-tests-and-ci)).

## Install

- **Threatline for Jira** (with Confluence): [install link][jira-install]. Then run the admin wizard (Jira settings → Apps →
  Threatline) and follow [the four steps](#try-it-in-four-steps).
- **Threatline for Bitbucket**: [install link][bitbucket-install] on a workspace, then add the Jira site's public key in the
  repository's **Threatline** settings ([merge gate](docs/DETAILS.md#the-merge-gate-bitbucket-and-github)).
- **GitHub**: the [Threatline GitHub Action](docs/GITHUB.md).
- **Locally, no site needed:** [no site? no install](#no-site-no-install).

Both links install the production apps. Rovo is optional; Threatline Engine needs no setup beyond the wizard.

## Docs

| Doc | What it covers |
| --- | --- |
| [**Threatline in detail**](docs/DETAILS.md) | Everything this page leaves out: features in depth, every surface, permissions, limits, the full eval, tests and CI, what's new |
| [Judge guide](docs/JUDGE_GUIDE.md) | Install, the two-minute path, more to try, Rovo agent mode, troubleshooting |
| [Impact](docs/IMPACT.md) · [Real-world eval](docs/REAL_EVAL.md) | Who it helps and by how much, with sources; recall, false blocks and what each Engine stage adds, on data nobody wrote for it |
| [Architecture](docs/ARCHITECTURE.md) | The review flow, the risk formula, the verdict rules, packages and ports, the ledger |
| [Threatline Engine](docs/ENGINE.md) | Each pipeline stage, models and fallbacks, retries, cost, how it was measured |
| [Security review](docs/SECURITY_REVIEW.md) | Threatline threat-modelled, each control with the test that proves it |
| [MCP](docs/MCP.md) · [skill](mcp-skill/skill.md) | Coding agents reading and closing requirements |
| [GitHub](docs/GITHUB.md) · [CI verification](docs/CI_VERIFICATION.md) · [Fix check](docs/FIX_CHECK.md) | The merge gate on GitHub; tests that verify requirements; whether the pull request actually fixes each one |
| [Testing the gate](docs/TESTING.md) | Property tests of what the gate promises, and the mutation score of its decision code |
| [Separation of duties](docs/VERIFICATION.md) | Who can clear the gate: a verification counts once a champion stands behind it or the fix check shows the fix |
| [Roles and permissions](docs/ROLES.md) | Who can do what: the permission map, roles per project, approval rules, two-person break-glass |
| [House rules](docs/HOUSE_RULES.md) · [Export](docs/EXPORT.md) · [Epic threat model](docs/EPIC.md) · [Slack](docs/SLACK.md) · [Incidents](docs/INCIDENTS.md) · [Seen before](docs/MEMORY.md) · [Champion inbox](docs/CHAMPION_INBOX.md) · [Diagram](docs/DIAGRAM.md) · [Suppressions](docs/SUPPRESSIONS.md) · [Compliance](docs/COMPLIANCE.md) · [Accuracy](docs/ACCURACY.md) | Each feature in depth |
| [Operations](docs/OPERATIONS.md) | Logs to watch, alerts, re-running reviews, budgets |
| [Pilot](docs/PILOT.md) | A two-week pilot with one team: setup, what to measure, what to ask |
| [Pricing](docs/PRICING.md) · [Licensing](docs/LICENSING.md) · [Marketplace](docs/MARKETPLACE.md) | Cost per review, price, Paid via Atlassian, listing |
| [Privacy](docs/PRIVACY.md) · [Terms](docs/TERMS.md) · [Support](docs/SUPPORT.md) | Data handling, terms, help and vulnerability reporting |
| [Screenshots](docs/screenshots/README.md) · [Devpost](docs/DEVPOST.md) | Listing images; submission text and demo script |

## Repository

```
apps/core           Threatline for Jira: Forge functions, Rovo actions and agent, MCP, Custom UI (apps/core/ui)
apps/bitbucket      Threatline for Bitbucket: merge check and repository settings
apps/github-action  Threatline merge gate for GitHub (same decision code; see docs/GITHUB.md)
apps/local          pnpm threatline: offline reviews, evals, demo signing
packages/           core (domain), crypto, db, frameworks (ASVS 5, CWE, OWASP LLM/Agentic), prompts, shared, llm-dev
evals/              cases, runner, metrics, recorded model outputs, results
e2e/                Playwright journeys (local harness in CI; optional smoke test on a real site)
mcp-skill/          the skill file for coding agents
scripts/            ledger proof verifier, layout audit, listing screenshots, review token measurement
docs/               everything linked above
```

Develop and deploy:

```bash
pnpm install && pnpm test                       # everything, from the repository root
pnpm build                                      # UI bundles and the Forge function bundle
pnpm --filter @threatline/core-app deploy:dev   # Jira app: build, refuse a stale UI, lint, deploy, smoke test
cd apps/bitbucket && forge deploy -e development
```

`deploy:prod` does the same for production. With `E2E_SITE_URL`, `E2E_ISSUE_KEY` and a session saved by
`pnpm --filter @threatline/e2e login`, it ends with the live smoke test, which also checks the deployed panel carries
the UI fingerprint just built (`apps/core/scripts/ui-fingerprint.mjs`).

[jira-install]: https://developer.atlassian.com/console/install/13898a7c-6897-48d3-a512-079d9f9f5f00?signature=AYABeCcfIQJqGrR0SUgfCmoTNmEAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB1BD8mEv4t3Ljf3OukSd5eQAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDEh%2BKItDcqUwro%2BHrQIBEIA7MA0KHRf%2BF3YuTEAMovFxVALBMAXOWvXwcePSrlXd8eWbO0Gu4PlzXePH9QGutTzgsBB7obWKVcKw55kAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHlW5ynSsuhZ7zbqiK2sh%2B2AAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMkPcTbpchY2MsayhfAgEQgDuWokoIpYBa88xi5ggk1L1JkcZBleXY2Fhu75VlWDzfTq%2FPjQu2HTJqqUvWAGr3gQmwdhbGrdneGDgHcgAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAbLrick3%2FS2k9TO8wl7jjBMAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwPyU3UXZLk3LyqQEcCARCAO56x65zN0k8TKW9hcCjB8AjClKyO30ptqnOAj2gX5CQsUchhHNyCLeBw5CSlVzbE5lnPkVzoFWWWPI9DAgAAAAAMAAAQAAAAAAAAAAAAAAAAAE5uz5LjAh1FnegGXQysekL%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADJlU7brRNHeEAgdUVuQgPgaQWe2H582mtCI1iAJ%2FP3ZS3ti2WQm0S86s3LQVssf56LpbJ8u0XxBB32s7u970Pyt6So%3D&product=jira&product=confluence
[bitbucket-install]: https://developer.atlassian.com/console/install/53a2efe5-9150-4e9a-b869-8bd2605d64e0?signature=AYABeMU6Rt2jeek7C5UOdWnYVhcAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB9X7SgA05cnObTkvhYN1xbQAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDNEhzAe7TPWDBVqk6wIBEIA7keQSd6CapbYmtUGdkeKKsGD9awYJ3ooCpMpwMF2EDUNbpBp%2F9PeiHpLYzLpKRCnH1ToDtNvaJyOei0kAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgEaeJ%2BkdCobmSDv47DLtIySAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMGEExVBpjK5bbUYmTAgEQgDvy5cWJv19sweBbrSFr5C3xdwywv%2BBv20pRtihL1aMr7o8uQnVvR9vasue1xGfDidyWyh8RzUzmiGXFBQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAWqyfoA4bYp55SbOGUdCdOkAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwmXimEV%2FsYgm0GihwCARCAO2yT52i7N%2B%2BDNBN%2F2F87pJutoitrvTBVazhVeMuRbv%2BmP8xV9sDbTccsGcHKl%2BfdohjSFjjtL%2BQGx983AgAAAAAMAAAQAAAAAAAAAAAAAAAAANo1IMueG73KsfmrDTjuUgD%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADJ0ZrDuRm0Q%2Biua58qqR3NYv5pw6Y4tZl2HqZtAX21FXdWDPb0BBfCK40FDFpZmG9vKBDYJl3oHZ3or2flppy5yAWs%3D&product=bitbucket
