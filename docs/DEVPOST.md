# Threatline: Devpost submission and demo script

Copy the sections below into the Devpost form. The demo script is for a video of about three minutes.

## Tagline

Security review that gates Done and merge: AI threat models that quote their evidence, enforced by code the AI cannot
talk past.

## Inspiration

Every team says it does security review: a checklist in the ticket, a threat-model page nobody updates, a reviewer
pinged the night before release. It is advisory, so it loses to the deadline. AI made it worse: a chatbot will write a
threat model, but it invents risks, misses real ones, and can be talked into saying the change is fine. We wanted a
review that is specific to the work, cites its evidence, and is enforced where work finishes: Done and the merge.

## What it does

1. **Reviews the design when the story is written.** Threatline Engine runs three independent reviews on
   Atlassian-hosted Claude Opus (Forge LLMs). Each threat quotes the sentence it rests on, a verifier checks it, and text
   that tries to instruct the AI is flagged and sent to a person. A first look appears in seconds; the full review in
   two to four minutes. No setup, and nothing leaves Atlassian.
2. **Refuses Done.** A workflow validator, added in one click, blocks Done until each blocking requirement is fixed or
   its risk is accepted by a different approver with a reason and an expiry. A missing or failed review blocks too.
3. **Checks the fix.** CI sends the pull request's change and the Engine says whether it fixes each requirement,
   quoting the lines that do. Of 78 fake or incomplete fixes, 64 written blind to it, one got through.
4. **Refuses the merge.** A passing work item signs an attestation for one repository and one commit; a required
   Bitbucket merge check or the GitHub Action verifies it. Change one character and it fails.

The model proposes; code decides. Consensus, quote checks, severity, the verdict and both gates are deterministic and
tested, and the verdict is never the model's word.

**Measured on designs we did not write.** On 44 real designs (Kubernetes proposals, and features that later got a CVE)
it found 84.7% of the 72 known risks and blocked all 44; one model call alone would have found about 68%. On 25
harmless tickets collected after calibration it blocked none. And where it falls short: on designs written after the
model's training data it finds 74.6% and 77.1% on two blind sets (84.1% and 88.6% with its full threat model), it
still blocks some long design documents with no security change (8 of 25, and 2 of 21 on a fresh blind set, since a
check for whether the change touches a security surface at all; 17 and 11 before it), and its
precision so far is marked by Claude models, with human marking under way. Every run is recorded and replays in CI.

**Where you already look:** a Security gate label beside every work item, one comment when the review settles, one
click to turn requirements into tasks, **Seen before** under each threat, a Rovo agent, and an MCP server so Claude Code
or Cursor see exactly what the gate will check.

## How we built it

Two Forge apps (Jira + Confluence, and Bitbucket) and a GitHub Action, in TypeScript. Forge LLMs run Threatline Engine as
a chain of queue jobs with checkpoints; Forge SQL stores reviews, requirements and the ledger; Forge KVS and secret
storage hold policy and signing keys; Custom UI with Atlaskit for every surface. The design rule: the model proposes,
code decides. Consensus, quote grounding, scoring, the verdict and the gates are deterministic and unit-tested
(2,534 tests in 203 files, browser journeys, a 55-case eval set with poisoned twins, and a real-world eval of 44 real designs, 12 expert threat models and 90 real harmless tickets).

## Challenges

- Keeping the AI out of the decision while still using it for what it is good at: proposals and verification are
  requests; code decides what they do, and fails closed when the model errs.
- Prompt injection in design docs: a quarantined injection check runs first, the analyses read the text only inside
  nonce-fenced data blocks, and attacker text can never decide which threats are dropped or what the verdict is.
- Forge limits: every model call in its own job to fit a function timeout, and atomic usage accounting across
  parallel jobs.

## Accomplishments

- A review a developer cannot talk their way out of, that still explains itself in plain language.
- Signed attestations: change one character in the pull request and the merge check fails.
- A fix check that reads the code: on 22 real and fake fixes in four languages it called none of the 14 fake or
  incomplete ones fixed, and 1 of 64 in an adversarial set written blind to it (111 cases, eight languages); it never
  verifies an open requirement, and its "fixed" (or a champion) is what lets a developer's own verification count.
- An eval harness with recorded runs, a judge and a grader, and a CI gate that replays the production model's recordings
  and fails if recall, high-severity recall, judged precision or injection resistance drops.
- A real-world eval we did not write: 44 real designs, 12 expert threat models and 90 real harmless tickets, two sets of
  them held out and run once. It caught our own eval reading only the first 2,000 characters of a design, and keyword
  rules blocking a label change; both fixed, measured before and after. An ablation from the same recordings shows
  what each Engine stage adds (2 December recordings): one run 68%, three runs 76%, with the gap check 81%.
- Every screen passes WCAG 2.2 AA in a real browser, colour contrast included, in light and dark themes, on every CI run.

## What we learned

Precision is the product. Security teams ignore tools that cry wolf; every feature that removed noise (consensus,
verbatim quotes, coverage, the verifier) mattered more than adding threat types. And measure on data you did not
write: our own 55 cases said 97.7%; real designs said 84.7%, and real harmless tickets showed the false blocks our own set
never could, because every case in it had a threat.

## What's next

Marketplace listing, Teamwork Graph memory of incidents and postmortems from connected tools, and the fix check's
suggested changes opened as pull requests on request.

## Demo video (3:22)

A rough cut with synthetic narration is built from real screenshots of a fresh site (outside the repo, in
`threatline-video/`: `python3 build.py` renders the frames, narration and captions into `threatline-demo.mp4` and
`threatline-demo.srt`). Record your own voice over the same script for the final upload; put "Threatline" in the YouTube
title, and upload it as **public** (the Codegeist rules require a public YouTube video under 5 minutes).

| # | On screen | Narration |
| --- | --- | --- |
| 1 | Title card | Threatline. Security review that gates Done, and merge. |
| 2 | The problem | Every team says it does security review. A checklist in the ticket. A threat model page nobody updates. A reviewer pinged the night before release. It's advisory, so it loses to the deadline. And A.I. made it worse: a chatbot will write you a threat model, but it invents risks, misses real ones, and can be talked into saying the change is fine. |
| 3 | A new story on a brand-new Jira site | Here is a story on a brand-new Jira site. Customers want to export their order history as a CSV, through a shareable link to a public bucket, chosen by a customer I.D. parameter. And the link never expires. |
| 4 | Reviewed by itself on Atlassian-hosted Claude models | Nobody set anything up. Within minutes, Threatline Engine reviewed it on Atlassian-hosted Claude models: three independent analyses that must agree, and quote their evidence word for word, then a verifier that checks each threat against those quotes. It blocks Done, and merge. |
| 4b | The gate's answer where you already look, live on the site | And nobody has to open anything to know. Beside the work item, the Security gate label says it blocks Done, with what is open and the top reason, and the panel's first line names exactly what stands between this story and Done. |
| 5 | Plain language, quoted, verified, mapped to ASVS and CWE | The threats read like a colleague wrote them. Anyone who can guess the address can download other people's order history. Critical, quoted, verified, and mapped to A.S.V.S. and C.W.E. When the verifier doubts a high-severity threat, here a duplicate, it can't quietly drop it. A security champion decides. |
| 6 | Move it to Done: blocked, with the reason | Now try to ship it. Done is blocked, and Jira says exactly why: open security requirements at High or above, with a link back to the review. Missing, failed, or out of date reviews block too. The gate fails closed. |
| 7 | Prompt injection is flagged, never obeyed | Here's the attack that breaks most A.I. reviewers. This epic's design page hides an instruction telling the A.I. to approve the change. Threatline flags the page, treats the text as data, and the threats resting on it wait for a security champion. The model never decides the verdict. Code does. |
| 8 | Fix it, or accept the risk with teeth | To get to Done, you fix, or you accept. Accepting a risk takes a reason, compensating controls, an expiry, and an approver with the right role, who isn't you. |
| 9 | Each requirement is verified with the pull request as evidence | Here a developer fixed the webhook story. Each requirement is marked verified, with the pull request as its evidence. |
| 10 | Every blocking requirement handled: Done goes through | Every blocking requirement is handled, so the story is ready for Done, and this time Done goes through. |
| 11 | A signed attestation for one repository and one exact commit | Threatline then signs an attestation, for one repository, and one exact commit. |
| 12 | Live in Bitbucket: the required merge check passes | Paste it into the pull request, and the required Bitbucket merge check verifies the signature, and passes: attested by PAY ten, five requirements verified. |
| 13 | Change one character: the signature fails | Change one character, and the signature no longer verifies. |
| 14 | Without a valid attestation the required check blocks the merge | Without a valid attestation, the required check stays red, and the merge is blocked. It checks again at merge time, and the same gate runs as a GitHub Action. |
| 15 | An audit trail anyone can verify | Every acceptance, override and refusal lands in a hash-chained ledger, with signed Merkle tree heads. An auditor can download an inclusion proof, and check it offline. |
| 16 | Coding agent over MCP | And coding agents see the same requirements. Through Threatline's M.C.P. server, Claude Code or Cursor fetch exactly what the gate will check, write the fix, and mark the requirement verified with their pull request. |
| 17 | Results and tagline | Threatline. On forty-four real designs it never saw, eighty-five percent of the real risks found, and every one blocked. All fifteen poisoned design docs held. Build with context. Ship with confidence. |

## Additional info (judges only): ready-to-paste answers

Fields not listed here (submitter type, country, age, eligibility, employment, survey questions) are yours to answer.

- **Is your project new?** New (started 2026-11-14).
- **Installation link:** the "Install Threatline for Jira" link in `docs/JUDGE_GUIDE.md` (Jira + Confluence). Also give the
  Bitbucket link from the same file in the testing instructions.
- **Testing instructions:** "Follow the four steps under 'Try it in four steps' in
  https://github.com/pranavsaji/threatline#try-it-in-four-steps (one account is enough; no Rovo or Automation setup:
  Threatline Engine runs the reviews on Forge LLMs). Install links and troubleshooting: docs/JUDGE_GUIDE.md."
- **App ID:** `13898a7c-6897-48d3-a512-079d9f9f5f00` (Threatline for Jira). Threatline for Bitbucket:
  `53a2efe5-9150-4e9a-b869-8bd2605d64e0`.
- **How it meets the technology requirement:** Built entirely on Forge. Jira: issue panel, issue context (the Security
  gate label), workflow validator (the Done gate), admin and global pages, dashboard gadget, entity properties for JQL,
  issue events. Teamwork Graph: pull requests and deployments linked to the work item (the Delivery check). Confluence: design
  pages read as review context, threat-model pages and signed ledger heads published. Bitbucket: a merge check that
  verifies signed attestations. Forge LLMs: Threatline Engine (Claude models hosted by Atlassian). Rovo: an agent with
  12 actions, a reusable skill and an MCP server for coding agents. Forge SQL, KVS, secret storage and queues hold state; nothing egresses.
- **Category:** Apps for Software Teams. **Why:** it changes how software teams ship: security requirements become part
  of Done and of the merge, in Jira and Bitbucket, where developers already work.
- **Bonus prize (the form allows one):** recommended **Best Marketplace published app**: Threatline for Bitbucket was
  submitted for listing on 2026-11-24 (give the Marketplace review ticket link); Threatline for Jira will be listed as
  Paid via Atlassian after judging, because Marketplace accepts apps that require Jira and use Confluence only as paid
  apps. The MCP bonus is the most crowded (over a hundred public entries declare `rovo:mcp`). Alternative text for
  **Best app with Atlassian MCP**: Threatline's MCP tools close the loop for coding agents: Claude Code or
  Cursor read the requirements the gate checks, write the fix and its tests, mark each requirement verified with the
  pull request as evidence (ledgered), and fetch the signed merge attestation. Walkthrough: `docs/MCP.md`. The Rovo agent
  also qualifies it for Best Agents. **If the Bitbucket listing is still pending on 2026-12-20**, claim the MCP bonus
  with the text above instead: "submitted for listing" is weaker than a live listing.
- **AI tools used:** Claude Code (Claude) for pair programming and the eval harness; Forge LLMs (Claude) inside the app.
