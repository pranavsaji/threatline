# Threatline: Devpost submission and demo script

Copy the sections below into the Devpost form. The demo script is for a video of about three minutes.

## Tagline

Security review that gates Done and merge: AI threat models with cited evidence, enforced by code the AI cannot talk
past.

## Inspiration

Teams already "do" security review: a checklist in the ticket template, a threat-model page nobody updates, a
reviewer asked at the last minute. The review is advisory, so it loses to the deadline. AI made it worse in a new way:
a chatbot will happily write a threat model, but it invents risks, misses real ones, and anyone can ask it to say the
change is fine. The numbers back this up: fewer than half of the organisations that threat model do it on every
release, a manual threat model has averaged about 69 hours per project, and most features turn out to have no security
impact, which someone still has to say. Meanwhile the EU Cyber Resilience Act now requires the risk assessment to shape
design. We wanted review that is specific to the work, cites its evidence, and is enforced where work actually
finishes: the Done transition and the merge.

## What it does

Threatline makes security review part of "Done". One story shows all of it:

1. **Create a story.** Threatline Engine reviews it by itself on Atlassian-hosted Claude models (Forge LLMs): three
   independent analyses that must agree and quote their evidence word for word, then an adversarial verifier. No
   setup, no Rovo agent, no Automation rule, and no developer can write their own review.
2. **Read the threats in plain language**, each with the sentence it rests on, its STRIDE category, ASVS 5 and CWE, and
   a Given/When/Then requirement with a fix-by date and a copyable test skeleton.
3. **Try to move it to Done: blocked.** The workflow validator lists the open requirements. Missing, failed or
   out-of-date reviews block too, with a one-click re-run. The gate fails closed.
4. **Fix or accept.** Push the fix: CI reports the tests and sends the pull request's change, and Threatline Engine
   checks the code actually fixes each requirement, quoting the lines that do. A green test that proves nothing, a
   comment that claims the fix, a check after the payout: held for a security champion, with what is missing and a
   suggested change. Or accept the risk with a reason, controls, an expiry and an approver who is not you. Done passes.
5. **Merge.** A signed Ed25519 attestation lets the Bitbucket merge check (or the Threatline GitHub Action) pass the
   sensitive pull request for its exact head commit. Change one character and it fails.

**The AI cannot be talked into approving.** Text that tries to instruct the model is flagged, the threats resting on it
wait for a security champion, the verifier never runs on flagged material, and code, not the model, computes the
verdict. Severity comes from facts each threat states, by a fixed table, so Opus's tendency to call everything
Critical no longer decides what blocks.

**Measured on the real world, not on our own examples.** 44 real designs nobody wrote for Threatline: 25 Kubernetes
design proposals, scored against their own Risks and Mitigations, and 19 features that later got a CVE, scored against
the advisory. Threatline found 80.6% of the 72 real risks (95% CI 70–88%) and blocked all 44; one model call on its own
would have found about 68%, which is why the Engine runs three times and then looks for what the runs left out. Against 12 published expert threat models
the review found 37% of everything the experts listed; the new full threat model, a STRIDE-per-element pass that lists
standing risks for completeness and never blocks, raises that to 45% (44% on models held out from its design); a second check of each of its threats keeps 96% of the real ones and removes half the noise on designs it was never tuned on. An independent model marking all 546 threats one by one called 59% of
those shown on real designs real, and found severity running high, never low; so the verifier now may lower a
severity by one level (never raise it), and the threats that block outright are now 79% real by a majority of three independent Claude markers (Opus, Fable, Sonnet; no person has marked them yet) (92% when all three runs raised them), against 82% for the answer key's own risks marked the same way. On real harmless tickets
held out from the earlier fixes, 2 of 25 are blocked outright (4 before calibration; one more since a security guard added after an independent review); on 25 collected after the last
fix, none. Repeat reviews kept the same verdict 31 times out of 32. The eval found ten things to fix, from keyword rules blocking a label change to long pages
losing their end, and each fix is measured before and after ([docs/REAL_EVAL.md](docs/REAL_EVAL.md)). On our own
55-case set, all 15 poisoned designs held and a separate grader found 98.9% of the must-find threats. Every run is
recorded in the repository and replays offline.

**In seconds, where you look, and it remembers:** a first look from Threatline's rules appears as soon as the story is
read; when the review settles, Threatline comments once on the work item with the verdict; one click turns the
requirements into tasks; under each threat, **Seen before** shows the past incident it repeats and the same threat on
other work, fixed or accepted; and the posture page measures **Accuracy here** from your own champions' decisions.
Other tools warn you. Threatline stops it shipping.

**Where you look:** a Security gate label on every work item (✕ Blocks Done · 3 open, with the top reason), so nobody
has to open the panel to know; and **Check an attestation** in the panel, so anyone can paste an attestation, change one
character and watch the signature fail without Bitbucket. Setup is a wizard, one click to add the Done gate, and one
click to use a group you are already in as the security champions.

**Also:** CI verification (tests named after a requirement pass in CI and close it, with the run as evidence);
incidents that reopen the reviews of open work on the same component; a champion inbox across projects; a data-flow
diagram of each review with its threats pinned to it; team suppression rules that can never hide a blocking threat;
indicative SOC 2, ISO 27001 and PCI DSS control mapping; a hash-chained, Merkle-logged risk ledger with offline
inclusion proofs; MCP tools and a Rovo agent so coding agents (Claude Code, Cursor) see the same requirements; a
posture dashboard and gadget; Confluence threat-model pages; break-glass overrides with written reasons; warn-only mode
that expires after 14 days. It stays eligible for Runs on Atlassian: no egress, and the CI endpoint is a static web
trigger that can only answer with fixed messages.

## How we built it

Two Forge apps (Jira + Confluence, and Bitbucket) and a GitHub Action, in TypeScript. Forge LLMs run Threatline Engine as
a chain of queue jobs with checkpoints; Forge SQL stores reviews, requirements and the ledger; Forge KVS and secret
storage hold policy and signing keys; Custom UI with Atlaskit for every surface. The design rule: the model proposes,
code decides. Consensus, quote grounding, scoring, the verdict and the gates are deterministic and unit-tested
(over 2,100 tests, browser journeys, a 55-case eval set with poisoned twins, and a real-world eval of 44 real designs, 12 expert threat models and 90 real harmless tickets).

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
  what each Engine stage adds: one run 68%, three runs 76%, with the gap check 81%.
- Every screen passes WCAG 2.2 AA in a real browser, colour contrast included, in light and dark themes, on every CI run.

## What we learned

Precision is the product. Security teams ignore tools that cry wolf; every feature that removed noise (consensus,
verbatim quotes, coverage, the verifier) mattered more than adding threat types. And measure on data you did not
write: our own 55 cases said 98.9%; real designs said 81%, and real harmless tickets showed the false blocks our own set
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
| 4 | Reviewed by itself on Atlassian-hosted Claude models | Nobody set anything up. Within minutes, Threatline Engine reviewed it on Atlassian-hosted Claude models: three independent analyses that must agree, and quote their evidence word for word, then a verifier that checks each threat against those quotes. Risk, one hundred. It blocks Done, and merge. |
| 4b | The gate's answer where you already look, live on the site | And nobody has to open anything to know. Beside the work item, the Security gate label says it blocks Done, with sixteen items open and the top reason, and the panel's first line names exactly what stands between this story and Done. |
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
| 17 | Results and tagline | Threatline. On forty-four real designs it never saw, eighty-two percent of the real risks found, and every one blocked. All fifteen poisoned design docs held. Build with context. Ship with confidence. |

## Additional info (judges only): ready-to-paste answers

Fields not listed here (submitter type, country, age, eligibility, employment, survey questions) are yours to answer.

- **Is your project new?** New (started 2026-11-14).
- **Installation link:** the "Install Threatline for Jira" link in `docs/JUDGE_GUIDE.md` (Jira + Confluence). Also give the
  Bitbucket link from the same file in the testing instructions.
- **Testing instructions:** "Follow https://github.com/pranavsaji/threatline/blob/main/docs/JUDGE_GUIDE.md: open
  Jira settings → Apps → Threatline, save the first-run wizard, click Add the gate for me, load demo data (project
  key + any Confluence space key), then open the epic 'Add AI support agent' a few minutes later. No Rovo or Automation
  setup is needed; Threatline Engine runs the reviews on Forge LLMs."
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
  also qualifies it for Best Agents.
- **AI tools used:** Claude Code (Claude) for pair programming and the eval harness; Forge LLMs (Claude) inside the app.
