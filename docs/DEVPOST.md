# Threatline: Devpost submission and demo script

Copy the sections below into the Devpost form. The demo script is for a video of about three minutes.

## Tagline

AI security design review for every Jira story: threat models that quote the design, enforced at Done and merge by
code the AI cannot talk past.

## Inspiration

A story says customers can share a receipt through a link built from the order number. It reads fine, it ships on
Friday, and from then on anyone can read every customer's receipt by changing one number in the link. Nobody looked at
the design, because nobody had to. Every team says it does security review: a checklist in the ticket, a threat-model
page nobody updates, a reviewer pinged the night before release. It is advisory, so it loses to the deadline. AI made
it worse: a chatbot will write a threat model, but it invents risks, misses real ones, and can be talked into saying
the change is fine. We wanted a review that is specific to the work, cites its evidence, and is enforced where work
finishes: Done and the merge.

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

**Against the obvious alternatives.** One model call, the obvious way to build this, finds 68% of the 72 known risks in
44 real designs; Threatline's pipeline found 81% on the same recorded reviews, and finds 88.9% today. A gate that trusts
the developer's "verified" passes all 78 fake or incomplete fixes in the fix-check set; Threatline's fix check passed 1.

**Measured on designs we did not write.** On 44 real designs (Kubernetes proposals, and features that later got a CVE)
it found 88.9% of the 72 known risks; on 47 designs written after the model's training data, held out and run once, it
finds 71.7%. It blocked none of 25 short harmless tickets, but still blocks some long design documents with no
security change (6 of 25). Of the threats that block, 80-90% are real by three markers: Claude models, OpenAI's
GPT-5.5 marking blind (16 of 20), and the author by hand (18 of 20); an outside reviewer's marks are next. Every run
is recorded and replays in CI; the full numbers are in docs/REAL_EVAL.md.

**Where you already look:** a Security gate label beside every work item, one comment when the review settles, one
click to turn requirements into tasks, **Seen before** under each threat, a Rovo agent, and an MCP server so Claude Code
or Cursor see exactly what the gate will check.

## How we built it

Two Forge apps (Jira + Confluence, and Bitbucket) and a GitHub Action, in TypeScript. Forge LLMs run Threatline Engine as
a chain of queue jobs with checkpoints; Forge SQL stores reviews, requirements and the ledger; Forge KVS and secret
storage hold policy and signing keys; Custom UI with Atlaskit for every surface. The design rule: the model proposes,
code decides. Consensus, quote grounding, scoring, the verdict and the gates are deterministic and unit-tested
(2,611 tests in 215 files, browser journeys, a 55-case eval set with poisoned twins, and a real-world eval of 44 real designs, 12 expert threat models and 90 real harmless tickets).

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
write: our own 55 cases said 97.7%; real designs said 88.9%, and real harmless tickets showed the false blocks our own set
never could, because every case in it had a threat.

## What's next

Marketplace listing, Teamwork Graph memory of incidents and postmortems from connected tools, and the fix check's
suggested changes opened as pull requests on request.

## Demo video (3:00)

The final cut is built outside the repo in `threatline-video/v5/` (`python3 voice.py` for the narration, then
`python3 build.py`): `threatline-v5.mp4` (1920×1080, 30 fps, about −16 LUFS), `threatline-v5.srt`, the thumbnail and
`youtube.md` (title, description with sources and the music credit, chapters). Narration is the author's cloned voice.
All product footage is screen-recorded live: Jira Cloud and Bitbucket Cloud on the threatline-demo site, and a real
Claude Code session calling Threatline over MCP (recorded on the development site, labelled as such). It is public on
YouTube: https://www.youtube.com/watch?v=U8euhc9-CL0 (the Codegeist rules require a public video under 5 minutes).

It tells one story. PAY-19, a story that shares order receipts through links built from sequential order ids, is
blocked at Done (0:00). Why design review gets skipped (0:21). How Threatline decides (0:26). Act 1 on the same story:
it is written, reviewed on its own in about three minutes, its threats quote the design, its requirements become seven
Jira tasks mapped to controls, and Done stays shut (0:32). Act 2 stays on PAY-19: the requirements are marked verified
against a pull request that only encodes the order number, and the fix check says not fixed (1:09); the real fix (a random
token, private headers, a redacted view) shows the line that fixes each requirement, Threatline signs an attestation for
that commit, Bitbucket's merge check refuses the sensitive files until the attestation is in the pull request, then passes,
the pull request merges, and Jira moves PAY-19 to Done (1:27). Attestations signed for another repository or edited by one
character are refused live (1:56). Two more features: prompt injection held, and Claude Code over MCP (2:01). Audit
ledger and compliance export (2:16). Published accuracy, including that long design documents are still sometimes blocked wrongly (2:26). End card with the direct install link (2:51). The narration with its sources is in
`threatline-video/v5/script.json`; its closing claim:

> Most tools never publish their accuracy. We do. Eighty-nine percent of real risks found, across forty-four real designs, and seven in ten on forty-seven newer designs it had never seen. None of twenty-five harmless tickets blocked. All fifteen poisoned designs held. And a review takes about three minutes.

The 44 real designs were measured again after each fix, so they are a development set; the 47 newer designs are the
three blind sets written after the model's training data and never tuned on (162 of 226 risks found by the review,
71.7%; [REAL_EVAL](REAL_EVAL.md)). The 25 harmless tickets are held-out 3, the one set no fix has seen. "About three
minutes" is a live review on the demo site (PAY-19 was reviewed in about three minutes); the median of the eval runs
through `claude -p` is under two and a half.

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
- **Bonus prize (the form allows one):** **Best Marketplace published app** (chosen and submitted on 2026-12-16). The rules
  accept an app "published to the Marketplace or submitted for listing", with either the listing link or the Marketplace
  review ticket link. Threatline for Bitbucket was submitted for listing on 2026-11-24; that review timed out on
  2026-12-08, and after the security questionnaire, Privacy & Security tab and partner identity form were completed it
  was resubmitted on 2026-12-20 (review ticket http://go.atlassian.com/marketplace-support/ECOHELP-200739, the link
  on the Devpost form); Threatline for Jira will be listed as
  Paid via Atlassian after judging, because Marketplace accepts apps that require Jira and use Confluence only as paid
  apps. The MCP bonus is the most crowded (over a hundred public entries declare `rovo:mcp`). Alternative text for
  **Best app with Atlassian MCP**: Threatline's MCP tools close the loop for coding agents: Claude Code or
  Cursor read the requirements the gate checks, write the fix and its tests, mark each requirement verified with the
  pull request as evidence (ledgered), and fetch the signed merge attestation. Walkthrough: `docs/MCP.md`. The Rovo agent
  also qualifies it for Best Agents. A pending listing is enough for the Marketplace bonus, so there is no reason to
  switch.
- **AI tools used:** Claude Code (Claude) for pair programming and the eval harness; Forge LLMs (Claude) inside the app.
