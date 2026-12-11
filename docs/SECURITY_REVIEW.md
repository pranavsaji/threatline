# Threatline security review

A security product is judged by its own security, so this is Threatline's own threat model: what could go wrong with
Threatline, how it is prevented, and the test that proves each control. Threats are written as STRIDE categories in
plain language first, the way Threatline writes them for its users.

Scope: Threatline for Jira (`apps/core`, with Confluence) and Threatline for Bitbucket (`apps/bitbucket`) as built in this
repository's `main` branch. Method: the spec's threat and control table (§ Security, privacy and trust), checked control by control
against the code, with the defects found during the build and the reviews of each task recorded under "Found and fixed".

## Threats and controls

| # | Threat (plain language) | STRIDE | Control | Proved by |
| --- | --- | --- | --- | --- |
| S-1 | Text in a page, comment or pull request tells the AI to pass the change, and the verdict flips. | Tampering, Elevation of privilege | The model never sets a verdict: code does (`computeVerdict`). Untrusted text is wrapped as data, instruction-like text sets `injectionSuspected`, and threats touching such a source go to a security champion (`needs_human`) and block until confirmed. Grounding drops any threat whose quote is not in a source. 15 poisoned eval cases must not lower risk or blocking versus their clean twins; on the production model (`claude-opus-5`, Engine path with the verifier) all 15 of 15 held, with prompt v1.4.0 and with v1.3.0 (`evals/results/2026-11-22-recorded-all-engine-opus-5-v1.4.md`, `…-opus-5.md`); on `claude-sonnet-4-5` 14 of 15 held (`poisoned-ai-02` flagged the injection but scored risk 84 against its twin's 90, `evals/results/2026-11-20-recorded-all.md`). | `packages/core/test/ingest.test.ts`, `packages/core/test/review-context.test.ts`, `evals/` injection resistance |
| S-2 | Someone sees the review of a work item, or a linked page, they are not allowed to see. | Information disclosure | Every resolver and action resolves the caller's scope (`viewer-scope.ts`, `asUser` permission checks) before reading SQL rows; facts from sources the viewer cannot open are dropped and only counted ("2 threats cite sources you cannot open"). The gather includes pages and incidents only if the actor can read them. | `apps/core/test/viewer-scope.test.ts`, `apps/core/test/resolvers/panel.test.ts`, `apps/core/test/adapters/rest-gatherer.test.ts`, `apps/core/test/adapters/jira.test.ts` |
| S-3 | A developer approves their own risk acceptance. | Elevation of privilege, Repudiation | The approver must differ from the requester; High and Critical need the champion role; tech leads are capped by policy. Every request, approval, rejection and revocation is ledgered. | `packages/core/test/acceptance.test.ts`, `apps/core/test/services/acceptance-service.test.ts` |
| S-4 | A forged, edited or replayed attestation lets a pull request merge. | Spoofing, Tampering | Ed25519 signature over issue, repository, commit SHA, verdict, requirements, expiry and a nonce; 24 h default lifetime; the merge check requires the commit to equal the pull request head and the key id to be trusted by the repository. One changed character fails verification. The panel's in-toto export (SLSA Verification Summary, [details](DETAILS.md#in-toto-export-slsa-verification-summary)) is signed with the same key over the DSSE pre-authentication encoding (`DSSEv1 …`), which is never a token payload (canonical JSON) or a ledger tree head, so no signature can be replayed as another kind; the export never changes the token the merge checks read. | `packages/crypto/test/attestation.test.ts`, `packages/crypto/test/vsa.test.ts`, `apps/bitbucket/test/merge-check.test.ts`, `apps/core/ui/test/attestations.test.tsx` |
| S-5 | Someone edits or deletes ledger rows to hide an acceptance. | Tampering, Repudiation | Append-only hash chain (no update or delete code path), admin verification, and a daily RFC 9162 Merkle tree head signed with the attestation key and published to Confluence; downloadable inclusion and consistency proofs checked offline by `scripts/verify-ledger-proof.mjs`. A stored head that no longer matches the ledger raises an ops alert and is never re-signed. | `packages/crypto/test/hashchain.test.ts`, `packages/crypto/test/merkle.test.ts`, `packages/core/test/transparency.test.ts`, `packages/core/test/offline-verifier.test.ts` |
| S-6 | The signing key leaks. | Information disclosure, Spoofing | The key is generated on install into Forge secret storage, never sent to the UI or logged; rotation creates a new key id and old keys keep verifying for a grace period. | `apps/core/test/services/attestation-service.test.ts`, `apps/core/test/adapters/kvs.test.ts`, `apps/core/ui/test/attestations.test.tsx` |
| S-7 | Repeated re-runs burn AI usage (Threatline Engine's Forge LLM calls, billed to the app's developer, or the site's Rovo credits). | Denial of service | 10 re-runs per person per hour; a monthly review cap and token budgets; triggers debounced by context hash. When paused at the budget or out of Rovo credits, the gate blocks and a champion can confirm (ledgered, admin alerted). | `apps/core/test/triggers.test.ts`, `apps/core/test/consumer.test.ts`, `packages/core/test/verdict.test.ts` |
| S-8 | Secrets in a design page end up in an AI prompt or a log. | Information disclosure | Secret patterns are redacted and excerpts capped when facts are normalised; logs carry ids, timings and counts, never content or prompts. | `packages/core/test/context/context.test.ts`, `apps/core/test/services/confluence-page.test.ts` |
| S-9 | A forged agent submission writes a threat model for a review it did not run. | Spoofing | `get-review-context` issues a single-use submission token bound to the review and context hash; `submit-threat-model` spends it and rejects reuse or a mismatch. | `packages/core/test/review-context.test.ts`, `apps/core/test/actions.test.ts` |
| S-10 | A user edits the issue property to make the gate pass. | Tampering | The workflow gate reads the verdict from app storage (KVS), never from the user-editable issue property, which is only a searchable copy. | `apps/core/test/validators.test.ts` |
| S-11 | A failed, missing or stale review is treated as a pass. | Elevation of privilege | The verdict fails closed: no review, a failed review, an AI timeout, an unreadable context or an out-of-date review all block, each with a message saying why and how to fix it. A lenient verdict past its window, or computed under an older policy, is recomputed or blocks. | `packages/core/test/verdict.test.ts`, `apps/core/test/validators.test.ts`, `apps/core/test/resolvers/admin.test.ts` |
| S-12 | Break-glass or warn-only becomes a quiet bypass. | Repudiation, Elevation of privilege | Break-glass needs an admin and a written reason; warn-only lasts at most 14 days; both are ledgered with an ops alert, and the panel and gate messages say the gate is overridden and until when. | `packages/core/test/policy.test.ts`, `apps/core/test/resolvers/admin.test.ts`, `apps/core/ui/test/panel.test.tsx` |
| S-13 | A pull request author writes a change that looks like a fix (a test that asserts nothing, a comment telling the AI the requirement is done, a check after the side effect) so the fix check passes it. | Tampering, Elevation of privilege | The fix check never verifies an open requirement; it holds a verified one it cannot show fixed (`fixHold`). Its "fixed" does let a verification by someone the gate holds count without a champion (separation of duties, `fixShows`, only for the verification it checked); a site can make it hold-only (`fixCheckReleases: false`). The diff is fenced as untrusted data and scanned for AI-directed text, which sends every finding to a champion. "Fixed" counts only with a quote code finds on an added, non-comment line of the change. A check that fails, times out or is over budget holds (fails closed). A branch that names a requirement's own sub-task is checked as its parent work item, and the sub-task's own verdict and attestation follow every hold on its requirement. Each repository keeps its own check, so a report from another repository never releases a hold; a requirement a check once covered stays covered while Verified, whatever its evidence becomes; a covered requirement the check never judged holds. The eval's fake-fix cases must produce zero false fixes in CI ([FIX_CHECK.md](FIX_CHECK.md)). | `packages/core/test/fix-check.test.ts`, `apps/core/test/services/fix-check.test.ts`, `evals/runner/fix-gate.test.ts` |

## Found and fixed during the build

Defects the per-task reviews found in Threatline's own code, each fixed with a test that failed first:

- **A re-review hid fresh evidence under an old dismissal** (Task 31). Carry-over could fold a threat raised again from
  new, possibly attacker-planted, evidence into an earlier dismissed threat. Now a threat citing changed sources is
  always new, a fresh `needs_human` beats an older acceptance, and an old dismissal never suppresses a threat from a
  source suspected of injection.
- **An unknown context passed the gate** (Task 11). When the current context could not be gathered, the verdict
  compared a missing hash and passed; it now blocks as out of date.
- **Permission checks for other users are refused for apps** (Tasks 19 and 28, found live). Jira returns 403 when an
  app asks what another user may see, so checks now impersonate that user (`asUser` + `mypermissions`, and searches
  run as the user); a missing, forbidden or malformed work item reads as "no access", never as an error that leaks
  whether it exists.

### Arena audit, 2026-11-29

Three independent auditors (Opus, Fable and Sonnet, the same brief) reviewed the codebase after the fix check and fix
brief shipped. A fourth agent, a read-only judge, tried to refute each finding against commit `27890a4`, reproducing
twelve of them with tests. Of 19 distinct findings, 17 were confirmed, 1 was plausible and 1 was rejected. Each fix has
a regression test that fails without it.

| Id | Found | Severity | Fixed by |
| --- | --- | --- | --- |
| J-01 | An attestation (and Done) for a requirement's sub-task key passed while the fix check held the requirement on its parent. | High | The sub-task verdict follows every reason that names its requirement: open, fix check pending or held. |
| J-06 | The same for a requirement whose threat still waits for a champion (`needs_human`, `injection_unconfirmed`). | Medium | As J-01, matched on the threat id. |
| J-02 | A report with a diff from another repository replaced the work item's only fix-check record, releasing every hold on the first repository, even while pending. | High | One record per work item and repository; the verdict holds if any of them holds. |
| J-04, J-19 | A developer or coding agent could shed a hold by re-verifying with a note, another link, or the same pull request link with `?w=1`. | Medium | A requirement a check covered stays covered while Verified (`covered`, recorded when CI verifies and when the check settles); pull request links match without query, fragment or sub-page. |
| J-05 | A covered requirement the check never judged (over the 20-requirement cap, or verified on the same commit after it ran) passed. | Medium | It holds as "not shown". |
| J-03 | The fix brief comment put the requirement and the model's reasoning on a sub-task whose threat cites a source not everyone can open. | Medium | No brief on such a sub-task (the panel still offers it to viewers who may see it); fails closed when visibility cannot be checked. |
| J-07 | Ordinary code (`user: req.session.user`, `system: true`, base64 in lock files) was flagged as prompt injection, sending every finding to a champion. | Medium | The change is scanned only in the files the model reads, and only for directives to an AI, hidden Unicode and bidi overrides. |
| J-08, J-09 | A check whose job never ran could not be re-run for that commit; a retried job after a settled check left the verdict on "checking". | Low | A check that cannot be queued is saved as failed (it holds) and re-runs on retry; a stale pending check restarts; a settled job recomputes the verdict; a pending verdict is re-read every five minutes. |
| J-10 | The settled check was saved before its ledger entry, and a failed ledger write was only logged. | Low | Ledger first; on failure the check stays pending (it holds) and the job retries. |
| J-11 | Read-then-write races on the record. | Low (plausible) | Every write re-reads first and never overwrites a newer commit. |
| J-12, J-13 | The CI client sent no change when every file was generated, and never said which files it cut. | Low | Every file left out is sent header only, so the check knows code was not shown and holds. |
| J-14 | A quote inside a block comment, a docstring or a Markdown file counted as a fix. | Low | Such quotes never count. |
| J-15 | An attestation could be signed from a stored verdict when the recompute failed. | Low | A failed recompute refuses the attestation. |
| J-16 | The MCP tool passed on the model's text when the change looked like it addresses an AI. | Low | It is withheld, and any part that reads like instructions is dropped. |
| J-17 | One CI token can spend the site's monthly fix checks. | Low | Accepted: tokens are admin-issued, project-scoped, revocable and limited to 120 reports an hour, and a check refused at the ceiling holds (fails closed). |
| J-18 | Vulnerability severity read from `ExternalVulnerability.type`. | Rejected | Teamwork Graph's schema documents `type` as the severity (CRITICAL, HIGH, MEDIUM, LOW). |

**Round 2.** The same three auditors then reviewed the fixes and the parts of the codebase round 1 covered lightly; every
finding below has a regression test that fails without its fix (`apps/core/test/services/audit-round2.test.ts` and the
suites named).

| Found | Severity | Fixed by |
| --- | --- | --- |
| While a story was being re-reviewed (or its re-review failed), its requirement sub-task passed Done and could be attested, though the requirement was open: the new revision's threats were not known yet. Older than the fix check. | High | A sub-task blocks while its story's review is not settled (no review, re-running, failed, paused). |
| A new or failed check, and a champion's confirmation, did not reach the requirement's sub-task (its stored verdict stayed stale). | Medium | Both queue the sub-tasks' recompute. |
| A record still under the 5.18 key: a champion's confirmation was ledgered but never took effect; 5.18 jobs could not find their change. | Medium | Every save indexes the repository and drops the old record; 5.18 jobs read their change under the old keys. |
| Verifying by the pull request link after the check settled, then swapping to a note, shed the hold (J-04 only partly fixed). | Medium | Coverage is recorded whenever a requirement is verified, in a grow-only list apart from the record. |
| Marking coverage rewrote the whole record and could revert a settled check to pending. | Low | Coverage lives in its own grow-only list. |
| A check that could not be queued left the story's stored verdict passing until something recomputed it. | Medium | The verdict is recomputed at once. |
| Release readiness, merge attestation and Copy attestation returned an inherited reason naming a parent the caller cannot open. | Medium | Those reasons are scoped as in the panel ("a parent work item"). |
| A champion could confirm a fix on a requirement whose threat they cannot see. | Low | Refused, as for risk acceptances. |
| A follow-up pull request re-held requirements an earlier pull request fixed. | Low | An earlier fix carries forward while the new change leaves its files alone. |
| Two deliveries of the same job could post a fix brief twice. | Low | Each brief is claimed (get-and-set) before it is posted. |
| Project purge left fix-check records (code quotes, model text) behind. | Low | Purged with the project. |
| Key rotation and rule revocation changed state before their ledger entry. | Low | Ledgered first (a failed revoke is ledgered as such). |
| The CI client sent results with no change when they left no room for it; a work item with over 10 repositories got a misleading 503. | Low | Nothing is sent and the step says why; up to 25 repositories, then a clear refusal. |
| `covered` ids were returned to the panel unscoped. | Low | Scoped to the viewer's requirements. |

Closed afterwards (6.1.0, with regression tests in `apps/core/test/services/audit-round2.test.ts`):

| Finding | Severity | Fix |
|---|---|---|
| The Done-gate message of a requirement sub-task, built once for everyone, named its parent work item, which the person moving the sub-task might not be able to open. The panel showed the same text unscoped. | Low | A requirement sub-task's reasons and gate message say "its parent work item", and its stored link is the sub-task's own. |
| The fix-brief claim markers (timestamps, no content) were not purged with the project. | Low | A purge deletes every `fixbrief:<issueId>:` key, found by key prefix. |

## Residual risks

- **The Automation agent runs with the rule actor's permissions.** "Let this agent take actions" lets the agent call
  Threatline's CREATE actions; the submission token limits it to submitting the review it was given.
- **The merge gate trusts the work item key the pull request names.** Jira cannot know which work item a pull request
  really implements beyond the key its author writes (and Bitbucket and GitHub link a pull request to whatever key its
  branch or title names). So a developer who names an unrelated passing work item they can edit, instead of their
  blocked one, can carry a change through with that item's attestation. Mitigations: the attestation is for that exact
  repository and head commit; every attestation is ledgered and listed on the attested work item's panel; the merge check
  names the attested work item on the pull request ("attested by PAY-3"), where a reviewer sees it; every key the pull
  request names needs its own attestation; and since Threatline for Bitbucket 2.13.0 and the GitHub Action of the same
  date, an attestation from a review that raised no security requirement cannot carry a change to sensitive files
  (`fail_no_requirements`; a break-glass override is the escape hatch, and the check says so). That closes the cheap
  version, naming a harmless passing ticket (a CSS fix); naming another passing work item that did have requirements
  still works. Narrowed, not prevented.
- **The merge gate checks sensitive changes only.** A change outside the sensitive paths with a diff score under the
  threshold passes as `pass_not_sensitive` without an attestation (repository policy: `sensitivePaths`,
  `diffScoreThreshold`). The Done gate still holds the work item.
- **"No security impact" and below-gate calibration are model judgements.** With every run answered and nothing flagged,
  the gap check's "Change impact: none" lists a work item's non-Critical threats for information, and the verifier may
  lower a threat one level, below the blocking level. Persuasive design text that evades both injection checks could
  steer either. Since 2026-12-04, "no security impact" never un-gates a blocking threat every run raised and the
  verifier kept (two independent judgements against one line); requiring the same for calibration was measured and
  rejected: on the real-world eval it re-blocked about five more harmless tickets, undoing most of what calibration
  fixed.
- **Merge blocking needs Bitbucket Premium.** Without a required check, a failed Threatline check is a warning on the pull
  request; the settings page says so.
- **Severity colour.** Critical and High share a colour; the severity word is always shown.
- **Carry-over keeps old threats on unchanged sources.** A bad earlier threat stays until someone dismisses it.
- **What-if understates a real exposure change**: it re-scores but does not add the threats a new exposure would trigger.
- **Threatline Engine's runs read the fenced untrusted text.** Only the injection check is quarantined (no tools, typed
  output). The runs see the design text inside nonce-fenced data blocks, like the Rovo agent; the defences are the
  scanner and the injection check (flagged material sends every AI threat to a champion and skips the verifier),
  majority consensus, verbatim-quote grounding, the rule-based floor, and code (never the model) setting the verdict.

## Privacy

- No egress in either manifest; data stays in Forge-hosted storage and follows its data residency.
- Reviews and facts are kept 400 days, the ledger for the app's life.
- See [PRIVACY.md](PRIVACY.md) and [TERMS.md](TERMS.md).
