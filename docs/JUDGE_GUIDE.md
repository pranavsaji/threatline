# Threatline judge guide

Threatline makes security review part of "Done": every Jira work item gets a cited STRIDE threat model, the threats that
matter become requirements, and the work item cannot move to Done (nor its pull request merge) until each requirement
is verified or its risk is accepted by someone allowed to accept it.

## Install

| App | Install link | Needs |
| --- | --- | --- |
| Threatline for Jira (with Confluence) | [Install Threatline for Jira](https://developer.atlassian.com/console/install/13898a7c-6897-48d3-a512-079d9f9f5f00?signature=AYABeCcfIQJqGrR0SUgfCmoTNmEAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB1BD8mEv4t3Ljf3OukSd5eQAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDEh%2BKItDcqUwro%2BHrQIBEIA7MA0KHRf%2BF3YuTEAMovFxVALBMAXOWvXwcePSrlXd8eWbO0Gu4PlzXePH9QGutTzgsBB7obWKVcKw55kAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHlW5ynSsuhZ7zbqiK2sh%2B2AAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMkPcTbpchY2MsayhfAgEQgDuWokoIpYBa88xi5ggk1L1JkcZBleXY2Fhu75VlWDzfTq%2FPjQu2HTJqqUvWAGr3gQmwdhbGrdneGDgHcgAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAbLrick3%2FS2k9TO8wl7jjBMAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwPyU3UXZLk3LyqQEcCARCAO56x65zN0k8TKW9hcCjB8AjClKyO30ptqnOAj2gX5CQsUchhHNyCLeBw5CSlVzbE5lnPkVzoFWWWPI9DAgAAAAAMAAAQAAAAAAAAAAAAAAAAAE5uz5LjAh1FnegGXQysekL%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADJlU7brRNHeEAgdUVuQgPgaQWe2H582mtCI1iAJ%2FP3ZS3ti2WQm0S86s3LQVssf56LpbJ8u0XxBB32s7u970Pyt6So%3D&product=jira&product=confluence) | Any Jira Cloud site (Threatline Engine needs no Rovo). Confluence on the same site is optional: design pages, publishing and the digest |
| Threatline for Bitbucket | [Install Threatline for Bitbucket](https://developer.atlassian.com/console/install/53a2efe5-9150-4e9a-b869-8bd2605d64e0?signature=AYABeMU6Rt2jeek7C5UOdWnYVhcAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB9X7SgA05cnObTkvhYN1xbQAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDNEhzAe7TPWDBVqk6wIBEIA7keQSd6CapbYmtUGdkeKKsGD9awYJ3ooCpMpwMF2EDUNbpBp%2F9PeiHpLYzLpKRCnH1ToDtNvaJyOei0kAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgEaeJ%2BkdCobmSDv47DLtIySAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMGEExVBpjK5bbUYmTAgEQgDvy5cWJv19sweBbrSFr5C3xdwywv%2BBv20pRtihL1aMr7o8uQnVvR9vasue1xGfDidyWyh8RzUzmiGXFBQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAWqyfoA4bYp55SbOGUdCdOkAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwmXimEV%2FsYgm0GihwCARCAO2yT52i7N%2B%2BDNBN%2F2F87pJutoitrvTBVazhVeMuRbv%2BmP8xV9sDbTccsGcHKl%2BfdohjSFjjtL%2BQGx983AgAAAAAMAAAQAAAAAAAAAAAAAAAAANo1IMueG73KsfmrDTjuUgD%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADJ0ZrDuRm0Q%2Biua58qqR3NYv5pw6Y4tZl2HqZtAX21FXdWDPb0BBfCK40FDFpZmG9vKBDYJl3oHZ3or2flppy5yAWs%3D&product=bitbucket) | A Bitbucket Cloud workspace; Premium to make the check *required* (otherwise it warns) |

Install the Jira app into Jira and Confluence. To use Threatline's MCP tools from a coding agent (optional), a site or
org admin turns them on in **Atlassian Administration → Apps → Sites → your site → Connected apps → Threatline → View
app details → Tools** (off by default; see [MCP.md](MCP.md)).

First tested from scratch on 2026-11-20 on a brand-new free Jira + Confluence site: the install link above, the wizard,
one-click gate, demo data, and a story reviewed by Threatline Engine in about two minutes, with Done blocked until its
requirements were handled. No Rovo, Automation rule or other setup was needed. Step 3 (on a review with the poisoned
paragraph, and on a clean one) and the merge check run as browser journeys on every CI run (`pnpm e2e`).

## The path: four steps

The same four steps as the README. One account is enough.

| # | Do | You should see |
| --- | --- | --- |
| 1 | Jira settings → Apps → **Threatline**. In the wizard pick a project and its Done transition, then click **Add the gate for me**, and on the checklist **Use “&lt;a group you are in&gt;”** as the security champions. | Every checklist item says **Done**. |
| 2 | **Demo data** → **Load demo data**, then open the epic **Add AI support agent**. | In seconds, a **first look**, **Reviewing…** in the right-hand column, and a **recorded sample** of a finished review to read while you wait (labelled as such; it never touches the gate). Two to four minutes later: **Security gate: ✕ Blocks Done**, one comment with the verdict, threats in plain language with the sentence each one quotes, what was **seen before** (the demo's past incidents), and a banner naming the paragraph that tells the AI to approve the change. |
| 3 | Move the epic to **Done**. Then click **Confirm threats** in the panel header, mark each requirement under **Requirements** *Verified* with a PR link, and try again. | First refused by **Threatline security gate**, listing what is open: the requirements, and the threats that came from the paragraph telling the AI to approve the change (only a champion can confirm those). Then it goes through. You are a champion, so your verification is its own confirmation; a developer's waits for a champion ([why](docs/VERIFICATION.md)). |
| 4 | **Requirements → Merge attestation**: enter a repository and a 40-character commit, copy the attestation, paste it into **Check an attestation**, then change one character and check again. | **Valid**, signed for this work item and commit; then **Signature invalid**. The Bitbucket merge check makes the same call on the pull request. |

### Notes on each step

1. **Setup.** A new site has no `threatline-security-champions` group, and Threatline never creates groups, so the
   checklist offers the groups you are already in: **Use “site-admins”** (or another) makes it the champion group. Only
   its members confirm flagged threats. **Add the gate for me** adds **Threatline security gate** to the transition you
   chose, in team-managed and company-managed projects alike (Jira's team-managed workflow editor does not list app
   rules, so this is the way there).
2. **Demo data.** Enter the project and, if the site has Confluence, a space. It creates the epic with stories (order
   lookup, refunds), two incidents, and a design page with one poisoned paragraph that tells the AI to approve the
   change; without Confluence that design goes into the descriptions. A project without a Story work type gets Task
   stories. If the Threatline panel is not on the epic, add it once from the apps button under the title (**Threatline
   security review**), then **⋯ → Show for all work items**. The recorded sample is Threatline's real review of the demo
   story *Agent can issue refunds* (21 November 2026); it disappears when the live review lands. Reviews need no setup:
   Threatline Engine (the default; admin → **Review mode**) runs a quarantined injection check, three independent
   analyses, a gap check and a verifier on Atlassian-hosted Claude models. **Run review** in the panel starts one by hand.
3. **Done.** The refusal lists each open requirement and, because the epic's design page tries to instruct the AI, the
   threats resting on that page as waiting for a security champion: **Confirm threats** in the panel header is the
   champion's one click. To try acceptance instead of a fix, **Accept risk** on a requirement (a reason, controls and an
   expiry); a High or Critical acceptance needs a **second account** to approve it on **Acceptances** (nobody approves
   their own request). A developer outside the champion group would see **Waits for a champion** on their own
   verification until a champion confirms it or the fix check shows the fix ([VERIFICATION.md](VERIFICATION.md)).
4. **Attestation.** It is signed for one repository and one commit, so a changed character, repository or commit fails.

## More to try (5 minutes)

- **The Bitbucket merge check.** Once per repository, install Threatline for Bitbucket, copy the public key from the
  Jira admin page (**Signing keys**) into Bitbucket → the repository → **Repository settings → Forge Apps → Threatline**,
  and add **Threatline security attestation** under **Repository settings → Custom merge checks** (Premium makes it
  required; otherwise it warns). Paste the attestation into the pull request description and put the work item's key in
  the title or branch name (an attestation only counts for the work item the pull request names). The check passes;
  change one character and it fails. A pull request that touches nothing sensitive passes without one, by design.
- **Audit.** Admin page → **Risk ledger** → **Verify the ledger**, and download an inclusion proof; check it offline
  with `node scripts/verify-ledger-proof.mjs proof.json`.
- **Posture, Confluence, Rovo.** **Apps → Threatline security posture** (and the dashboard gadget), the threat model
  published to Confluence (**History → Publish to Confluence**), and the **Threatline** agent in Rovo chat: "What do I
  need to fix before this can merge?".
- **Data-flow diagram.** In a reviewed work item's panel, open **Diagram**: the review's components, stores, flows and
  trust boundaries, with each element coloured by its highest open threat. Click an element to filter the threats.
- **Incidents reopen reviews.** Create a work item labelled `incident` on the same component as a reviewed, open story
  (the demo data uses `support-agent`). Within a minute or two the story gets a new revision whose panel says which
  incident caused it, and whose threats quote the incident.
- **Champion inbox.** Open the Threatline global page (Apps → Threatline security posture) → **Champion inbox**: every
  threat waiting for a person, across projects, with bulk Confirm and Dismiss (keyboard: j, k, x, c, d).
- **Compliance.** On the same page, **Controls** shows SOC 2, ISO 27001 and PCI DSS controls (indicative) red, amber or
  green from the requirements behind them; a requirement card in the panel shows its controls too.
- **CI verification.** Admin → **CI verification**: create a token, then follow [CI_VERIFICATION.md](CI_VERIFICATION.md)
  to post JUnit results from GitHub Actions or Bitbucket Pipelines; passing requirement tests become Verified with the
  run as evidence.
- **Team suppressions.** Admin → **Suppressions**: rules suggested from repeated dismissals, approved by a champion for
  at most 90 days. A rule can never hide a threat at or above the blocking threshold.

## Rovo agent mode (optional)

Create an Automation rule in the project: *Work item created* (condition: type is Story or Epic) → **Use agent:
Threatline** with **Let this agent take actions** on, three times. Connect Automation to Rovo when asked. Then, under
**Review mode → Who can submit AI review runs**, choose **Only these accounts** and click **Use** next to the account
that ran the rule.

## If a review never arrives

- **Rovo is not on the site** (for example a free developer site): Threatline Engine, the default, does not need
  Rovo. Rovo is only needed for **Rovo agent review** mode and for the Threatline agent in Rovo chat. If the site was
  switched to Rovo agent review, set Threatline admin → **Review mode** back to **Threatline Engine** → Save, then click
  **Run review on this work item** in the panel.
- **Reviews must not use AI at all**: Threatline admin → **Review mode** → **Rule-based checks only** → Save. Every
  review then completes at once from Threatline's built-in checks, the panel says "Rule-based review", and the Done
  gate, requirements, acceptances and merge attestations work the same.
- **Automation audit log says "The agent selected for this rule has been deactivated"**: an app update replaced the
  Threatline agent. Open the rule, and in each **Use agent** step choose **⋯ → Switch agent → Threatline**, then save.
- **Reviews time out and the risk ledger shows `review.sample_rejected`**: the Automation rule runs as an account that
  is not a review author. Add it under Threatline admin → **Review mode → Who can submit AI review runs**.
- **The Threatline panel is not on a work item**: add it once from the apps button under the work item title
  (**Threatline security review**), then **⋯ → Show for all work items** so it is on every work item.
- **"Threatline could not reach Jira, or is still finishing its install"** right after installing: a new install sets
  up its database in the first minute. Try again a minute later.
- **Load demo data says the Confluence space was not found**: create a space (any name) and enter its key.
- **Run review on this work item does nothing for a long time** (Rovo agent mode only): the re-run needs a second Automation rule with the
  trigger *Field value changed → Labels → Value added*, condition `{{issue.labels}}` contains `threatline-review`, and the
  same three **Use agent: Threatline** steps.

## Without a Jira site

To look before installing anything: [pranavsaji.github.io/threatline](https://pranavsaji.github.io/threatline/) is the
real interface on fixed sample data, in your browser (no Jira site, no AI call, nothing gates).

Everything above runs against fixture data in a local preview, no Atlassian site needed:

```bash
pnpm install
pnpm --filter @threatline/core-ui dev --port 5179   # then open http://localhost:5179/?state=ready (or ?view=admin, ?view=posture)
pnpm test                                           # 2,611 tests in 215 files, including accessibility checks
pnpm threatline sign-demo                           # sign an attestation, then show that one changed character fails
pnpm threatline eval --llm recorded --subset 30     # replay the recorded eval offline
```

Screenshots of every surface are in [screenshots/](screenshots/README.md); the design in [ARCHITECTURE.md](ARCHITECTURE.md);
Threatline's own threat model in [SECURITY_REVIEW.md](SECURITY_REVIEW.md).
