# Roadmap

Ranked by how much each widens the gap between "a security checklist" and "security that ships with the code".

## Shipped

- **Verification from CI** ([docs](CI_VERIFICATION.md)): tests named after a requirement pass in CI and close it, with
  the run as evidence.
- **Champion inbox** ([docs](CHAMPION_INBOX.md)): one queue across projects, grouped, bulk decisions.
- **Incidents reopen reviews** ([docs](INCIDENTS.md)): an incident on a component re-reviews the open work there.
- **Data-flow diagrams** ([docs](DIAGRAM.md)): each review's architecture with its threats pinned to it.
- **Team-level learning** ([docs](SUPPRESSIONS.md)): repeated dismissals become champion-approved, expiring rules that
  never hide a blocking threat.
- **Compliance evidence** ([docs](COMPLIANCE.md)): indicative SOC 2, ISO 27001 and PCI DSS control mapping, posture view
  and export.
- **Seen before** ([docs](MEMORY.md)), the first step of organisational memory: under each threat, past incidents that
  match it and the same threat on other work items, verified (with the pull request), risk-accepted (until when) or
  dismissed as a false positive; "This happened before: INC-7" in the headline when a blocking threat was an incident.
  Built from Jira incident searches and Threatline's own reviews in Forge SQL, with deterministic matching that states
  its reason, and filtered to what each viewer may open. Also in the Rovo agent's and MCP `explain-threat`.
- **Turn requirements into tasks**: one primary action under the panel's headline creates the Jira work items for every
  open requirement and links the new keys.

- **Does the pull request actually fix it?** ([docs](FIX_CHECK.md)) CI sends the pull request's change; Threatline
  Engine says, per requirement, fixed, partly fixed or not addressed, quoting the added lines that enforce it (each
  quote checked against the diff by code). A verified requirement the change does not show is fixed waits for a
  champion before Done or merge. Anything not fixed comes with what is still missing and a suggested change.
- **Past incidents in the review itself** ([docs](MEMORY.md#in-the-review)): the gap check walks each past incident in
  the review context and asks whether this design repeats it.
- **Fix brief** ([docs](FIX_CHECK.md#fix-brief-from-not-fixed-to-a-pull-request)): a requirement the pull request does
  not fix gets a brief on its sub-task, in the panel and over MCP, for Rovo Dev or any coding agent to open the pull
  request from. Threatline itself never writes to a repository.
- **Linked vulnerabilities** (Teamwork Graph): open vulnerabilities from connected scanners (Snyk, GitHub, Mend, ...)
  linked to the work item, in the Delivery tab, with an alert for open critical or high ones. Read as the viewer, never
  stored or sent to a model.
- **House rules** ([docs](HOUSE_RULES.md)): the organisation's own security requirements, checked on every review
  as met, not met, not applicable or unclear, quoting the design, with questions for the author when it does not say.
- **Export** ([docs](EXPORT.md)): the threat model as Markdown and SARIF 2.1.0, scoped to the viewer.
- **House rules for coding agents** ([docs](HOUSE_RULES.md#for-coding-agents-mcp-and-rovo)): `get-security-requirements`
  and `get-review` return the organisation's rules, which are not met or unclear, and the questions for the author, so
  a coding agent reads them before writing code; the Rovo agent reports them when it answers about a work item.
- **Blocked work in Slack** ([docs](SLACK.md)): a daily or weekly digest and a within-15-minutes alert, built as Jira
  Automation rules over the indexed verdict, so Threatline itself still sends nothing outside Atlassian. Key, summary,
  gate state and link only.
- **Epic threat model** ([docs](EPIC.md)): one threat model across an epic and its stories, from their reviews with no
  new model call: each story's gate, risk and open requirements, the same threat on several stories once, totals by
  severity and what stands between the epic and Done; children the viewer cannot open are counted, never named.
  Exports as Markdown and SARIF.

## Next

1. **Teamwork Graph memory.** Seen before and the gap check read Jira and Threatline's own history today. Teamwork
   Graph has no incident type for connected tools yet (checked against the live schema on 2026-11-30: it has an Opsgenie
   team type, but no incidents; vulnerabilities are shown since 6.0.0). When it does:
   incidents and postmortems from Opsgenie and others as review context, filtered to what each viewer may see.
2. **Marketplace listing**, with per-site model and budget controls.
