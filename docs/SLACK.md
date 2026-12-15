# Blocked work in Slack

Threatline posts nothing to Slack. Both apps declare no egress: no external host in either manifest, so Threatline
sends no data outside Atlassian, and the Jira app stays eligible for Runs on Atlassian. Slack delivery comes from Jira
Automation instead: rules you create on your site, whose **Send Slack message** action runs on Atlassian's side and
posts to a Slack incoming webhook you choose.

The rules find blocked work with JQL. Threatline copies every verdict to the `threatline.verdict` work item property,
and the Jira app's manifest indexes it for search (`jira:entityProperty`, `threatline-verdict-index`):

| JQL field | Property path | Values |
| --- | --- | --- |
| `threatlineState` | `state` | `block`, `warn` (warn-only mode), `pass` |
| `threatlineBlocking` | `blockingCount` | number of open blocking requirements |
| `threatlineMaxSeverity` | `maxOpenSeverity` | `Critical`, `High`, `Medium`, `Low` |
| `threatlineRisk` | `riskScore` | the work item's risk score |

Open work items Threatline blocks from Done (or whichever transitions the gate guards):

```
threatlineState = block AND statusCategory != Done ORDER BY created ASC
```

The admin page's **Notifications → Send to Slack** shows this JQL scoped to your enabled projects
(`project in ("PAY") AND ...`), the digest message, copy buttons and the steps.

## Two recipes

- **Digest** ([rule](automation/slack-blocked-digest.md)): on a schedule, for example 09:00 on weekdays or Mondays, one
  message listing every open blocked work item with its link.
- **Alert** ([rules](automation/slack-block-alert.md)): one message within 15 minutes of a work item starting to block.
  Jira Automation has no trigger for a property change, so the rule checks every 15 minutes and keeps its own marker
  property so each block alerts once.

Both are step-by-step definitions, not import files. Jira Automation's export JSON holds site-specific values (actor
and project IDs, and the webhook URL, which is a secret) and its component schema is not published, so this repository
does not ship JSON that claims to import cleanly. Each rule takes a few minutes to build. The JQL and messages are the
same strings the admin page shows, and a test checks that they use only fields the manifest indexes.

## What the channel sees

The Monday Confluence digest names no work items, because a page can reach people who cannot see them. A Slack channel
can too, so:

- Each message carries only the work item's **key** (linked to it), its **summary** and its **gate state**. No threat,
  requirement or design text: the rules cannot read any, because Threatline keeps threat models in its own storage,
  not in Jira fields.
- Everyone in the channel sees those keys and summaries, including people who cannot open the work items in Jira, and
  Slack keeps them under your Slack retention, outside Atlassian. Post to a **private security channel**.
- The rule searches as its **actor**. The default, Automation for Jira, can usually see every work item in the rule's
  projects, so everything it finds is posted. Pick an actor that sees only what the channel may see, and scope the rule
  to Threatline's projects.
- Summaries are escaped (`&`, `<`, `>`), so a summary cannot turn into a Slack link or an `@channel` mention.

## What it is not

The `threatline.verdict` property is a copy for search: anyone who can edit a work item can edit it. The Done gate never
reads it (it reads Threatline's own storage), so a Slack message is a reminder, never evidence. Threatline's own ops
alerts (review failure rate, budgets, warn-only) stay comments on the ops alerts work item; see
[OPERATIONS.md](OPERATIONS.md#alerts-and-what-to-do).
