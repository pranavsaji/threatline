# Jira Automation rules: Slack alert when work starts to block

A step-by-step rule definition, not an import file (see [slack-blocked-digest.md](slack-blocked-digest.md) for why).
Two rules: the first posts one message when a work item starts to block, the second resets its marker once the work item
no longer blocks, so the next block alerts again. Same scope and actor advice as the digest.

## Why it checks every 15 minutes

Threatline writes its verdict to the `threatline.verdict` issue property, and Jira Automation has no trigger for an
issue property change. Threatline cannot call Slack or start a rule itself: it declares no egress and no Automation
trigger. So the first rule looks every 15 minutes, and a work item alerts within 15 minutes of starting to block.

It remembers which work items it has alerted in its own issue property, `threatline_slack_alert`, set by Automation's
Set entity property action. Do not use a label for this: adding a label to a reviewed work item is an edit Threatline
reviews again (model spend), and with the `threatline-review` label present it also fires the
[re-run rule](../../apps/core/automation/threatline-review-rule.md).

## Rule 1: alert

- **Name:** Threatline: Slack alert when work starts to block
- **Trigger:** Scheduled, fixed rate every 15 minutes. "Run a JQL search and execute actions for each work item" **on**,
  with this JQL. "Only include work items that have changed since the last time this rule executed" **off**: a verdict
  change is a property change, which is not a field edit and need not move the work item's Updated date.

```
threatlineState = block AND statusCategory != Done ORDER BY created ASC
```

- **Condition:** Advanced compare condition. First value `{{issue.properties.threatline_slack_alert}}`, condition
  *does not equal*, second value `block`.
- **Action:** Send Slack message, to your private security channel's incoming webhook:

```
Threatline now blocks Done on <{{issue.url}}|{{issue.key}}> {{issue.summary.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")}}
```

- **Action:** Set entity property. Entity: work item. Property key `threatline_slack_alert`. Value `"block"` (with the
  quotes: the value is JSON).

## Rule 2: reset

- **Name:** Threatline: reset the Slack alert marker
- **Trigger:** Scheduled, fixed rate every 15 minutes, "Run a JQL search ..." **on**, with this JQL (open work items
  that pass or warn, and work items that went to Done in the last day):

```
((threatlineState in (pass, warn) AND statusCategory != Done) OR (threatlineState is not EMPTY AND statusCategory = Done AND statusCategoryChangedDate >= -1d))
```

- **Condition:** Advanced compare condition. First value `{{issue.properties.threatline_slack_alert}}`, condition
  *equals*, second value `block`.
- **Action:** Set entity property. Entity: work item. Property key `threatline_slack_alert`. Value `"clear"`.

## What it costs and what it cannot do

- Each run searches; work items whose condition fails do nothing. Atlassian counts Automation usage by rule runs that
  act, per its current usage model: check Automation → Usage after a day to see the cost on your plan, and lengthen the
  interval if it matters.
- The marker is an ordinary issue property: anyone who can edit the work item can change it, which can at most repeat
  or skip a Slack message. It has no effect on the Done gate.
- A work item that goes from block to pass and back to block within one 15-minute interval alerts once.
