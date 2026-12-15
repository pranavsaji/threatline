# Epic threat model

On an epic, the issue panel has an **Epic threat model** section: one threat model across the epic and its child work
items, built from the reviews Threatline already has. It makes no model call, stores nothing and gates nothing. It
loads when you click **Show**.

## What it shows

- **Each work item** you can open: the epic first, then its children in the order they were created. For each, its
  gate (**Blocks Done**, **Warn only**, **Ready for Done**, **Not reviewed**, or **Review stale** when the design or
  linked work changed since the review), its risk score, its open requirements and its open threats. A child that is
  blocked only because its epic blocks says so ("because of a parent work item").
- **The open threats across them**, most severe first. A threat is open when it is confirmed, waiting for a security
  champion or proposed, is not for information only, and its requirement is not verified, risk-accepted or not
  applicable. The same threat on several work items is listed once, with each work item and its T-n number in that
  work item's own panel, and the reason they were taken as one.
- **Totals by severity**, each listed threat counted once at its highest severity.
- **What stands between the epic and Done.** Threatline's Done gate on the epic reads the epic's own review, so the
  section shows that gate and its reasons. It also names the children whose own review still blocks their Done (a
  child blocked only by the epic is not named twice).

## How the same threat is recognised

Deterministic, with no model call (`packages/core/src/epic.ts`). Two threats on different work items are the same when
they have the same STRIDE category and the same title once case and punctuation are ignored, or when the
[Seen before](MEMORY.md) matcher says so: a CWE more specific than the STRIDE default in common with similar wording,
or the same STRIDE category and asset with similar wording, or the same STRIDE category with closely similar wording.
Each threat is compared with the most severe threat of each group, in a fixed order (severity, then work item key, then
title), so the same epic always gives the same groups. Two threats on one work item are never merged: its review kept
them apart.

## What you see, and what you do not

The children are read with a Jira search run as you (`parent = <epic>`), so Jira's own permissions decide which you
see. Children you cannot open are counted ("1 child work item is not shown: you cannot open it"), never named: no key,
summary or threat of theirs reaches the panel. Each child's review is scoped to you exactly as its own panel scopes it:
a threat that cites a source you cannot open is counted on its work item and left out of the list, and the work
item's risk score is recomputed from what you can see. The epic's own requirement work items (the children Threatline
created for the epic's requirements) are left out.

At most 100 child work items are read, oldest first. When an epic has more, the section says so, and the count of
children you cannot open is a lower bound.

## Export

**Export epic threat model** builds the same model as Markdown (`threatline-PAY-5-epic.md`) and SARIF 2.1.0
(`threatline-PAY-5-epic.sarif`), with the [export](EXPORT.md) builders:

- Markdown lists the work items with their gates and risk scores, then each threat once with a "Work items:" line.
- SARIF has one rule and one result per threat; each work item it stands on is a logical location, and the result's
  `workItems` property lists them. `automationDetails.id` is `threatline/<epic>/epic`; the run's `epic` property lists
  the work items and how many were left out.

Only what you may see is exported, and the panel says how many work items and threats were left out.

## Resolvers

`panel.epic` and `panel.epicExport`, both `review.read` ([roles](ROLES.md)). On a work item that is not an epic they
answer a validation error; for someone who cannot open the epic, not found.
