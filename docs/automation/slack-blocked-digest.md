# Jira Automation rule: Slack digest of blocked work

A step-by-step rule definition, not an import file. Jira Automation's export JSON carries site-specific values (the
rule's actor and project IDs, and the Slack webhook URL, which is a secret), and its component schema is not published,
so this repository does not ship a JSON file that claims to import cleanly. Build the rule from these steps; it takes
about five minutes. See [SLACK.md](../SLACK.md) for what the channel sees and why.

- **Name:** Threatline: Slack digest of blocked work
- **Scope:** the projects Threatline is enabled for (admin page → Projects). One project: Project settings → Automation.
  Several: Jira settings → System → Global automation, scoped to those projects.
- **Actor:** an account that can see exactly the work items the channel may see. The default actor, Automation for
  Jira, can usually see every work item in the rule's projects, so everything it finds is posted.
- **Trigger:** Scheduled. Daily: cron `0 0 9 ? * MON-FRI` (09:00 on weekdays). Weekly: `0 0 9 ? * MON`. Leave "Run a
  JQL search and execute actions for each work item" **off**: the rule runs once and posts one message.
- **Action:** Lookup work items, with this JQL (the admin page's Notifications → Send to Slack shows it scoped to your
  enabled projects, with a copy button):

```
threatlineState = block AND statusCategory != Done ORDER BY created ASC
```

- **Condition:** Advanced compare condition. First value `{{lookupIssues.size}}`, condition *greater than*, second value
  `0`. Without it the channel gets an empty message on days nothing is blocked.
- **Action:** Send Slack message. Webhook URL: an incoming webhook for your private security channel (Slack → Apps →
  Incoming Webhooks). Message:

```
*Blocked from Done by Threatline: {{lookupIssues.size}}*
{{#lookupIssues}}• <{{url}}|{{key}}> {{summary.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")}}: blocked
{{/}}
```

The message carries each work item's key (as a link to it), its summary, and its gate state. No threat, requirement or
design text: the rule cannot read any, because Threatline keeps threat models in Forge storage, not in Jira fields. The
summary is escaped so that a summary containing `<https://...|text>` or `<!channel>` stays plain text in Slack.

## Limits

- Lookup work items returns at most 100 work items, so `{{lookupIssues.size}}` stops at 100. With more blocked work,
  save the JQL as a Jira filter and add its link to the message.
- `threatlineState = block` matches what the Done gate does, but the property is a copy: anyone who can edit a work
  item can edit it. The digest is a reminder, never evidence. The gate reads Threatline's own storage.
- Warn-only verdicts (`threatlineState = warn`: Threatline would block, but warn-only mode lets Done through) are not
  listed. To list them too, use `threatlineState in (block, warn)` and change `: blocked` to `: blocked or warn-only`.

## Test it

Click **Run rule** on the rule's page, then open its **Audit log**: it shows the work items Lookup found and whether
Slack accepted the message. No work item blocked yet? The admin page's Demo data loads blocked examples.
