/**
 * Blocked work in Slack through the site's own Jira Automation rules (docs/SLACK.md). Threatline sends nothing to Slack
 * and declares no egress: the rules search the `threatline.verdict` property that the manifest indexes for JQL
 * (`threatlineState`), and Automation's Send Slack message action posts from Atlassian's side. The docs quote these
 * strings word for word, and a test checks that both use only aliases the manifest indexes.
 */
export const SLACK_DOCS_URL = 'https://github.com/pranavsaji/threatline/blob/main/docs/SLACK.md';

/** `"PAY", "WEB"`: quoted, so a project key that is also a JQL word still parses. */
const scope = (projects: readonly string[]) => (projects.length ? `project in (${projects.map((p) => `"${p.replace(/[^A-Za-z0-9_]/g, '')}"`).join(', ')}) AND ` : '');

/** Open work items Threatline blocks from Done, oldest first. Without projects, every project the rule's scope covers. */
export const blockedJql = (projects: readonly string[] = []) => `${scope(projects)}threatlineState = block AND statusCategory != Done ORDER BY created ASC`;

/**
 * The alert rule's second half: work items whose marker may say "already alerted" but that no longer block (or went to
 * Done in the last day), so a later block alerts again.
 */
export const clearedJql = (projects: readonly string[] = []) =>
  `${scope(projects)}((threatlineState in (pass, warn) AND statusCategory != Done) OR (threatlineState is not EMPTY AND statusCategory = Done AND statusCategoryChangedDate >= -1d))`;

/** The issue property the alert rule sets so each block alerts once. Not Threatline's: the rule writes and reads it. */
export const ALERT_MARKER = 'threatline_slack_alert';

/** A summary as Slack mrkdwn text: `&`, `<` and `>` escaped, so it cannot become a link or a mention. */
const safe = (summary: string) => `{{${summary}.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")}}`;

/** The digest: one message, key, summary and link per work item (Lookup work items returns at most 100). */
export const DIGEST_MESSAGE = [`*Blocked from Done by Threatline: {{lookupIssues.size}}*`, `{{#lookupIssues}}• <{{url}}|{{key}}> ${safe('summary')}: blocked`, '{{/}}'].join('\n');

/** The alert: one message per work item when it starts to block. */
export const ALERT_MESSAGE = `Threatline now blocks Done on <{{issue.url}}|{{issue.key}}> ${safe('issue.summary')}`;
