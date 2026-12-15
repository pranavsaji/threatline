import { useId, useState } from 'react';
import Button from '@atlaskit/button/new';
import { token } from '@atlaskit/tokens';
import { hint } from './policy-editor.js';
import { blockedJql, DIGEST_MESSAGE, SLACK_DOCS_URL } from './slack-recipe.js';

const code = { fontFamily: token('font.family.code'), font: token('font.body.small'), whiteSpace: 'pre-wrap' as const, wordBreak: 'break-word' as const, padding: 8, borderRadius: 4, background: token('elevation.surface.sunken'), margin: 0 };
const caption = { font: token('font.body.small'), fontWeight: token('font.weight.semibold') };

/**
 * "Send to Slack" under Notifications: the JQL and message for a Jira Automation rule that posts blocked work to Slack
 * (docs/SLACK.md). Threatline sends nothing itself and has no egress; the rule is the site's own, so no resolver.
 */
export function SlackRecipe({ projects }: { projects: readonly string[] }) {
  const id = useId();
  const [copied, setCopied] = useState<string | null>(null);
  const jql = blockedJql(projects);
  const copy = async (text: string, what: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(`Copied the ${what}. Paste it into the Automation rule.`);
    } catch {
      setCopied('Your browser blocked copying. Select the text above and copy it.');
    }
  };

  return (
    <section aria-labelledby={`${id}-h`} style={{ display: 'grid', gap: 8 }}>
      <h3 id={`${id}-h`} style={{ font: token('font.heading.xsmall'), margin: 0 }}>
        Send to Slack
      </h3>
      <p style={hint}>
        Threatline sends nothing outside Atlassian, so it does not post to Slack itself. A Jira Automation rule you own can: its Send Slack message action runs on Atlassian&apos;s side. The channel sees
        each blocked work item&apos;s key, summary and link, even people who cannot open it in Jira, so post to a private security channel.
      </p>
      <ol style={{ ...hint, paddingLeft: 20, display: 'grid', gap: 2 }}>
        <li>Project settings → Automation (or global automation, for several projects) → Create rule. Trigger: Scheduled, for example every weekday at 09:00.</li>
        <li>Action: Lookup work items, with the JQL below.</li>
        <li>Condition: Advanced compare, {'{{lookupIssues.size}}'} greater than 0.</li>
        <li>Action: Send Slack message to your channel&apos;s incoming webhook, with the message below. No threat text is sent.</li>
      </ol>
      <figure style={{ margin: 0, display: 'grid', gap: 4 }}>
        <figcaption style={caption}>JQL: open work items Threatline blocks{projects.length ? ` in ${projects.join(', ')}` : ''}</figcaption>
        <pre style={code}>{jql}</pre>
      </figure>
      <figure style={{ margin: 0, display: 'grid', gap: 4 }}>
        <figcaption style={caption}>Slack message</figcaption>
        <pre style={code}>{DIGEST_MESSAGE}</pre>
      </figure>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <Button onClick={() => void copy(jql, 'JQL')}>Copy JQL</Button>
        <Button onClick={() => void copy(DIGEST_MESSAGE, 'Slack message')}>Copy Slack message</Button>
        <a href={SLACK_DOCS_URL} target="_blank" rel="noreferrer" style={{ color: token('color.link'), font: token('font.body.small') }}>
          Full recipe, with an alert when a work item starts to block (opens in a new tab)
        </a>
      </div>
      <p role="status" style={{ ...hint, minHeight: 0 }}>
        {copied}
      </p>
    </section>
  );
}
