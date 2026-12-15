import { useState } from 'react';
import Button from '@atlaskit/button/new';
import Lozenge from '@atlaskit/lozenge';
import { token } from '@atlaskit/tokens';
import type { PanelDto } from '../types.js';

type Results = NonNullable<PanelDto['houseRules']>;
type Status = Results['results'][number]['status'];

const LABEL: Record<Status, { text: string; appearance: 'removed' | 'moved' | 'success' | 'default' }> = {
  not_met: { text: 'Not met', appearance: 'removed' },
  unclear: { text: 'Unclear', appearance: 'moved' },
  met: { text: 'Met', appearance: 'success' },
  not_applicable: { text: 'Not applicable', appearance: 'default' },
};
const ORDER: Status[] = ['not_met', 'unclear', 'met', 'not_applicable'];

/**
 * The site's house rules as this review checked them (docs/HOUSE_RULES.md): the rules not met and unclear first, each
 * with the design's own words and, when unclear, the question for the author. Information only: never gating.
 */
export function HouseRules({ houseRules }: { houseRules: PanelDto['houseRules'] }) {
  const results = houseRules?.results ?? [];
  const attention = results.filter((r) => r.status === 'not_met' || r.status === 'unclear').length;
  const [open, setOpen] = useState(attention > 0);
  if (results.length === 0) return null;
  const n = (s: Status) => results.filter((r) => r.status === s).length;
  const summary = ORDER.flatMap((s) => (n(s) ? [`${n(s)} ${LABEL[s].text.toLowerCase()}`] : [])).join(', ');
  const sorted = [...results].sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status) || a.ruleId.localeCompare(b.ruleId, undefined, { numeric: true }));
  return (
    <section aria-label="House rules" style={{ border: `1px solid ${token('color.border')}`, borderRadius: 4, padding: 8, display: 'grid', gap: 6 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <strong>House rules</strong>
        <span style={{ color: token('color.text.subtle'), font: token('font.body.small') }}>{summary}</span>
        <Button appearance="subtle" spacing="compact" onClick={() => setOpen(!open)} aria-expanded={open}>
          {open ? 'Hide' : 'Show'}
        </Button>
      </div>
      {open && (
        <>
          <p style={{ margin: 0, color: token('color.text.subtle'), font: token('font.body.small') }}>
            Your site&apos;s own security rules, checked against this design. Listed for information: they do not block Done or merge.
            {houseRules?.detailsHidden ? ' This review read sources you cannot open, so only each rule and its result are shown.' : ''}
          </p>
          <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 6 }}>
            {sorted.map((r) => (
              <li key={r.ruleId} style={{ display: 'grid', gap: 2 }}>
                <div style={{ display: 'flex', gap: 6, alignItems: 'baseline', flexWrap: 'wrap' }}>
                  <Lozenge appearance={LABEL[r.status].appearance}>{LABEL[r.status].text}</Lozenge>
                  <span>
                    {r.ruleId}: {r.rule}
                  </span>
                </div>
                {r.reason && <span style={{ color: token('color.text.subtle'), font: token('font.body.small') }}>{r.reason}</span>}
                {r.quote && (
                  // Not a <blockquote>: Atlaskit's CSS reset draws its own quote marks around one, doubling ours.
                  <p style={{ margin: 0, paddingLeft: 8, borderLeft: `2px solid ${token('color.border')}`, font: token('font.body.small') }}>“{r.quote}”</p>
                )}
                {r.question && (
                  <span style={{ font: token('font.body.small') }}>
                    <strong>Question for the author:</strong> {r.question}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
