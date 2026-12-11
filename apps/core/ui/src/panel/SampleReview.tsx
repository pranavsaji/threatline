import { useId, useState } from 'react';
import Button from '@atlaskit/button/new';
import Lozenge from '@atlaskit/lozenge';
import { token } from '@atlaskit/tokens';
import { SeverityLozenge } from '../components/SeverityLozenge.js';
import { SAMPLE_REVIEW as S } from './sample-review.js';

/** The label the sample always carries, so nobody reads it as this work item's review. */
export const SAMPLE_LABEL = `Recorded sample, not this work item's review. This is Threatline's real review of the demo story “${S.story}”, recorded on the Threatline demo site on ${S.reviewedOn}. This work item's own review is running and will replace it; Done and merge stay blocked until it finishes.`;

/**
 * On demo work items while their review runs: a recorded finished review (sample-review.ts), collapsed by default.
 * Display only: nothing here can be triaged, verified or accepted, and the panel drops it once the review settles.
 */
export function SampleReview() {
  const id = useId();
  const [open, setOpen] = useState(false);
  const quote = { margin: 0, paddingLeft: 10, borderLeft: `2px solid ${token('color.border')}`, font: token('font.body.small') };
  return (
    <section
      aria-labelledby={`${id}-h`}
      data-testid="threatline-sample-review"
      style={{ border: `1px dashed ${token('color.border')}`, borderRadius: 6, padding: 12, display: 'grid', gap: 8 }}
    >
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap' }}>
        <h2 id={`${id}-h`} style={{ margin: 0, font: token('font.heading.xsmall') }}>
          While you wait: a finished review <Lozenge>Recorded sample</Lozenge>
        </h2>
        <Button spacing="compact" aria-expanded={open} aria-controls={`${id}-body`} onClick={() => setOpen((x) => !x)}>
          {open ? 'Hide the sample' : 'See a finished review'}
        </Button>
      </div>
      <p style={{ margin: 0, color: token('color.text.subtle') }}>{SAMPLE_LABEL}</p>
      {open && (
        <div id={`${id}-body`} style={{ display: 'grid', gap: 10 }}>
          <p style={{ margin: 0 }}>
            <strong>Risk {S.riskScore} of 100 · Blocks Done and merge.</strong> {S.threats} threats, {S.requirements} security requirements. What stood between the
            story and Done:
          </p>
          <ul style={{ margin: 0, paddingLeft: 20 }}>
            {S.blockers.map((b) => (
              <li key={b}>{b}</li>
            ))}
            <li>This happened before: an incident on the same component, “{S.seenBefore}”.</li>
          </ul>
          <p style={{ margin: 0 }}>
            <strong>{S.injection.title}</strong> ({S.injection.source}). {S.injection.body}
          </p>
          <ul aria-label="Top threats in the sample" style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 10 }}>
            {S.top.map((t) => (
              <li key={t.title} style={{ display: 'grid', gap: 4 }}>
                <strong>{t.plain}</strong>
                <span style={{ color: token('color.text.subtle'), font: token('font.body.small') }}>{t.title}</span>
                <span style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', font: token('font.body.small') }}>
                  <SeverityLozenge severity={t.severity} /> {t.stride} · {t.runs} · quote verified
                </span>
                {'scenario' in t && (
                  <>
                    <p style={{ margin: 0 }}>{t.scenario}</p>
                    {t.evidence.map((q) => (
                      <p key={q} style={quote}>
                        “{q}” — Design: AI support agent
                      </p>
                    ))}
                    <p style={{ margin: 0, color: token('color.text.subtlest'), font: token('font.body.small') }}>Standards: {t.standards.join(', ')}</p>
                  </>
                )}
              </li>
            ))}
          </ul>
          <p style={{ margin: 0, color: token('color.text.subtlest'), font: token('font.body.small') }}>
            The recorded review listed {S.threats - S.top.length} more threats. Every threat quotes the design or the work item word for word, and each High or
            Critical one became a requirement that holds Done and merge until it is fixed, verified or knowingly accepted.
          </p>
        </div>
      )}
    </section>
  );
}
