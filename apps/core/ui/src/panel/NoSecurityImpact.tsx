import { useState } from 'react';
import Button from '@atlaskit/button/new';
import SectionMessage from '@atlaskit/section-message';
import { token } from '@atlaskit/tokens';
import { errorText, isError, type PanelApi } from '../bridge.js';
import { useInFlight } from '../components/in-flight.js';
import { count } from '../text.js';
import type { Threat } from '../types.js';

/**
 * Threatline Engine's gap check found that the change adds or alters nothing an attacker could use (core/impact.ts):
 * its accepted, non-Critical AI threats are listed for information and gate nothing.
 */
export function NoSecurityImpact({ threats }: { threats: readonly Threat[] }) {
  // Keyword-rule advisories (kind `rules`) have their own note on the card; this banner is the gap check's judgement.
  const advisory = threats.filter((t) => t.advisory && !t.advisory.kind);
  if (advisory.length === 0) return null;
  const reason = advisory[0]!.advisory!.reason.replace(/^No security impact found in this change:?\s*/, '');
  return (
    <SectionMessage appearance="information" title="No security impact found in this change">
      <p style={{ margin: 0 }}>
        {reason ? `${reason} ` : ''}
        {count(advisory.length, 'threat')} {advisory.length === 1 ? 'is' : 'are'} listed for information and {advisory.length === 1 ? 'does' : 'do'} not block Done or merge. A
        security champion can make one blocking.
      </p>
    </SectionMessage>
  );
}

/** A champion makes an advisory threat gate again (the triage accept, ledgered like any other). */
export function MakeBlocking({ threat, api, onDone }: { threat: Threat; api: PanelApi; onDone: () => void }) {
  const acting = useInFlight();
  const [error, setError] = useState<string | null>(null);
  return (
    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
      <Button
        spacing="compact"
        isLoading={acting.busy}
        isDisabled={acting.busy}
        onClick={() =>
          void acting.run(async () => {
            setError(null);
            const r = await api.triage({ threatId: threat.id, op: 'accept' }).catch(() => ({ error: 'unavailable' as const }));
            if (isError(r)) return void setError(errorText(r));
            onDone();
          })
        }
      >
        Make blocking
      </Button>
      {error && (
        <span role="alert" style={{ color: token('color.text.danger'), font: token('font.body.small') }}>
          {error}
        </span>
      )}
    </div>
  );
}
