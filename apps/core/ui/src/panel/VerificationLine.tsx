import { useState } from 'react';
import Button from '@atlaskit/button/new';
import Lozenge from '@atlaskit/lozenge';
import { token } from '@atlaskit/tokens';
import { errorText, isError, type PanelApi } from '../bridge.js';
import type { ApiError, PanelDto, Requirement } from '../types.js';
import { useInFlight } from '../components/in-flight.js';

const small = { font: token('font.body.small'), color: token('color.text.subtle') } as const;

/** The requirements the gate holds because no one independent stands behind their verification (docs/VERIFICATION.md). */
export function unconfirmedIds(v: PanelDto['verdict']): Set<string> {
  return new Set((v?.reasons ?? []).filter((r) => r.code === 'verification_unconfirmed').flatMap((r) => r.requirementIds ?? []));
}

/**
 * One quiet line under a Verified requirement: a champion stood behind it, or it waits for one. Separation of duties:
 * the person who can be gated (or their agent) can mark it Verified, but it counts towards Done only once a security
 * champion confirms it or a fix check shows the change fixes it.
 */
export function VerificationLine({ requirement, held, champion, api, onChanged }: { requirement: Requirement; held: boolean; champion: boolean; api: PanelApi; onChanged: () => void }) {
  const [notice, setNotice] = useState<string | null>(null);
  const confirming = useInFlight();
  if (requirement.status !== 'Verified') return null;
  if (!held) return requirement.confirmedBy ? <span style={small}>Confirmed by a security champion.</span> : null;

  const confirm = () =>
    confirming.run(async () => {
      const r = await (api.confirmVerification?.(requirement.id) ?? Promise.resolve<ApiError>({ error: 'unavailable' })).catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r)) return setNotice(errorText(r));
      setNotice('Confirmed. It now counts towards Done and merge.');
      onChanged();
    });

  return (
    <div style={{ display: 'grid', gap: 6 }} data-testid={`verification-${requirement.id}`}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <span style={{ ...small, display: 'inline-flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
          <Lozenge appearance="moved">Waits for a champion</Lozenge>
          It counts towards Done once a security champion confirms it, or CI sends the pull request&apos;s change and the fix check shows it is fixed.
        </span>
        {champion && (
          <Button spacing="compact" onClick={() => void confirm()} isDisabled={confirming.busy}>
            Confirm verified
          </Button>
        )}
      </div>
      {notice && (
        <span role="status" style={small}>
          {notice}
        </span>
      )}
    </div>
  );
}
