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

/** The same champion verified the requirement and confirmed it: their verification was their confirmation. */
const selfConfirmed = (r: Pick<Requirement, 'verifiedBy' | 'confirmedBy'>): boolean => !!r.confirmedBy && r.confirmedBy.accountId === r.verifiedBy;

/**
 * One quiet line under a Verified requirement: a champion stood behind it, or it waits for one. Separation of duties:
 * the person who can be gated (or their agent) can mark it Verified, but it counts towards Done only once a security
 * champion confirms it or a fix check shows the change fixes it. A champion's own verification confirms itself, and
 * the line says so, unless the site needs a second champion (`secondChampion`): then only another champion confirms it.
 */
export function VerificationLine({
  requirement,
  held,
  champion,
  api,
  onChanged,
  viewerAccountId,
  secondChampion = false,
}: {
  requirement: Requirement;
  held: boolean;
  champion: boolean;
  api: PanelApi;
  onChanged: () => void;
  viewerAccountId?: string;
  secondChampion?: boolean;
}) {
  const [notice, setNotice] = useState<string | null>(null);
  const confirming = useInFlight();
  if (requirement.status !== 'Verified') return null;
  const self = selfConfirmed(requirement);
  if (!held) {
    if (!requirement.confirmedBy) return null;
    return <span style={small}>{self ? 'Verified and confirmed by the same champion.' : 'Confirmed by a security champion.'}</span>;
  }
  // Under the strict rule the verifier cannot confirm their own verification: another champion does.
  const ownVerification = secondChampion && viewerAccountId !== undefined && requirement.verifiedBy === viewerAccountId;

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
          {secondChampion
            ? "This site needs a second champion: it counts towards Done once a security champion other than the one who verified it confirms it, or CI sends the pull request's change and the fix check shows it is fixed."
            : "It counts towards Done once a security champion confirms it, or CI sends the pull request's change and the fix check shows it is fixed."}
        </span>
        {champion && !ownVerification && (
          <Button spacing="compact" onClick={() => void confirm()} isDisabled={confirming.busy}>
            Confirm verified
          </Button>
        )}
      </div>
      {self && secondChampion && <span style={small}>Verified and confirmed by the same champion, which this site does not count.</span>}
      {notice && (
        <span role="status" style={small}>
          {notice}
        </span>
      )}
    </div>
  );
}
