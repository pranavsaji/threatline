import { useState, type ReactNode } from 'react';
import Button from '@atlaskit/button/new';
import { token } from '@atlaskit/tokens';
import { errorText, isError, type PanelApi } from '../bridge.js';
import { useInFlight } from '../components/in-flight.js';
import { count } from '../text.js';
import type { Threat } from '../types.js';

/**
 * Threats the verifier called repeats of `cover`, folded under it (panel/fold-repeats.ts). Collapsed by default: the list
 * shows each attack once. They still gate Done and merge until a champion decides; "Same threat: merge" merges one into
 * the cover in one click (the triage merge, ledgered like any other), and each still has its full card and triage.
 */
export function Repeats(props: { cover: Threat; repeats: readonly Threat[]; champion: boolean; api: PanelApi; onDone: () => void; render: (t: Threat) => ReactNode }) {
  const { cover, repeats, champion, api, onDone, render } = props;
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const acting = useInFlight();
  const n = repeats.length;
  const waiting = repeats.filter((r) => r.state === 'needs_human').length;
  const mergeAll = () =>
    acting.run(async () => {
      setError(null);
      for (const r of repeats) {
        const res = await api.triage({ threatId: r.id, op: 'merge', intoThreatId: cover.id }).catch(() => ({ error: 'unavailable' as const }));
        if (isError(res)) return void setError(errorText(res));
      }
      onDone();
    });
  return (
    <section aria-label={`Similar threats folded under: ${cover.plainLanguage || cover.title}`} style={{ borderTop: `1px solid ${token('color.border')}`, paddingTop: 8, display: 'grid', gap: 8 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <span style={{ color: token('color.text.subtle'), font: token('font.body.small'), flex: 1, minWidth: 200 }}>
          {count(n, 'similar threat')} the verifier thinks {n === 1 ? 'repeats' : 'repeat'} this one
          {waiting > 0 ? `; ${waiting === n ? (n === 1 ? 'it waits' : 'they wait') : `${waiting} wait`} for a champion` : ''}.
        </span>
        <Button appearance="subtle" spacing="compact" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? 'Hide' : 'Show'}
        </Button>
        {champion && (
          <Button spacing="compact" isLoading={acting.busy} isDisabled={acting.busy} onClick={() => void mergeAll()}>
            {n === 1 ? 'Same threat: merge' : `Same threat: merge all ${n}`}
          </Button>
        )}
      </div>
      {error && (
        <p role="alert" style={{ margin: 0, color: token('color.text.danger'), font: token('font.body.small') }}>
          {error}
        </p>
      )}
      {open && <div style={{ display: 'grid', gap: 8 }}>{repeats.map((r) => render(r))}</div>}
    </section>
  );
}
