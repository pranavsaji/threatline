import { useEffect, useId, useState } from 'react';
import { errorText, isError, type AdminApi } from '../bridge.js';
import type { ApiError } from '../types.js';
import { field } from '../panel/form-styles.js';
import { useInFlight } from '../components/in-flight.js';
import { hint, h2, Labeled, PolicyForm, sectionStyle } from './policy-editor.js';

const EXAMPLE = ['Every new endpoint authenticates its callers.', 'Customer personal data is never sent to a third-party AI provider without a signed data processing agreement.', 'Secrets live only in the vault, never in code, config files or logs.'].join('\n');

/**
 * House rules (docs/HOUSE_RULES.md): the site's own security requirements, one per line, checked on every Threatline
 * Engine review as met, not met, not applicable or unclear. Saving replaces the list; an empty list turns the check off.
 */
export function HouseRulesEditor({ api }: { api: AdminApi }) {
  const id = useId();
  const [text, setText] = useState('');
  const [max, setMax] = useState(20);
  const [loaded, setLoaded] = useState(false);
  const { busy, run } = useInFlight();
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  useEffect(() => {
    if (!api.getHouseRules) return;
    void api
      .getHouseRules()
      .catch((): ApiError => ({ error: 'unavailable' }))
      .then((r) => {
        if (isError(r)) return setError(errorText(r));
        setText(r.rules.map((x) => x.text).join('\n'));
        setMax(r.max);
        setLoaded(true);
      });
  }, [api]);

  if (!api.getHouseRules || !api.setHouseRules) return null;
  const save = api.setHouseRules;
  const lines = text.split('\n').map((l) => l.trim()).filter(Boolean);
  const submit = () =>
    run(async () => {
      setDone(null);
      const r = await save(lines).catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r)) return setError(errorText(r));
      setError(null);
      setText(r.rules.map((x) => x.text).join('\n'));
      setDone(r.rules.length ? `Saved ${r.rules.length} house rule${r.rules.length === 1 ? '' : 's'}. The next review of each work item checks them.` : 'Saved. No house rules: reviews no longer check any.');
    });

  return (
    <section aria-labelledby={`${id}-h`} style={sectionStyle}>
      <h2 id={`${id}-h`} style={h2}>
        House rules
      </h2>
      <p style={hint}>
        Your organisation&apos;s own security requirements, one per line (at most {max}). Every AI review checks each one against the design and says met, not met, not applicable or unclear, quoting the
        design; for an unclear one it asks the author a question. Results are listed in the panel and the review comment for information: they do not block Done or merge. Each rule costs a little
        more model time per review.
      </p>
      <PolicyForm label="House rules" submitLabel="Save house rules" onSubmit={() => void submit()} busy={busy || !loaded} error={error} done={done}>
        <Labeled text={`Rules, one per line (${lines.length} of ${max})`}>
          {(fid) => <textarea id={fid} value={text} onChange={(e) => setText(e.target.value)} rows={8} placeholder={EXAMPLE} style={{ ...field, width: '100%', fontFamily: 'inherit' }} />}
        </Labeled>
      </PolicyForm>
    </section>
  );
}
