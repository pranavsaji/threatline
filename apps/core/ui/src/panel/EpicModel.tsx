import { useState } from 'react';
import Button from '@atlaskit/button/new';
import Lozenge from '@atlaskit/lozenge';
import Spinner from '@atlaskit/spinner';
import { token } from '@atlaskit/tokens';
import { errorText, isError, type PanelApi } from '../bridge.js';
import { STRIDE_LABEL } from '../components/StrideIcon.js';
import { useInFlight } from '../components/in-flight.js';
import { count } from '../text.js';
import type { ApiError, EpicGate, EpicModelDto, Severity } from '../types.js';
import { IssueLink, type OpenIssue } from './SeenBefore.js';

/** Each gate in words and a lozenge (the words differ, so colour is never the only signal). */
export const GATE: Record<EpicGate, { text: string; appearance: 'removed' | 'moved' | 'success' | 'default' }> = {
  block: { text: 'Blocks Done', appearance: 'removed' },
  stale: { text: 'Review stale', appearance: 'removed' },
  warn: { text: 'Warn only', appearance: 'moved' },
  pass: { text: 'Ready for Done', appearance: 'success' },
  not_reviewed: { text: 'Not reviewed', appearance: 'default' },
};
const SEVERITY_APPEARANCE = { Critical: 'removed', High: 'removed', Medium: 'moved', Low: 'default' } as const;
const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low'];

const subtle = { margin: 0, color: token('color.text.subtle'), font: token('font.body.small') } as const;
const cell = { textAlign: 'left', padding: 4, verticalAlign: 'top' } as const;
const dataUrl = (type: string, body: string) => `data:${type};charset=utf-8,${encodeURIComponent(body)}`;

type Pack = { name: string; markdown: string; sarif: string; hiddenThreats: number; hiddenWorkItems: number };

/**
 * On an epic (docs/EPIC.md): one threat model across the epic and the child work items this viewer can see, built from
 * their reviews with no new AI call. Loaded when opened. Children the viewer cannot open are counted, never named.
 */
export function EpicModel({ api, onOpen }: { api: PanelApi; onOpen?: OpenIssue | undefined }) {
  const [open, setOpen] = useState(false);
  const [model, setModel] = useState<EpicModelDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loading = useInFlight();
  const exporting = useInFlight();
  const [pack, setPack] = useState<Pack | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const epic = api.epic;
  if (!epic) return null;

  const load = () =>
    loading.run(async () => {
      const r = await epic().catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r)) return setError(errorText(r));
      setError(null);
      setModel(r);
    });
  const toggle = () => {
    setOpen(!open);
    if (!open && !model) void load();
  };
  const exportEpic = api.exportEpic;
  const doExport = () =>
    exporting.run(async () => {
      if (!exportEpic) return;
      const r = await exportEpic().catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r)) return setStatus(errorText(r));
      setPack(r);
      const left = [r.hiddenWorkItems ? count(r.hiddenWorkItems, 'work item') : '', r.hiddenThreats ? count(r.hiddenThreats, 'threat') : ''].filter(Boolean);
      setStatus(left.length ? `Ready. ${left.join(' and ')} you cannot open ${left.length > 1 || r.hiddenWorkItems + r.hiddenThreats > 1 ? 'are' : 'is'} left out.` : 'Ready to download.');
    });

  return (
    <section aria-label="Epic threat model" style={{ border: `1px solid ${token('color.border')}`, borderRadius: 4, padding: 8, display: 'grid', gap: 8 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <strong>Epic threat model</strong>
        <span style={subtle}>The open threats across this epic and its child work items, from their reviews. No new AI call.</span>
        <Button appearance="subtle" spacing="compact" onClick={toggle} aria-expanded={open}>
          {open ? 'Hide' : 'Show'}
        </Button>
      </div>
      {open && loading.busy && !model && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }} aria-live="polite">
          <Spinner size="small" label="Loading the epic threat model" /> Loading the epic threat model…
        </div>
      )}
      {open && error && (
        <p role="alert" style={{ ...subtle, color: token('color.text.danger') }}>
          {error}{' '}
          <Button appearance="subtle" spacing="compact" onClick={() => void load()} isDisabled={loading.busy}>
            Try again
          </Button>
        </p>
      )}
      {open && model && <ModelView model={model} onOpen={onOpen} />}
      {open && model && exportEpic && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <Button appearance="subtle" onClick={() => void doExport()} isDisabled={exporting.busy}>
            Export epic threat model
          </Button>
          {pack && (
            <>
              <a href={dataUrl('text/markdown', pack.markdown)} download={`${pack.name}.md`} style={{ color: token('color.link') }}>
                Markdown
              </a>
              <a href={dataUrl('application/sarif+json', pack.sarif)} download={`${pack.name}.sarif`} style={{ color: token('color.link') }}>
                SARIF
              </a>
            </>
          )}
          <span role="status" style={subtle}>
            {status}
          </span>
        </div>
      )}
    </section>
  );
}

function ModelView({ model, onOpen }: { model: EpicModelDto; onOpen?: OpenIssue | undefined }) {
  const children = model.items.filter((i) => !i.epic);
  const epicRow = model.items.find((i) => i.epic);
  const severities = SEVERITIES.flatMap((s) => (model.totals[s] ? [`${model.totals[s]} ${s}`] : [])).join(', ');
  const { epic: own, children: blocking } = model.blockers;
  return (
    <>
      <p style={{ margin: 0 }}>
        {count(model.threats.length, 'open threat')} across this epic and {count(children.length, 'child work item')}
        {severities ? `: ${severities}` : ''}.
      </p>

      <div aria-label="What stands between this epic and Done" role="group" style={{ display: 'grid', gap: 4 }}>
        <div style={{ display: 'flex', gap: 6, alignItems: 'baseline', flexWrap: 'wrap' }}>
          <span>The epic itself:</span>
          <Lozenge appearance={GATE[own.gate].appearance}>{GATE[own.gate].text}</Lozenge>
        </div>
        {own.reasons.length > 0 && (
          <ul aria-label="Why the epic is held" style={{ margin: 0, paddingLeft: 18, font: token('font.body.small') }}>
            {own.reasons.slice(0, 3).map((r, n) => (
              <li key={`${r.code}-${n}`}>{r.message}</li>
            ))}
          </ul>
        )}
        <p style={{ margin: 0 }}>
          {blocking.length === 0 ? (
            'No child work item’s own review blocks its Done.'
          ) : (
            <>
              {blocking.length === 1 ? 'Still blocks its own Done: ' : 'Still block their own Done: '}
              {blocking.map((k, n) => (
                <span key={k}>
                  {n > 0 && ', '}
                  <IssueLink issueKey={k} onOpen={onOpen} />
                </span>
              ))}
              .
            </>
          )}
        </p>
        <p style={subtle}>Threatline&apos;s Done gate on the epic reads the epic&apos;s own review; each story is gated on its own.</p>
      </div>

      <div style={{ overflowX: 'auto' }} tabIndex={0} role="region" aria-label="Work items in this epic">
        <table style={{ borderCollapse: 'collapse', width: '100%' }}>
          <caption style={{ ...subtle, textAlign: 'left' }}>Work items in this epic</caption>
          <thead>
            <tr>
              {['Work item', 'Gate', 'Risk', 'Open requirements', 'Open threats'].map((h) => (
                <th key={h} scope="col" style={{ ...cell, borderBottom: `1px solid ${token('color.border')}` }}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {[...(epicRow ? [epicRow] : []), ...children].map((i) => (
              <tr key={i.issueId}>
                <th scope="row" style={{ ...cell, fontWeight: 'normal' }}>
                  <IssueLink issueKey={i.issueKey} onOpen={onOpen} /> {i.summary}
                  {i.epic && <span style={subtle}> (this epic)</span>}
                </th>
                <td style={cell}>
                  <Lozenge appearance={GATE[i.gate].appearance}>{GATE[i.gate].text}</Lozenge>
                  {i.inherited && <span style={{ ...subtle, display: 'block' }}>because of a parent work item</span>}
                </td>
                <td style={cell}>{i.riskScore ?? '—'}</td>
                <td style={cell}>{i.openRequirements}</td>
                <td style={cell}>
                  {i.openThreats}
                  {i.hiddenThreats > 0 && <span style={{ ...subtle, display: 'block' }}>{count(i.hiddenThreats, 'more')} hidden</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {model.hiddenChildren > 0 && (
        <p style={subtle}>
          {model.capped ? 'At least ' : ''}
          {count(model.hiddenChildren, 'child work item')} {model.hiddenChildren === 1 ? 'is' : 'are'} not shown: you cannot open {model.hiddenChildren === 1 ? 'it' : 'them'}.
        </p>
      )}
      {model.capped && <p style={subtle}>This epic has more than {model.cap} child work items; only the first {model.cap} (oldest first) are included.</p>}

      {model.threats.length === 0 ? (
        <p style={subtle}>No open threats on the work items you can see.</p>
      ) : (
        <ul aria-label="Open threats across the epic" style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 8 }}>
          {model.threats.map((t) => (
            <li key={t.id} style={{ display: 'grid', gap: 2, paddingTop: 6, borderTop: `1px solid ${token('color.border')}` }}>
              <div style={{ display: 'flex', gap: 6, alignItems: 'baseline', flexWrap: 'wrap' }}>
                <Lozenge appearance={SEVERITY_APPEARANCE[t.severity]}>{t.severity}</Lozenge>
                <span>{t.title}</span>
                {t.waiting && <Lozenge appearance="moved">Waiting for a champion</Lozenge>}
              </div>
              <span style={subtle}>
                {STRIDE_LABEL[t.stride]}
                {t.component ? ` · ${t.component}` : ''}
                {t.cwes.length > 0 ? ` · ${t.cwes.join(', ')}` : ''}
              </span>
              {t.plainLanguage && <span style={{ font: token('font.body.small') }}>{t.plainLanguage}</span>}
              <span style={{ font: token('font.body.small') }}>
                On{' '}
                {t.items.map((x, n) => (
                  <span key={x.issueKey}>
                    {n > 0 && ', '}
                    <IssueLink issueKey={x.issueKey} onOpen={onOpen} />
                    {x.ref && ` (${x.ref})`}
                  </span>
                ))}
              </span>
              {t.reason && <span style={subtle}>Shown once: {t.reason}.</span>}
            </li>
          ))}
        </ul>
      )}
      {model.hiddenThreats > 0 && (
        <p style={subtle}>
          {count(model.hiddenThreats, 'threat')} on these work items {model.hiddenThreats === 1 ? 'cites a source' : 'cite sources'} you cannot open and {model.hiddenThreats === 1 ? 'is' : 'are'} not shown.
        </p>
      )}
    </>
  );
}
