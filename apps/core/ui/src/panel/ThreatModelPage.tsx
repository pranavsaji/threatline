import { useState } from 'react';
import type { ApiError } from '../types.js';
import Button from '@atlaskit/button/new';
import { token } from '@atlaskit/tokens';
import { errorText, isError, type PanelApi } from '../bridge.js';
import type { PanelDto } from '../types.js';
import { useInFlight } from '../components/in-flight.js';

const dataUrl = (type: string, body: string) => `data:${type};charset=utf-8,${encodeURIComponent(body)}`;

/**
 * RQ-5: publish (or update) the Confluence threat-model page, and link to it once it exists. Also exports the threat
 * model as Markdown and SARIF 2.1.0 (docs/EXPORT.md), scoped to the viewer like the panel.
 */
export function ThreatModelPage({ dto, api }: { dto: PanelDto; api: PanelApi }) {
  const [url, setUrl] = useState<string | null>(dto.threatModelPage?.url ?? null);
  const [status, setStatus] = useState<string | null>(null);
  const { busy, run } = useInFlight();
  const canPublish = dto.roles.includes('developer') && dto.review?.status === 'ready';
  const [pack, setPack] = useState<{ name: string; markdown: string; sarif: string; hiddenThreats: number } | null>(null);
  const exporting = useInFlight();
  const exportModel = api.exportModel;
  const doExport = () =>
    exporting.run(async () => {
      if (!exportModel) return;
      const r = await exportModel().catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r)) return setStatus(errorText(r));
      setPack(r);
      setStatus(r.hiddenThreats ? `Ready. ${r.hiddenThreats} threat${r.hiddenThreats === 1 ? '' : 's'} citing sources you cannot open ${r.hiddenThreats === 1 ? 'is' : 'are'} left out.` : 'Ready to download.');
    });

  const publish = () =>
    run(async () => {
      const r = await api.publish().catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r)) return setStatus(errorText(r));
      setUrl(r.url);
      setStatus(r.created ? 'Published to Confluence.' : 'Confluence page updated.');
    });

  return (
    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', paddingTop: 8 }}>
      {url && (
        <a href={url} target="_blank" rel="noreferrer" style={{ color: token('color.link') }}>
          Open the threat-model page
        </a>
      )}
      {canPublish && (
        <Button onClick={() => void publish()} isDisabled={busy}>
          {url ? 'Update the Confluence page' : 'Publish to Confluence'}
        </Button>
      )}
      {exportModel && dto.review?.status === 'ready' && (
        <Button appearance="subtle" onClick={() => void doExport()} isDisabled={exporting.busy}>
          Export threat model
        </Button>
      )}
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
      <span role="status" style={{ font: token('font.body.small'), color: token('color.text.subtle') }}>
        {status}
      </span>
    </div>
  );
}
