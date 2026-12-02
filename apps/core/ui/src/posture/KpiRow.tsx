import { token } from '@atlaskit/tokens';
import type { PostureDto, Severity } from '../types.js';
import type { DrillQuery } from '../bridge.js';

const tile = {
  display: 'grid',
  gap: 4,
  padding: 12,
  minWidth: 0,
  width: '100%',
  borderRadius: 6,
  border: `1px solid ${token('color.border')}`,
  background: token('elevation.surface'),
  textAlign: 'left' as const,
  boxSizing: 'border-box' as const,
  margin: 0,
  color: token('color.text'),
  font: 'inherit',
};
/** Read by screen readers, not shown: the button's name starts with the words it shows (WCAG 2.5.3). */
const srOnly = { position: 'absolute', width: 1, height: 1, margin: -1, padding: 0, overflow: 'hidden', clip: 'rect(0 0 0 0)', whiteSpace: 'nowrap', border: 0 } as const;
const label = { font: token('font.body.small'), color: token('color.text.subtle') };
const value = { font: token('font.heading.large'), color: token('color.text') };

const hours = (h: number | null) => (h === null ? 'No data yet' : h < 48 ? `${Math.round(h)} h` : `${Math.round(h / 24)} days`);

/** PR-1's KPI row: equal tiles on a grid (three or six to a row, never a ragged 4 + 2). Severity counts are buttons that drill down; the rest are plain figures. */
export function KpiRow({ dto, onDrill, onExpiring }: { dto: PostureDto; onDrill: (q: DrillQuery, title: string) => void; onExpiring: () => void }) {
  const sev = (s: Severity) => (
    <li key={s} style={{ display: 'flex', margin: 0 }}>
      <button type="button" style={{ ...tile, cursor: 'pointer' }} onClick={() => onDrill({ severity: s }, `open ${s}`)}>
        <span style={label}>Open {s}</span>
        <span style={value}>{dto.openBySeverity[s]}</span>
        <span style={srOnly}>Show the work items</span>
      </button>
    </li>
  );
  return (
    <div style={{ display: 'grid', gap: 8 }}>
      <ul aria-label="Key numbers" style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', alignItems: 'stretch', gap: 8 }}>
        {sev('Critical')}
        {sev('High')}
        <li style={{ display: 'flex', margin: 0 }}>
          <button type="button" style={{ ...tile, cursor: 'pointer' }} onClick={onExpiring}>
            <span style={label}>Expiring in 14 days</span>
            <span style={value}>{dto.expiringIn14d}</span>
            <span style={srOnly}>Show the acceptances</span>
          </button>
        </li>
        <li style={{ ...tile, margin: 0 }}>
          <span style={label}>Overdue</span>
          <span style={{ ...value, ...(dto.overdue.total > 0 ? { color: token('color.text.danger') } : {}) }}>{dto.overdue.total}</span>
          {dto.overdue.bySeverity.Critical > 0 && <span style={label}>{`${dto.overdue.bySeverity.Critical} Critical`}</span>}
        </li>
        <li style={{ ...tile, margin: 0 }}>
          <span style={label}>Mean time to verify</span>
          <span style={value}>{hours(dto.meanTimeToVerifyHours)}</span>
        </li>
        <li style={{ ...tile, margin: 0 }}>
          <span style={label}>Reviews in flight</span>
          <span style={value}>{dto.inFlight}</span>
        </li>
      </ul>
      <p style={{ margin: 0, font: token('font.body.small'), color: token('color.text.subtle') }}>
        Also open:{' '}
        {(['Medium', 'Low'] as const).map((s, i) => (
          <span key={s}>
            {i > 0 && ' · '}
            <button type="button" onClick={() => onDrill({ severity: s }, `open ${s}`)} style={{ background: 'none', border: 0, padding: 0, color: token('color.link'), textDecoration: 'underline', cursor: 'pointer', font: 'inherit' }}>
              {s} {dto.openBySeverity[s]}
            </button>
          </span>
        ))}
        . Counted across {dto.issuesCounted} work item{dto.issuesCounted === 1 ? '' : 's'} you can see{dto.truncated ? ' (the most recently updated only)' : ''}.
      </p>
    </div>
  );
}
