import { token } from '@atlaskit/tokens';

/** The views of the static demo (scripts/build-static-demo.mjs), each on the UI's own sample data. */
const VIEWS: ReadonlyArray<{ label: string; query: string }> = [
  { label: 'Issue panel: a finished review', query: 'state=ready' },
  { label: 'First look, while a review runs', query: 'state=reviewing' },
  { label: 'A review resting on text that tells the AI what to do', query: 'state=injection' },
  { label: 'Epic threat model', query: 'state=epic' },
  { label: 'Security gate label', query: 'view=status&state=ready' },
  { label: 'Admin', query: 'view=admin' },
  { label: 'Posture and champion inbox', query: 'view=posture' },
];

/**
 * Shown above every view of the static demo (`?demo`): this is Threatline's real interface on fixed sample data, in the
 * browser, with no Jira site, no AI call and no gate, so nobody mistakes it for a live review.
 */
export function DemoBanner({ search }: { search: string }) {
  const here = new URLSearchParams(search);
  here.delete('demo');
  const current = here.toString();
  return (
    <aside
      aria-label="About this demo"
      style={{ border: `1px solid ${token('color.border.information')}`, background: token('color.background.information'), borderRadius: 6, padding: '8px 12px', marginBottom: 12, fontSize: 13, lineHeight: '20px' }}
    >
      <strong>Sample data.</strong> Threatline's real interface on fixed sample data, running in your browser: no Jira site,
      no AI call, and nothing here gates anything. To see a live review, install it on a Jira site (
      <a href="https://github.com/pranavsaji/threatline#try-it-in-four-steps">four steps</a>).
      <nav aria-label="Demo views" style={{ marginTop: 4 }}>
        {VIEWS.map((v, n) => (
          <span key={v.query}>
            {n > 0 && ' · '}
            {v.query === current ? <span aria-current="page">{v.label}</span> : <a href={`?demo&${v.query}`}>{v.label}</a>}
          </span>
        ))}
      </nav>
    </aside>
  );
}
