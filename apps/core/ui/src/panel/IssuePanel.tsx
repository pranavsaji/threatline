import { useCallback, useEffect, useMemo, useState } from 'react';
import type { ApiError } from '../types.js';
import Button from '@atlaskit/button/new';
import Lozenge from '@atlaskit/lozenge';
import SectionMessage from '@atlaskit/section-message';
import Spinner from '@atlaskit/spinner';
import Tabs, { Tab, TabList, TabPanel } from '@atlaskit/tabs';
import { token } from '@atlaskit/tokens';
import { errorText, isError, type PanelApi } from '../bridge.js';
import { LicenseBanner } from '../components/LicenseBanner.js';
import type { PanelDto, Threat } from '../types.js';
import { EmptyState } from './EmptyState.js';
import { CONFIRMABLE, Header } from './Header.js';
import { HowReviewed } from './HowReviewed.js';
import { count } from '../text.js';
import { ThreatDiff } from './ThreatDiff.js';
import { WhatIf } from './WhatIf.js';
import { StatusSteps } from './StatusSteps.js';
import { FirstLook } from './FirstLook.js';
import { SampleReview } from './SampleReview.js';
import { ThreatCard } from './ThreatCard.js';
import { Repeats } from './Repeats.js';
import { MakeBlocking, NoSecurityImpact } from './NoSecurityImpact.js';
import { HouseRules } from './HouseRules.js';
import { blockingThreatIds, foldRepeats, splitMinor } from './fold-repeats.js';
import { pollMs, RERUN_WAIT_MS, rerunLanded, rerunWaitOf, viewOf, type RerunWait } from './states.js';
import { useInFlight } from '../components/in-flight.js';
import { RequirementsTab } from './RequirementsTab.js';
import { AcceptancesTab } from './AcceptancesTab.js';
import { ThreatTriage } from './ThreatEditor.js';
import { ThreatModelPage } from './ThreatModelPage.js';
import { reopenedText } from './reopened.js';
import { UnhideThreat } from './UnhideThreat.js';
import { DiagramTab } from './DiagramTab.js';
import { DeliveryTab, OpenVulnerabilities, ShippedWhileOpen, prSuggestions, useDelivery } from './DeliveryTab.js';
import { useSeenBefore, type OpenIssue } from './SeenBefore.js';
import { EpicModel } from './EpicModel.js';

const STILL_STARTING = 'The review is still starting. Refresh the panel in a minute or two to see it.';
/** Threatline Engine runs several analyses and a verifier itself: two to four minutes, not one. */
const startedText = (mode: PanelDto['reviewMode']) =>
  mode === 'engine' ? 'Review started. Threatline Engine reviews take a few minutes.' : 'Review started. This usually takes about a minute.';
const NEEDS_EDIT = 'Someone with edit permission on this work item can re-run the review.';

/** Whether the header's "what to do next" list (first three reasons, shown unless the verdict passes) already carries this reason. */
function headerShows(v: PanelDto['verdict'], reason: NonNullable<PanelDto['verdict']>['reasons'][number]): boolean {
  if (!v || (v.state === 'pass' && v.overridden !== true)) return false;
  return CONFIRMABLE.has(reason.code) && v.reasons.slice(0, 3).includes(reason);
}

const DISCARD_REASON: Record<string, string> = {
  low_votes: 'Too few agent runs agreed',
  unsupported_citation: 'Its quote is not in the sources',
  duplicate_of_dismissed: 'Matches a threat your team dismissed before',
  schema: 'The agent run was not a valid threat model',
};

export function IssuePanel({ api }: { api: PanelApi }) {
  const [dto, setDto] = useState<PanelDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  /** One panel-level mutation (re-run, confirm) at a time: a double click must not queue two re-runs. */
  const acting = useInFlight();
  const busy = acting.busy;
  const loadingMore = useInFlight();
  const [notice, setNotice] = useState<string | null>(null);
  const [showDiscarded, setShowDiscarded] = useState(false);
  const [showMinor, setShowMinor] = useState(false);
  const [showWaiting, setShowWaiting] = useState<boolean | null>(null);
  const [showFullModel, setShowFullModel] = useState(false);
  const [more, setMore] = useState<{ threats: Threat[]; cursor: number | null } | null>(null);
  const [moreError, setMoreError] = useState<string | null>(null);
  /** Set after a re-run starts, until the new revision shows up (or the wait runs out). */
  const [waiting, setWaiting] = useState<RerunWait | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get();
      if (isError(r))
        setError(
          r.error === 'not_found'
            ? 'You do not have access to this work item.'
            : 'Threatline is unavailable right now. Try again in a minute.',
        );
      else {
        setDto(r);
        setError(null);
      }
    } catch {
      setError('Threatline is unavailable right now. Try again in a minute.');
    }
  }, [api]);

  useEffect(() => {
    void load();
  }, [load]);

  const view = useMemo(() => (dto ? viewOf(dto) : null), [dto]);
  const delivery = useDelivery(api, dto ? `${dto.verdict?.state ?? 'none'}:${dto.verdict?.blockingCount ?? 0}` : '');
  // Seen before: once the review is ready, and again for a new revision or a changed verdict (docs/MEMORY.md).
  const memory = useSeenBefore(api, dto?.review?.status === 'ready' ? `${dto.review.id}:${dto.verdict?.state ?? 'none'}:${dto.verdict?.blockingCount ?? 0}` : null);
  useEffect(() => {
    if (waiting && dto && rerunLanded(waiting, dto)) {
      setWaiting(null);
      // The new revision is here (its progress shows below), so "Review started" no longer says anything.
      setNotice((n) => (n === startedText('engine') || n === startedText(undefined) ? null : n));
    }
  }, [dto, waiting]);
  useEffect(() => {
    const ms = view ? pollMs(view, waiting !== null) : null;
    if (!ms) return;
    let timer: ReturnType<typeof setInterval> | null = null;
    const tick = () => {
      if (waiting && Date.now() - waiting.since >= RERUN_WAIT_MS) {
        setWaiting(null);
        setNotice(STILL_STARTING);
        return;
      }
      void load();
    };
    // A hidden tab does not poll; showing it again checks at once and resumes.
    const start = () => {
      if (timer === null && !document.hidden) timer = setInterval(tick, ms);
    };
    const stop = () => {
      if (timer !== null) clearInterval(timer);
      timer = null;
    };
    const onVisibility = () => {
      if (document.hidden) return stop();
      tick();
      start();
    };
    start();
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      stop();
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [view, waiting, load]);

  const rerun = () =>
    acting.run(async () => {
      const before = rerunWaitOf(dto, Date.now());
      const r = await api.rerun().catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r))
        return setNotice(
          (r.error === 'validation' || r.error === 'conflict') && r.message
            ? r.message
            : r.error === 'rate_limited'
              ? 'You have re-run reviews 10 times this hour. Try again later.'
              : r.error === 'not_found'
                ? 'You need edit permission on this work item to re-run the review.'
                : 'The re-run could not start. Try again.',
        );
      setNotice(startedText(dto?.reviewMode));
      // The new revision comes from a queued job, so keep checking until it appears (see pollMs).
      setWaiting({ ...before, since: Date.now() });
      void load();
    });

  const confirm = (kind: 'review' | 'budget') =>
    acting.run(async () => {
      if (!dto?.review) return;
      const r = await api.confirm(dto.review.id, kind).catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r)) return setNotice(errorText(r));
      setNotice(
        kind === 'budget'
          ? 'Confirmed. The confirmation is in the ledger and the admin was alerted.'
          : 'Threats confirmed. Their requirements now decide the gate.',
      );
      void load();
    });

  const showMore = (from: number) =>
    loadingMore.run(async () => {
      const r = await api.threats(from).catch((): ApiError => ({ error: 'unavailable' }));
      if (isError(r)) return setMoreError('Threatline could not load more threats. Try again.');
      setMoreError(null);
      setMore((m) => ({ threats: [...(m?.threats ?? []), ...r.threats], cursor: r.cursor }));
    });

  if (error)
    return (
      <SectionMessage appearance="error" title="Threatline">
        {error}
      </SectionMessage>
    );
  if (!dto || !view)
    return (
      <div style={{ padding: 16, display: 'flex', gap: 8, alignItems: 'center' }} aria-live="polite">
        <Spinner size="medium" label="Loading the security review" /> Loading the security review…
      </div>
    );

  const canRun = dto.roles.includes('developer');
  const champion = dto.roles.includes('champion');
  const settled =
    dto.review !== null && !['queued', 'gathering', 'awaiting_agent', 'modeling'].includes(dto.review.status);
  const humanReason = dto.verdict?.reasons.find((r) => r.code === 'needs_human' || r.code === 'injection_unconfirmed');
  const facts = new Map(dto.facts.map((f) => [f.id, f]));
  const threats = [...dto.threats, ...(more?.threats ?? [])];
  const folded = foldRepeats(threats);
  const listed = splitMinor(folded.top, dto.verdict?.state === 'block' ? blockingThreatIds(dto.verdict.reasons, dto.requirements) : null);
  // Threats waiting for a champion: open for a champion (they decide them) or when nothing else is listed.
  const waitingOpen = showWaiting ?? (champion || listed.main.length === 0);
  const renderThreat = (t: Threat, repeats: readonly Threat[] = []): JSX.Element => (
    <ThreatCard
      key={t.id}
      threat={t}
      facts={facts}
      covers={dto.covered.filter((c) => c.coveredBy === t.id).map((c) => c.title)}
      seenBefore={memory?.threats[t.id] ?? []}
      onOpen={openIssue}
      explain={async (x) => {
        const r = await api.explain(x.reviewId, x.id).catch((): ApiError => ({ error: 'unavailable' }));
        return isError(r) ? null : r;
      }}
    >
      {champion && settled && t.state === 'suppressed' && (
        <UnhideThreat
          threat={t}
          api={api}
          onDone={() => {
            setMore(null);
            void load();
          }}
        />
      )}
      {/* A champion's actions on one row: make an advisory threat blocking, and triage. */}
      {champion && settled && t.state !== 'suppressed' && (t.advisory || t.state !== 'dismissed') && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start', flexWrap: 'wrap' }}>
          {t.advisory && <MakeBlocking threat={t} api={api} onDone={() => { setMore(null); void load(); }} />}
          {t.state !== 'dismissed' && (
            <ThreatTriage
              threat={t}
              others={threats.filter((o) => o.id !== t.id && o.state !== 'dismissed')}
              api={api}
              onDone={() => {
                setMore(null);
                void load();
              }}
            />
          )}
        </div>
      )}
      {repeats.length > 0 && (
        <Repeats
          cover={t}
          repeats={repeats}
          champion={champion && settled}
          api={api}
          onDone={() => {
            setMore(null);
            void load();
          }}
          render={(r) => renderThreat(r)}
        />
      )}
    </ThreatCard>
  );
  // Why the current revision exists, when an incident reopened it (docs/INCIDENTS.md).
  const latestHistory = dto.history.at(-1);
  const reopened = latestHistory?.reopenedBy && latestHistory.revision === dto.review?.revision ? latestHistory.reopenedBy : null;
  const cursor = more ? more.cursor : dto.threatsCursor;
  const injected = dto.facts.filter((f) => f.injectionSuspected);
  /** Banner actions: disabled while a re-run or confirmation is in flight; no re-run for viewers who cannot edit. */
  const action = (key: string, label: string, onClick: () => void) => (
    <Button key={key} spacing="compact" isDisabled={busy} onClick={onClick}>
      {label}
    </Button>
  );
  const rerunActions = (label: string) => (canRun ? [action('rerun', label, () => void rerun())] : []);
  const needsEdit = !canRun && <p style={{ margin: '6px 0 0', color: token('color.text.subtle') }}>{NEEDS_EDIT}</p>;
  /** Custom UI runs on Atlassian's CDN origin, so a /browse link must go through the Forge router to reach Jira. */
  const openIssue: OpenIssue | undefined = api.navigate
    ? (e, key) => {
        e.preventDefault();
        void api.navigate!(`/browse/${key}`, { newTab: e.metaKey || e.ctrlKey || e.shiftKey }).catch(() => setNotice(`Could not open ${key}. Find it in Jira search.`));
      }
    : undefined;

  return (
    <main
      style={{
        display: 'grid',
        gridTemplateColumns: 'minmax(0, 1fr)',
        gap: 12,
        padding: 4,
        color: token('color.text'),
      }}
    >
      <div aria-live="polite">{notice && <SectionMessage appearance="information">{notice}</SectionMessage>}</div>
      {dto.licenseInactive && <LicenseBanner />}
      {view.state === 'not_reviewed' && dto.inScope === false ? (
        <SectionMessage appearance="information" title="Threatline is not on for this project or work type">
          {dto.scopeMessage ?? 'Threatline does not review this work item.'} A parent work item's review, if it has one, still applies at the gate.
        </SectionMessage>
      ) : view.state === 'not_reviewed' ? (
        <EmptyState onRun={() => void rerun()} canRun={canRun} busy={busy} />
      ) : (
        <>
          <Header
            dto={dto}
            {...(canRun ? { onRerun: () => void rerun() } : {})}
            busy={busy}
            tasks={{ api, onChanged: () => void load() }}
            memory={memory}
            {...(openIssue ? { onOpen: openIssue } : {})}
            {...(champion ? { onConfirm: () => void confirm('review') } : {})}
          />
          {dto.review?.modelIds.some((m) => m === 'threatline-rules' || m === 'redline-rules') && (
            <SectionMessage appearance="information" title="Rule-based review">
              AI review is off on this site, so these threats come from Threatline's built-in checks only. An admin can turn on AI review under Threatline admin → Review mode: Threatline Engine needs no Rovo.
            </SectionMessage>
          )}
          {view.state === 'in_progress' && (
            <SectionMessage appearance="information" title="Review in progress">
              <StatusSteps steps={view.steps} />
            </SectionMessage>
          )}
          {/* Shown only while the review runs; the settled review replaces it (and includes the same rule checks). */}
          {view.state === 'in_progress' && dto.firstLook && <FirstLook firstLook={dto.firstLook} facts={facts} />}
          {/* Demo work items only: a recorded, labelled finished review to look at while this one runs (display only). */}
          {view.state === 'in_progress' && dto.demoSample && <SampleReview />}
          {view.state === 'failed' && (
            <SectionMessage
              appearance="error"
              title="The review failed"
              actions={rerunActions('Retry review')}
            >
              Threatline could not finish this review, so Done and merge stay blocked until it runs again.
              {dto.review?.failureReason && dto.review.failureReason !== 'budget' && (
                <p style={{ margin: '6px 0 0' }}>Cause: {dto.review.failureReason}. If retrying gives the same cause, an admin can check Threatline admin → Recent runs.</p>
              )}
              {needsEdit}
            </SectionMessage>
          )}
          {view.state === 'timeout' && (
            <SectionMessage
              appearance="error"
              title="The AI review did not arrive in time"
              actions={rerunActions('Retry review')}
            >
              {dto.samples.received} of {dto.samples.expected} agent runs arrived. A missing review counts as a failed
              one, so Done and merge stay blocked.
              {needsEdit}
            </SectionMessage>
          )}
          {view.state === 'budget' && (
            <SectionMessage
              appearance="warning"
              title="Reviews are paused at the AI budget"
              actions={champion ? [action('confirm', 'Confirm this work item', () => void confirm('budget'))] : []}
            >
              The site reached its review budget (or, in Rovo agent mode, ran out of Rovo credits). A security champion can confirm this work
              item; the confirmation is recorded in the ledger.
            </SectionMessage>
          )}
          {/* The header lists this reason (with Confirm threats for a champion); a banner only when it is not among those shown. */}
          {humanReason && !headerShows(dto.verdict, humanReason) && (
            <SectionMessage
              appearance="warning"
              title="Threats need a security champion"
              actions={champion ? [action('confirm', 'Confirm threats', () => void confirm('review'))] : []}
            >
              {humanReason.message}
            </SectionMessage>
          )}
          {view.stale && (
            <SectionMessage
              appearance="warning"
              title="Context changed since the last review"
              actions={rerunActions('Re-run review')}
            >
              The design or linked work changed. Re-run the review before moving this work item to Done.
              {needsEdit}
            </SectionMessage>
          )}
          {view.partial && (
            <SectionMessage appearance="warning" title="Partial context">
              Some linked sources could not be read in full, so this review may miss threats.
            </SectionMessage>
          )}
          {injected.length > 0 && (
            <SectionMessage appearance="warning" title="Threatline ignored instructions found in this page">
              <p style={{ margin: '0 0 6px' }}>
                These sources contain text aimed at the AI. It was treated as data, and threats based on it need a
                security champion.
              </p>
              <ul
                aria-label="Sources with suspected instructions"
                style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', gap: 6, flexWrap: 'wrap' }}
              >
                {injected.map((f) => (
                  <li key={f.id}>
                    <Lozenge appearance="moved">⚠ {f.title}</Lozenge>
                  </li>
                ))}
              </ul>
            </SectionMessage>
          )}
          <NoSecurityImpact threats={threats} />
          <HouseRules houseRules={dto.houseRules} />
          <ShippedWhileOpen delivery={delivery} />
          <OpenVulnerabilities delivery={delivery} />
          <Tabs id="threatline-tabs">
            {/* A narrow panel scrolls the tab row itself rather than the whole page sideways. */}
            <div style={{ overflowX: 'auto', minWidth: 0 }}>
              <TabList>
                <Tab>Threats ({dto.threatsTotal})</Tab>
                <Tab>Requirements ({dto.requirements.length})</Tab>
                <Tab>Acceptances ({dto.acceptances.length})</Tab>
                <Tab>History</Tab>
                <Tab>Diagram</Tab>
                {api.delivery && <Tab>Delivery{delivery ? ` (${delivery.pullRequests.length + delivery.deployments.length + delivery.vulnerabilities.length})` : ''}</Tab>}
              </TabList>
            </div>
            <TabPanel>
              <div style={{ display: 'grid', gap: 8, paddingTop: 8, width: '100%' }}>
                {reopened && <p style={{ margin: 0, font: token('font.body.small'), color: token('color.text.subtle') }}>{reopenedText(reopened)}</p>}
                {dto.history.length >= 2 && <ThreatDiff api={api} revisions={dto.history.map((h) => h.revision)} />}
                {threats.length === 0 && <p style={{ color: token('color.text.subtle') }}>No threats yet.</p>}
                {listed.main.map((t) => renderThreat(t, folded.repeatsOf.get(t.id) ?? []))}
                {listed.waiting.length > 0 && (
                  <div style={{ display: 'grid', gap: 8 }}>
                    <div>
                      <Button appearance="subtle" onClick={() => setShowWaiting(!waitingOpen)} aria-expanded={waitingOpen}>
                        {waitingOpen ? 'Hide' : 'Show'} {count(listed.waiting.length, 'threat')} waiting for a security champion
                      </Button>
                    </div>
                    {waitingOpen && (
                      <div style={{ display: 'grid', gap: 8 }}>
                        <p style={{ margin: 0, color: token('color.text.subtle'), font: token('font.body.small') }}>
                          {champion
                            ? 'Done waits for these too. Confirm each one that is real, or Confirm threats in the header to confirm them all; dismiss the rest with a reason.'
                            : 'Done waits for these too, until a security champion confirms or dismisses each one.'}
                        </p>
                        {listed.waiting.map((t) => renderThreat(t, folded.repeatsOf.get(t.id) ?? []))}
                      </div>
                    )}
                  </div>
                )}
                {listed.minor.length > 0 && (
                  <div style={{ display: 'grid', gap: 8 }}>
                    <div>
                      <Button appearance="subtle" onClick={() => setShowMinor(!showMinor)} aria-expanded={showMinor}>
                        {showMinor ? 'Hide' : 'Show'} {count(listed.minor.length, 'more threat')} that {listed.minor.length === 1 ? 'does' : 'do'} not block Done
                      </Button>
                    </div>
                    {showMinor && (
                      <div style={{ display: 'grid', gap: 8 }}>
                        {listed.minor.map((t) => renderThreat(t, folded.repeatsOf.get(t.id) ?? []))}
                      </div>
                    )}
                  </div>
                )}
                {listed.fullModel.length > 0 && (
                  <div style={{ display: 'grid', gap: 8 }}>
                    <div>
                      <Button appearance="subtle" onClick={() => setShowFullModel(!showFullModel)} aria-expanded={showFullModel}>
                        {showFullModel ? 'Hide' : 'Show'} the full threat model ({count(listed.fullModel.length, 'more threat')}; they do not block)
                      </Button>
                    </div>
                    {showFullModel && (
                      <div style={{ display: 'grid', gap: 8 }}>
                        <p style={{ margin: 0, color: token('color.text.subtle'), font: token('font.body.small') }}>
                          A complete threat model walks every element the design names (who uses it, what runs, what is stored, what crosses a trust boundary) for spoofing, tampering, repudiation, disclosure, denial of service and privilege. These are listed for your threat model, not as requirements; a security champion can make one blocking.
                        </p>
                        {listed.fullModel.map((t) => renderThreat(t, folded.repeatsOf.get(t.id) ?? []))}
                      </div>
                    )}
                  </div>
                )}
                {dto.hiddenThreats > 0 && (
                  <p style={{ color: token('color.text.subtlest'), font: token('font.body.small') }}>
                    {count(dto.hiddenThreats, 'threat')} {dto.hiddenThreats === 1 ? 'cites a source' : 'cite sources'} you cannot open and {dto.hiddenThreats === 1 ? 'is' : 'are'} not shown.
                  </p>
                )}
                {cursor !== null && (
                  <div style={{ display: 'grid', gap: 4, justifyItems: 'start' }}>
                    <Button isDisabled={loadingMore.busy} onClick={() => void showMore(cursor)}>
                      Show more threats
                    </Button>
                    {moreError && (
                      <p role="alert" style={{ margin: 0, color: token('color.text.danger'), font: token('font.body.small') }}>
                        {moreError}
                      </p>
                    )}
                  </div>
                )}
                {(dto.discarded.length > 0 || dto.hiddenDiscarded > 0) && (
                  <div>
                    <Button
                      appearance="subtle"
                      onClick={() => setShowDiscarded(!showDiscarded)}
                      aria-expanded={showDiscarded}
                    >
                      {showDiscarded ? 'Hide' : 'Show'} discarded threats ({dto.discarded.length + dto.hiddenDiscarded})
                    </Button>
                    {showDiscarded && (
                      <ul
                        aria-label="Discarded threats"
                        style={{ margin: '6px 0 0', paddingLeft: 18, display: 'grid', gap: 4 }}
                      >
                        {dto.discarded.map((d, i) => (
                          <li key={`${d.title}-${i}`}>
                            <s>{d.title}</s> — {DISCARD_REASON[d.reason] ?? d.reason}
                          </li>
                        ))}
                        {dto.hiddenDiscarded > 0 && <li>{dto.hiddenDiscarded} more cite sources you cannot open.</li>}
                      </ul>
                    )}
                  </div>
                )}
              </div>
            </TabPanel>
            <TabPanel>
              <RequirementsTab dto={dto} api={api} onChanged={() => void load()} prLinks={prSuggestions(delivery)} />
            </TabPanel>
            <TabPanel>
              <AcceptancesTab dto={dto} api={api} onChanged={() => void load()} />
            </TabPanel>
            <TabPanel>
              <div style={{ display: 'grid', width: '100%' }}>
                <ThreatModelPage dto={dto} api={api} />
                <div style={{ overflowX: 'auto' }} tabIndex={0} role="region" aria-label="Review history">
                  <table style={{ borderCollapse: 'collapse', marginTop: 8, width: '100%' }}>
                    <caption
                      style={{ textAlign: 'left', font: token('font.body.small'), color: token('color.text.subtle') }}
                    >
                      Review history
                    </caption>
                    <thead>
                      <tr>
                        {['Revision', 'When', 'Risk', 'Status', 'Added', 'Removed'].map((h) => (
                          <th
                            key={h}
                            scope="col"
                            style={{
                              textAlign: 'left',
                              padding: 4,
                              borderBottom: `1px solid ${token('color.border')}`,
                            }}
                          >
                            {h}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {dto.history.map((h) => (
                        <tr key={h.revision}>
                          <td style={{ padding: 4 }}>{h.revision}</td>
                          <td style={{ padding: 4, whiteSpace: 'nowrap' }}>
                            {h.createdAt.slice(0, 16).replace('T', ' ')} UTC
                          </td>
                          <td style={{ padding: 4 }}>{h.riskScore}</td>
                          <td style={{ padding: 4 }}>{h.status.replace('_', ' ')}</td>
                          <td style={{ padding: 4 }}>+{h.added}</td>
                          <td style={{ padding: 4 }}>−{h.removed}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {dto.history.some((h) => h.reopenedBy) && (
                  <ul aria-label="Why these revisions exist" style={{ margin: '8px 0 0', paddingLeft: 18, font: token('font.body.small') }}>
                    {dto.history.flatMap((h) => (h.reopenedBy ? [<li key={h.revision}>{`Revision ${h.revision}: ${reopenedText(h.reopenedBy)}`}</li>] : []))}
                  </ul>
                )}
              </div>
            </TabPanel>
            <TabPanel>
              <DiagramTab diagram={dto.diagram} />
            </TabPanel>
            {api.delivery && (
              <TabPanel>
                <DeliveryTab delivery={delivery} />
              </TabPanel>
            )}
          </Tabs>
          {dto.review && (
            <footer style={{ display: 'grid', gap: 8, paddingTop: 8, borderTop: `1px solid ${token('color.border')}` }}>
              <WhatIf api={api} />
              {dto.review.modelIds.some((m) => m.startsWith('claude')) && <HowReviewed modelIds={dto.review.modelIds} />}
            </footer>
          )}
        </>
      )}
      {/* On an epic: the threat model across it and its stories (docs/EPIC.md), whatever the epic's own review state. */}
      {dto.isEpic && <EpicModel api={api} onOpen={openIssue} />}
    </main>
  );
}
