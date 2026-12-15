import { Fragment, useEffect, useState, type ReactNode } from 'react';
import Tabs, { Tab, TabList, TabPanel } from '@atlaskit/tabs';
import { token } from '@atlaskit/tokens';
import { errorText, isError, type AdminApi } from '../bridge.js';
import type { AdminPolicyDto, ApiError, SitePolicy } from '../types.js';
import { DemoData } from './DemoData.js';
import { LedgerVerify } from './LedgerVerify.js';
import { Keys } from './Keys.js';
import { CiVerification } from './CiVerification.js';
import { SetupChecklist } from './SetupChecklist.js';
import { FirstRun } from './FirstRun.js';
import { Projects } from './Projects.js';
import { SeverityPolicy } from './SeverityPolicy.js';
import { Roles } from './Roles.js';
import { Budgets } from './Budgets.js';
import { Incidents } from './Incidents.js';
import { ReviewMode } from './ReviewMode.js';
import { WarnOnly } from './WarnOnly.js';
import { Notifications } from './Notifications.js';
import { HouseRulesEditor } from './HouseRulesEditor.js';
import { Runs } from './Runs.js';
import { DataRetention } from './DataRetention.js';
import { Suppressions } from './Suppressions.js';
import { LicenseBanner } from '../components/LicenseBanner.js';

/** Sections by tab: what a first-time admin needs, the rules, and the records. `needsPolicy` waits for the saved policy. */
const SECTIONS = [
  { id: 'setup', title: 'Setup checklist', needsPolicy: false, group: 'start' },
  { id: 'demo', title: 'Demo data', needsPolicy: false, group: 'start' },
  { id: 'projects', title: 'Projects and transitions', needsPolicy: true, group: 'start' },
  { id: 'severity', title: 'Severity policy', needsPolicy: true, group: 'rules' },
  { id: 'house-rules', title: 'House rules', needsPolicy: false, group: 'rules' },
  { id: 'roles', title: 'Roles', needsPolicy: true, group: 'rules' },
  { id: 'review-mode', title: 'Review mode', needsPolicy: true, group: 'rules' },
  { id: 'budgets', title: 'Budgets', needsPolicy: true, group: 'rules' },
  { id: 'incidents', title: 'Incidents', needsPolicy: true, group: 'rules' },
  { id: 'warn-only', title: 'Warn-only mode', needsPolicy: true, group: 'rules' },
  { id: 'notifications', title: 'Notifications', needsPolicy: true, group: 'rules' },
  { id: 'suppressions', title: 'Suppressions', needsPolicy: false, group: 'rules' },
  { id: 'runs', title: 'Recent runs', needsPolicy: false, group: 'records' },
  { id: 'keys', title: 'Signing keys', needsPolicy: false, group: 'records' },
  { id: 'ci', title: 'CI verification', needsPolicy: false, group: 'records' },
  { id: 'ledger', title: 'Risk ledger', needsPolicy: false, group: 'records' },
  { id: 'retention', title: 'Data retention', needsPolicy: false, group: 'records' },
] as const;
export type AdminSectionId = (typeof SECTIONS)[number]['id'];
type SectionId = AdminSectionId;
export const ADMIN_TABS = [
  { id: 'start', label: 'Get started' },
  { id: 'rules', label: 'Rules' },
  { id: 'records', label: 'Records and keys' },
] as const;
const anchor = (id: string) => `threatline-admin-${id}`;

/**
 * Threatline's Jira admin page in three tabs, so a first-time admin sees only the wizard, the setup checklist, the demo
 * data and the projects: the rules and the records are one click away, each tab listing what it holds.
 */
export function AdminPage({ api, section }: { api: AdminApi; /** Open on the tab that holds this section. */ section?: AdminSectionId }) {
  const [dto, setDto] = useState<AdminPolicyDto | null>(null);
  const [policyError, setPolicyError] = useState<string | null>(null);
  /** The wizard stays up after it saves, so its next steps remain on screen. */
  const [wizard, setWizard] = useState(false);
  const [tab, setTab] = useState(() => Math.max(0, ADMIN_TABS.findIndex((t) => t.id === SECTIONS.find((x) => x.id === section)?.group)));

  useEffect(() => {
    void api
      .getPolicy()
      .catch((): ApiError => ({ error: 'unavailable' }))
      .then((r) => {
        if (isError(r)) return setPolicyError(errorText(r));
        setDto(r);
        setWizard(!r.saved);
      });
  }, [api]);

  const onSaved = (policy: SitePolicy) => setDto((d) => (d ? { ...d, policy, saved: true } : d));
  const p = dto ? { api, policy: dto.policy, onSaved } : null;
  const at = (id: SectionId, node: ReactNode) => (
    <div id={anchor(id)} style={{ scrollMarginTop: 16 }}>
      {node}
    </div>
  );
  const body: Record<SectionId, () => ReactNode> = {
    setup: () => <SetupChecklist api={api} reviewAuthors={dto?.policy.reviewAuthors?.length ?? 0} {...(dto?.policy.reviewMode ? { reviewMode: dto.policy.reviewMode } : {})} />,
    demo: () => <DemoData api={api} />,
    projects: () => p && <Projects key={`p-${dto!.saved}`} {...p} />,
    severity: () => p && <SeverityPolicy {...p} />,
    'house-rules': () => <HouseRulesEditor api={api} />,
    roles: () => p && <Roles key={`r-${dto!.saved}`} {...p} />,
    'review-mode': () => p && <ReviewMode {...p} recentAuthors={dto?.recentReviewAuthors ?? []} />,
    budgets: () => p && <Budgets {...p} />,
    incidents: () => p && <Incidents key={`i-${dto!.saved}`} {...p} />,
    'warn-only': () => p && <WarnOnly api={api} policy={p.policy} onChanged={onSaved} />,
    notifications: () => p && <Notifications api={api} ops={dto!.ops} digest={dto!.digest} projects={p.policy.enabledProjects} />,
    suppressions: () => <Suppressions api={api} />,
    runs: () => <Runs api={api} />,
    keys: () => <Keys api={api} />,
    ci: () => <CiVerification api={api.ci} />,
    ledger: () => <LedgerVerify api={api} />,
    retention: () => <DataRetention api={api} />,
  };
  const panel = (group: (typeof ADMIN_TABS)[number]['id']) => {
    const here = SECTIONS.filter((s) => s.group === group && (!s.needsPolicy || p));
    return (
      <div style={{ display: 'grid', gap: 28, paddingTop: 16, minWidth: 0, width: '100%' }}>
        <p style={{ margin: 0, color: token('color.text.subtle'), font: token('font.body.small') }}>
          On this tab: {here.map((s, i) => (
            <span key={s.id}>
              {i > 0 && ' · '}
              <a href={`#${anchor(s.id)}`} style={{ color: token('color.link') }}>
                {s.title}
              </a>
            </span>
          ))}
        </p>
        {group === 'start' && dto && wizard && <FirstRun api={api} policy={dto.policy} onSaved={onSaved} />}
        {here.map((s) => (
          <Fragment key={s.id}>{at(s.id, body[s.id]())}</Fragment>
        ))}
      </div>
    );
  };

  return (
    <main style={{ display: 'grid', gap: 16, padding: 16, maxWidth: 880, minWidth: 0, color: token('color.text') }}>
      {dto?.licenseInactive && <LicenseBanner />}
      {policyError && (
        <p role="alert" style={{ margin: 0 }}>
          {policyError}
        </p>
      )}
      <Tabs id="threatline-admin" selected={tab} onChange={setTab}>
        <TabList>
          {ADMIN_TABS.map((t) => (
            <Tab key={t.id}>{t.label}</Tab>
          ))}
        </TabList>
        {ADMIN_TABS.map((t) => (
          <TabPanel key={t.id}>{panel(t.id)}</TabPanel>
        ))}
      </Tabs>
    </main>
  );
}
