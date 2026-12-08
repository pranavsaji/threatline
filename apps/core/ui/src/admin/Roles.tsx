import { useEffect, useId, useState, type CSSProperties } from 'react';
import { token } from '@atlaskit/tokens';
import { errorText, isError } from '../bridge.js';
import type { ApiError, RolesDto, Severity, SitePolicy } from '../types.js';
import { field } from '../panel/form-styles.js';
import { grid2, Labeled, hint, h2, PolicyForm, sectionStyle, splitList, usePolicySave, type PolicySectionProps } from './policy-editor.js';

/** High and Critical always need a security champion (the server refuses a higher cap). */
const TECH_LEAD_CAPS: Severity[] = ['Low', 'Medium'];
const SEVERITIES_DESC: Severity[] = ['Critical', 'High', 'Medium', 'Low'];
type Role = RolesDto['roles'][number]['role'];
const SHORT: Record<Role, string> = { viewer: 'Viewer', developer: 'Developer', tech_lead: 'Tech lead', champion: 'Champion', admin: 'Jira admin' };
const h3: CSSProperties = { font: token('font.heading.xsmall'), margin: 0 };
const small: CSSProperties = { font: token('font.body.small'), color: token('color.text.subtle') };
const cell: CSSProperties = { padding: '4px 6px', borderBottom: `1px solid ${token('color.border')}`, textAlign: 'left', verticalAlign: 'top', font: token('font.body.small') };

/**
 * Who can do what (docs/ROLES.md): the groups that hold each role (site-wide and per project), the approval rules, and
 * the permission map. Roles come from Jira; this section names the groups and rules, and every change is recorded in
 * the risk ledger with its old and new values.
 */
export function Roles(props: PolicySectionProps) {
  const id = useId();
  return (
    <section aria-labelledby={`${id}-h`} style={sectionStyle}>
      <h2 id={`${id}-h`} style={h2}>
        Roles
      </h2>
      <p style={hint}>
        Security champions triage threats, confirm verifications and approve High and Critical risk acceptances. Tech leads approve Low and Medium ones, up to the cap below. Jira administrators run the site and may use break-glass overrides, but deciding threats stays a champion’s job. Roles come from Jira groups and permissions; every change here is recorded in the risk ledger.
      </p>
      <MainGroups {...props} />
      <MoreGroups {...props} />
      <ApprovalRules {...props} />
      <WhoCanDoWhat api={props.api} version={JSON.stringify([props.policy.championGroup, props.policy.techLeadGroup, props.policy.roleGroups ?? null, props.policy.approvalRules ?? null, props.policy.breakGlassApprovals ?? 1])} />
    </section>
  );
}

/** The site's champion and tech lead groups, and how much risk a tech lead may accept. */
function MainGroups(props: PolicySectionProps) {
  const { policy } = props;
  const [champions, setChampions] = useState(policy.championGroup);
  const [leads, setLeads] = useState(policy.techLeadGroup);
  // A site saved before the cap was limited may hold High or Critical; the server treats that as Medium.
  const [cap, setCap] = useState<Severity>(TECH_LEAD_CAPS.includes(policy.techLeadMaxSeverity) ? policy.techLeadMaxSeverity : 'Medium');
  const s = usePolicySave(props);
  const submit = () => {
    if (!champions.trim()) return s.fail('Name the security champions group.');
    if (!leads.trim()) return s.fail('Name the tech leads group.');
    void s.save({ championGroup: champions.trim(), techLeadGroup: leads.trim(), techLeadMaxSeverity: cap });
  };
  return (
    <PolicyForm label="Roles" submitLabel="Save roles" onSubmit={submit} {...s}>
      <div style={grid2}>
        <Labeled text="Security champions group">{(fid) => <input id={fid} value={champions} onChange={(e) => setChampions(e.target.value)} style={field} />}</Labeled>
        <Labeled text="Tech leads group">{(fid) => <input id={fid} value={leads} onChange={(e) => setLeads(e.target.value)} style={field} />}</Labeled>
        <Labeled text="Tech leads may accept risk up to">
          {(fid) => (
            <select id={fid} value={cap} onChange={(e) => setCap(e.target.value as Severity)} style={field}>
              {TECH_LEAD_CAPS.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
          )}
        </Labeled>
      </div>
      <span style={hint}>Group names must match Jira exactly. A typo means nobody holds the role, so champion-only steps stay blocked.</span>
    </PolicyForm>
  );
}

const joined = (xs?: string[]) => (xs ?? []).join(', ');
const groupsOrUndefined = (s: string) => {
  const xs = splitList(s);
  return xs.length ? xs : undefined;
};

/** More groups: extra site-wide ones, and a project's own champions and tech leads (who hold the role on that project only). */
function MoreGroups(props: PolicySectionProps) {
  const { policy } = props;
  const projects = policy.enabledProjects;
  const [siteChampions, setSiteChampions] = useState(joined(policy.roleGroups?.site?.champion));
  const [siteLeads, setSiteLeads] = useState(joined(policy.roleGroups?.site?.tech_lead));
  const [perProject, setPerProject] = useState<Record<string, { champion: string; tech_lead: string }>>(() =>
    Object.fromEntries(projects.map((k) => [k, { champion: joined(policy.roleGroups?.projects?.[k]?.champion), tech_lead: joined(policy.roleGroups?.projects?.[k]?.tech_lead) }])),
  );
  const s = usePolicySave(props);
  const submit = () => {
    const site = { ...(groupsOrUndefined(siteChampions) ? { champion: groupsOrUndefined(siteChampions)! } : {}), ...(groupsOrUndefined(siteLeads) ? { tech_lead: groupsOrUndefined(siteLeads)! } : {}) };
    const byProject = Object.fromEntries(
      Object.entries(perProject)
        .map(([k, v]) => [k, { ...(groupsOrUndefined(v.champion) ? { champion: groupsOrUndefined(v.champion)! } : {}), ...(groupsOrUndefined(v.tech_lead) ? { tech_lead: groupsOrUndefined(v.tech_lead)! } : {}) }] as const)
        .filter(([, v]) => Object.keys(v).length > 0),
    );
    const roleGroups: SitePolicy['roleGroups'] = Object.keys(site).length || Object.keys(byProject).length ? { ...(Object.keys(site).length ? { site } : {}), ...(Object.keys(byProject).length ? { projects: byProject } : {}) } : undefined;
    // An explicit undefined clears every extra group (the request leaves the key out).
    void s.save({ roleGroups });
  };
  const set = (k: string, role: 'champion' | 'tech_lead', v: string) => setPerProject((p) => ({ ...p, [k]: { ...p[k]!, [role]: v } }));
  return (
    <PolicyForm label="More role groups" submitLabel="Save role groups" onSubmit={submit} {...s}>
      <span style={hint}>More groups whose members hold a role everywhere, and each project’s own champions and tech leads, who hold the role on that project’s work items only (a project champion sees only their projects in the champion inbox). Separate groups with commas.</span>
      <div style={grid2}>
        <Labeled text="More security champion groups (whole site)">{(fid) => <input id={fid} value={siteChampions} onChange={(e) => setSiteChampions(e.target.value)} style={field} />}</Labeled>
        <Labeled text="More tech lead groups (whole site)">{(fid) => <input id={fid} value={siteLeads} onChange={(e) => setSiteLeads(e.target.value)} style={field} />}</Labeled>
      </div>
      {projects.length === 0 && <span style={hint}>Turn Threatline on for a project to give it its own champions and tech leads.</span>}
      {projects.map((k) => (
        <div key={k} style={grid2}>
          <Labeled text={`${k}: security champion groups`}>{(fid) => <input id={fid} value={perProject[k]?.champion ?? ''} onChange={(e) => set(k, 'champion', e.target.value)} style={field} />}</Labeled>
          <Labeled text={`${k}: tech lead groups`}>{(fid) => <input id={fid} value={perProject[k]?.tech_lead ?? ''} onChange={(e) => set(k, 'tech_lead', e.target.value)} style={field} />}</Labeled>
        </div>
      ))}
    </PolicyForm>
  );
}

type Rule = { approver: 'tech_lead' | 'champion'; approvals: 1 | 2 };
const defaultRule = (sev: Severity, cap: Severity): Rule => ({ approver: sev === 'High' || sev === 'Critical' || SEVERITIES_DESC.indexOf(sev) < SEVERITIES_DESC.indexOf(cap) ? 'champion' : 'tech_lead', approvals: 1 });

/** Who approves a risk acceptance at each severity, whether two different people must, and two-person break-glass. */
function ApprovalRules(props: PolicySectionProps) {
  const { policy } = props;
  const [rules, setRules] = useState<Record<Severity, Rule>>(() => Object.fromEntries(SEVERITIES_DESC.map((sev) => [sev, policy.approvalRules?.[sev] ?? defaultRule(sev, policy.techLeadMaxSeverity)])) as Record<Severity, Rule>);
  const [breakGlass, setBreakGlass] = useState<1 | 2>(policy.breakGlassApprovals ?? 1);
  const s = usePolicySave(props);
  const submit = () => {
    // Only what differs from the default is stored, so the defaults keep following the tech lead cap.
    const custom = Object.fromEntries(SEVERITIES_DESC.filter((sev) => JSON.stringify(rules[sev]) !== JSON.stringify(defaultRule(sev, policy.techLeadMaxSeverity))).map((sev) => [sev, rules[sev]]));
    void s.save({ approvalRules: Object.keys(custom).length ? (custom as SitePolicy['approvalRules']) : undefined, breakGlassApprovals: breakGlass });
  };
  const set = (sev: Severity, patch: Partial<Rule>) => setRules((r) => ({ ...r, [sev]: { ...r[sev], ...patch } }));
  return (
    <PolicyForm label="Approval rules" submitLabel="Save approval rules" onSubmit={submit} {...s}>
      <span style={hint}>Who approves a risk acceptance at each severity, and whether two different people must. Nobody approves their own request or counts twice. High and Critical always need a security champion.</span>
      {SEVERITIES_DESC.map((sev) => (
        <div key={sev} style={grid2}>
          <Labeled text={`${sev}: approved by`}>
            {(fid) => (
              <select id={fid} value={rules[sev].approver} onChange={(e) => set(sev, { approver: e.target.value as Rule['approver'] })} style={field}>
                {sev !== 'High' && sev !== 'Critical' && <option value="tech_lead">A tech lead or security champion</option>}
                <option value="champion">A security champion</option>
              </select>
            )}
          </Labeled>
          <Labeled text={`${sev}: approvals needed`}>
            {(fid) => (
              <select id={fid} value={rules[sev].approvals} onChange={(e) => set(sev, { approvals: Number(e.target.value) as 1 | 2 })} style={field}>
                <option value={1}>One person</option>
                <option value={2}>Two different people</option>
              </select>
            )}
          </Labeled>
        </div>
      ))}
      <div style={grid2}>
        <Labeled text="Break-glass overrides">
          {(fid) => (
            <select id={fid} value={breakGlass} onChange={(e) => setBreakGlass(Number(e.target.value) as 1 | 2)} style={field}>
              <option value={1}>One administrator</option>
              <option value={2}>Two people</option>
            </select>
          )}
        </Labeled>
      </div>
      <span style={hint}>With two people, an administrator asks and a security champion or another administrator confirms within 24 hours; the one who asked cannot confirm.</span>
    </PolicyForm>
  );
}

/** Who holds each role now (groups and members, from Jira) and what each role may do (the permission map). */
function WhoCanDoWhat({ api, version }: { api: PolicySectionProps['api']; version: string }) {
  const [dto, setDto] = useState<RolesDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    void api
      .roles()
      .catch((): ApiError => ({ error: 'unavailable' }))
      .then((r) => {
        if (!live) return;
        if (isError(r)) setError(errorText(r));
        else setDto(r);
      });
    return () => {
      live = false;
    };
  }, [api, version]);
  if (error) return <p role="alert">{error}</p>;
  if (!dto) return <p style={small}>Loading who holds each role…</p>;
  const roles = dto.roles.map((r) => r.role);
  return (
    // minmax(0, 1fr) and minWidth 0: the wide table scrolls inside its box instead of widening the page on a phone.
    <div style={{ display: 'grid', gap: 12, gridTemplateColumns: 'minmax(0, 1fr)', minWidth: 0 }}>
      <h3 style={h3}>Who holds each role</h3>
      <ul aria-label="Roles and their groups" style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 8 }}>
        {dto.roles.map((r) => (
          <li key={r.role} style={{ display: 'grid', gap: 2 }}>
            <strong>{r.label}</strong>
            <span style={small}>{r.source}</span>
            {r.groups.map((g) => (
              <span key={`${g.name}-${typeof g.scope === 'string' ? g.scope : g.scope.project}`} style={small}>
                {g.name} ({typeof g.scope === 'string' ? 'whole site' : `project ${g.scope.project}`}):{' '}
                {g.members === null ? 'members could not be listed (check the group exists)' : g.members.total === 0 ? 'no members' : `${g.members.total} member${g.members.total === 1 ? '' : 's'}: ${g.members.sample.map((m) => m.displayName || m.accountId).join(', ')}${g.members.total > g.members.sample.length ? ', …' : ''}`}
              </span>
            ))}
          </li>
        ))}
      </ul>
      <h3 style={h3}>Who can do what</h3>
      <div style={{ overflowX: 'auto', maxWidth: '100%', minWidth: 0 }} tabIndex={0} role="region" aria-label="Who can do what (scrolls sideways on narrow screens)">
        <table style={{ borderCollapse: 'collapse', minWidth: 560, width: '100%' }}>
          <thead>
            <tr>
              <th scope="col" style={cell}>
                What
              </th>
              {roles.map((r) => (
                <th key={r} scope="col" style={{ ...cell, textAlign: 'center' }}>
                  {SHORT[r]}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {dto.capabilities.map((c) => (
              <tr key={c.id}>
                <th scope="row" style={{ ...cell, fontWeight: 'normal' }}>
                  {c.summary}
                  {c.narrower && <span style={{ ...small, display: 'block' }}>{c.narrower}</span>}
                </th>
                {roles.map((r) => (
                  <td key={r} style={{ ...cell, textAlign: 'center' }}>
                    {c.roles.includes(r) ? <span aria-label="yes">✓</span> : <span aria-label="no" style={{ color: token('color.text.subtlest') }}>–</span>}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <span style={small}>
        Approval rules now:{' '}
        {dto.approvals.map((a) => `${a.severity}: ${a.rule.approver === 'champion' ? 'a security champion' : 'a tech lead'}${a.rule.approvals === 2 ? ', two people' : ''}`).join(' · ')}. Break-glass:{' '}
        {dto.breakGlassApprovals === 2 ? 'two people' : 'one administrator'}.
      </span>
    </div>
  );
}
