import type { GraphRequest } from './graph-enricher.js';

/**
 * Teamwork Graph delivery links (Preview, as the viewing user): the pull requests, deployments and security
 * vulnerabilities linked to a Jira work item, from any connected provider (Bitbucket, GitHub, GitLab, Jenkins, Snyk,
 * ...). Pull requests and deployments use curated fields; vulnerabilities use one persisted query. Every string here comes from a third-party tool: it is display-only, trimmed and never sent to a
 * model, and links are kept only when they are https.
 */

export type PullRequestStatus = 'OPEN' | 'MERGED' | 'DECLINED' | 'DRAFT' | 'UNKNOWN';
export type DeploymentState = 'SUCCESSFUL' | 'FAILED' | 'IN_PROGRESS' | 'PENDING' | 'ROLLED_BACK' | 'CANCELLED' | 'UNKNOWN';
export type EnvironmentType = 'PRODUCTION' | 'STAGING' | 'TESTING' | 'DEVELOPMENT' | 'UNMAPPED';

export interface LinkedPullRequest {
  id: string;
  title: string;
  url: string | null;
  status: PullRequestStatus;
  updatedAt: string | null;
}

export interface LinkedDeployment {
  id: string;
  name: string;
  url: string | null;
  state: DeploymentState;
  environment: { name: string; type: EnvironmentType };
  at: string | null;
}

export type VulnerabilitySeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
export type VulnerabilityKind = 'SCA' | 'SAST' | 'DAST' | 'UNKNOWN';

/** A security vulnerability from a connected scanner (Snyk, GitHub, Mend, ...) linked to the work item. Display only. */
export interface LinkedVulnerability {
  id: string;
  name: string;
  url: string | null;
  /**
   * From the provider's description ("Severity: High"): Teamwork Graph's ExternalVulnerability has no severity field.
   * UNKNOWN when the description does not say.
   */
  severity: VulnerabilitySeverity;
  /** What kind of scan found it (Teamwork Graph `type`): SCA, SAST, DAST, or UNKNOWN. Never a severity. */
  kind: VulnerabilityKind;
  /** The provider's status, upper-cased and trimmed ("OPEN", "FIXED", "ACCEPTED_RISK", ...). */
  status: string;
  /** False only for a status that clearly means fixed, closed or accepted; an unknown status counts as open. */
  open: boolean;
  provider: string;
  at: string | null;
}

export interface DeliveryLinks {
  pullRequests: LinkedPullRequest[];
  deployments: LinkedDeployment[];
  vulnerabilities: LinkedVulnerability[];
  /** True when a query failed, was truncated or returned nothing because a scope is missing (TWG returns empty, not an error). */
  partial: boolean;
  reasons: string[];
}

const PAGE = 25;
const MAX_PAGES = 2;

export const PULL_REQUESTS_QUERY = `query threatline_linkedPullRequests($id: ID!, $first: Int, $after: String) {
  jiraWorkItemLinkedExternalPullRequests(id: $id, first: $first, after: $after) {
    edges { node { __typename ... on ExternalPullRequest { id displayId title url status lastUpdatedAt } } }
    pageInfo { hasNextPage endCursor }
  }
}`;

export const DEPLOYMENTS_QUERY = `query threatline_linkedDeployments($id: ID!, $first: Int, $after: String) {
  jiraWorkItemLinkedExternalDeployments(id: $id, first: $first, after: $after) {
    edges { node { __typename ... on ExternalDeployment { id displayName url state lastUpdatedAt environment { displayName type } } } }
    pageInfo { hasNextPage endCursor }
  }
}`;

/**
 * Persisted Cypher query (graph/queries/issueVulnerabilities.cypher), registered for this app on 2026-11-29. Teamwork
 * Graph has no curated field for vulnerabilities. The key names the query, it grants nothing: only this app can run it,
 * and rows are filtered to what the viewing user may see.
 */
export const VULNERABILITIES_QUERY_KEY = '5b92b55e-90e2-40b4-808f-90a451fbb9b4';

export const VULNERABILITIES_QUERY = `query threatline_linkedVulnerabilities($queryKey: String!, $queryParams: CypherRequestParams, $first: Int, $after: String) {
  customQuery(queryKey: $queryKey, queryParams: $queryParams, first: $first, after: $after) {
    edges { node { columns { key value { __typename ... on CypherQueryResultNode { id data { __typename ... on ExternalVulnerability { id displayName description url type status introducedAt lastUpdatedAt provider { name } } } } } } } }
    pageInfo { hasNextPage endCursor }
  }
}`;

const ISSUE_ARI = /^ari:cloud:jira:[A-Za-z0-9-]*:issue\/\d{1,18}$/;
const PR_STATUS = new Set<PullRequestStatus>(['OPEN', 'MERGED', 'DECLINED', 'DRAFT', 'UNKNOWN']);
const DEPLOY_STATE = new Set<DeploymentState>(['SUCCESSFUL', 'FAILED', 'IN_PROGRESS', 'PENDING', 'ROLLED_BACK', 'CANCELLED', 'UNKNOWN']);
const ENV_TYPE = new Set<EnvironmentType>(['PRODUCTION', 'STAGING', 'TESTING', 'DEVELOPMENT', 'UNMAPPED']);

/** Third-party text: control characters stripped, whitespace collapsed, at most `max` characters. */
export function cleanText(v: unknown, max = 160): string {
  if (typeof v !== 'string') return '';
  const s = v.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/g, ' ').replace(/\s+/g, ' ').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** Only absolute https links survive: no javascript:, data: or relative URLs reach the panel. */
export function safeUrl(v: unknown): string | null {
  if (typeof v !== 'string' || v.length > 2048) return null;
  try {
    const u = new URL(v);
    return u.protocol === 'https:' && !u.username && !u.password ? u.toString() : null;
  } catch {
    return null;
  }
}

const isoOrNull = (v: unknown): string | null => (typeof v === 'string' && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);
const pick = <T extends string>(v: unknown, allowed: Set<T>, fallback: T): T => (typeof v === 'string' && allowed.has(v.toUpperCase() as T) ? (v.toUpperCase() as T) : fallback);

function toPullRequest(n: Record<string, unknown>): LinkedPullRequest | null {
  if (typeof n.id !== 'string' || !n.id) return null;
  const display = cleanText(n.displayId, 24);
  const title = cleanText(n.title) || 'Untitled pull request';
  return {
    id: n.id,
    title: display ? `${display.startsWith('#') ? display : `#${display}`} ${title}` : title,
    url: safeUrl(n.url),
    status: pick(n.status, PR_STATUS, 'UNKNOWN'),
    updatedAt: isoOrNull(n.lastUpdatedAt),
  };
}

function toDeployment(n: Record<string, unknown>): LinkedDeployment | null {
  if (typeof n.id !== 'string' || !n.id) return null;
  const env = (typeof n.environment === 'object' && n.environment !== null ? n.environment : {}) as Record<string, unknown>;
  return {
    id: n.id,
    name: cleanText(n.displayName) || 'Deployment',
    url: safeUrl(n.url),
    state: pick(n.state, DEPLOY_STATE, 'UNKNOWN'),
    environment: { name: cleanText(env.displayName, 60) || 'Unnamed environment', type: pick(env.type, ENV_TYPE, 'UNMAPPED') },
    at: isoOrNull(n.lastUpdatedAt),
  };
}

const KIND = new Set<VulnerabilityKind>(['SCA', 'SAST', 'DAST', 'UNKNOWN']);
/** How much of a third-party description is searched for a severity: enough for the header lines, bounded for the regex. */
const DESCRIPTION_SCAN = 4000;
const SEVERITY_WORD: Record<string, VulnerabilitySeverity> = { critical: 'CRITICAL', high: 'HIGH', moderate: 'MEDIUM', medium: 'MEDIUM', low: 'LOW' };

/**
 * The severity a scanner wrote into its description, e.g. GitHub's "**Severity:** High - 7.5". Teamwork Graph's
 * ExternalVulnerability has no severity field, so this is the only place it can come from. Only a severity word right
 * after "severity" counts; the text is read, never shown or stored.
 */
export function severityFromDescription(v: unknown): VulnerabilitySeverity {
  if (typeof v !== 'string') return 'UNKNOWN';
  const text = v.slice(0, DESCRIPTION_SCAN);
  const m = /\bseverity\b[\s*_:=|>-]{0,8}(critical|high|moderate|medium|low)\b/i.exec(text);
  const word = m && SEVERITY_WORD[(m[1] ?? '').toLowerCase()];
  if (word) return word;
  // No severity word: a CVSS base score ("CVSS 3.1 score: 9.8", "CVSS: 7.5") rated on the CVSS v3 scale. A vector
  // string alone ("CVSS:3.1/AV:N/...") has no score and stays unrated.
  const s = /\bcvss(?:\s*v?[234](?:\.\d)?)?(?:\s*base)?(?:\s*score)?\s*[:=]?\s*\**\s*(\d{1,2}(?:\.\d)?)(?!\.?\d|\/)/i.exec(text);
  const score = s ? Number(s[1]) : NaN;
  if (!Number.isFinite(score) || score <= 0 || score > 10) return 'UNKNOWN';
  return score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : 'LOW';
}

/** Statuses that clearly mean nothing is left to do. Anything else, unknown included, is treated as open. */
const CLOSED_STATUS = /^(FIXED|RESOLVED|CLOSED|DONE|REMEDIATED|ACCEPTED|ACCEPTED_RISK|RISK_ACCEPTED|IGNORED|DISMISSED|FALSE_POSITIVE|NOT_APPLICABLE|WONT_FIX)$/;

/** One customQuery row (`RETURN vulnerability`): the hydrated ExternalVulnerability, or null for any other shape. */
export function toVulnerability(row: Record<string, unknown>): LinkedVulnerability | null {
  const cols = Array.isArray(row.columns) ? (row.columns as Array<{ value?: { data?: unknown } }>) : [];
  const n = cols[0]?.value?.data;
  if (typeof n !== 'object' || n === null) return null;
  const v = n as Record<string, unknown>;
  if (v.__typename !== 'ExternalVulnerability' || typeof v.id !== 'string' || !v.id) return null;
  const status = cleanText(v.status, 40).toUpperCase().replace(/[\s-]+/g, '_') || 'UNKNOWN';
  const provider = (typeof v.provider === 'object' && v.provider !== null ? v.provider : {}) as Record<string, unknown>;
  return {
    id: v.id,
    name: cleanText(v.displayName) || 'Vulnerability',
    url: safeUrl(v.url),
    severity: severityFromDescription(v.description),
    kind: pick(v.type, KIND, 'UNKNOWN'),
    status,
    open: !CLOSED_STATUS.test(status),
    provider: cleanText(provider.name, 60) || 'a connected tool',
    at: isoOrNull(v.introducedAt) ?? isoOrNull(v.lastUpdatedAt),
  };
}

type Field = 'jiraWorkItemLinkedExternalPullRequests' | 'jiraWorkItemLinkedExternalDeployments' | 'customQuery';

async function runField<T>(
  request: GraphRequest,
  query: string,
  field: Field,
  vars: object,
  map: (n: Record<string, unknown>) => T | null,
): Promise<{ items: T[]; reasons: string[] }> {
  const items: T[] = [];
  let after: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    let res: { data?: unknown; errors?: unknown[] };
    try {
      res = await request(query, { ...vars, first: PAGE, after });
    } catch {
      return { items, reasons: [`graph_unavailable:${field}`] };
    }
    // Teamwork Graph reports failures as HTTP 200 with errors[]; a field error makes this source partial, not fatal.
    if (Array.isArray(res.errors) && res.errors.length > 0) {
      const first = res.errors[0] as { message?: unknown; extensions?: { code?: unknown; errorType?: unknown; classification?: unknown } };
      const code = [first?.extensions?.code, first?.extensions?.errorType, first?.extensions?.classification].find((c) => typeof c === 'string') as string | undefined;
      // Schema and permission messages only (no third-party content): kept short for the operator log.
      const detail = cleanText(first?.message, 120);
      return { items, reasons: [`graph_error:${field}:${code ?? 'UNKNOWN'}${detail ? `:${detail}` : ''}`] };
    }
    const conn = (res.data as Record<string, unknown> | undefined)?.[field] as
      | { edges?: Array<{ node?: unknown }>; pageInfo?: { hasNextPage?: unknown; endCursor?: unknown } }
      | null
      | undefined;
    if (!conn) return { items, reasons: [`graph_no_data:${field}`] };
    for (const e of conn.edges ?? []) {
      if (typeof e?.node !== 'object' || e.node === null) continue;
      const mapped = map(e.node as Record<string, unknown>);
      if (mapped) items.push(mapped);
    }
    const next = conn.pageInfo?.hasNextPage === true && typeof conn.pageInfo.endCursor === 'string' ? conn.pageInfo.endCursor : null;
    if (!next) return { items, reasons: [] };
    after = next;
  }
  return { items, reasons: [`graph_truncated:${field}`] };
}

const SEVERITY_ORDER: VulnerabilitySeverity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const newestFirst = (a: string | null, b: string | null) => (b ?? '').localeCompare(a ?? '');

export function graphDelivery(request: GraphRequest): { links(issueAri: string): Promise<DeliveryLinks> } {
  return {
    async links(issueAri) {
      if (!ISSUE_ARI.test(issueAri)) return { pullRequests: [], deployments: [], vulnerabilities: [], partial: true, reasons: ['bad_issue_ari'] };
      const [prs, deps, vulns] = await Promise.all([
        runField(request, PULL_REQUESTS_QUERY, 'jiraWorkItemLinkedExternalPullRequests', { id: issueAri }, toPullRequest),
        runField(request, DEPLOYMENTS_QUERY, 'jiraWorkItemLinkedExternalDeployments', { id: issueAri }, toDeployment),
        runField(request, VULNERABILITIES_QUERY, 'customQuery', { queryKey: VULNERABILITIES_QUERY_KEY, queryParams: { issueAri } }, toVulnerability),
      ]);
      const uniq = <T extends { id: string }>(xs: T[]) => [...new Map(xs.map((x) => [x.id, x])).values()];
      return {
        pullRequests: uniq(prs.items).sort((a, b) => newestFirst(a.updatedAt, b.updatedAt)),
        deployments: uniq(deps.items).sort((a, b) => newestFirst(a.at, b.at)),
        vulnerabilities: uniq(vulns.items).sort((a, b) => Number(b.open) - Number(a.open) || SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || newestFirst(a.at, b.at)),
        partial: prs.reasons.length + deps.reasons.length + vulns.reasons.length > 0,
        reasons: [...prs.reasons, ...deps.reasons, ...vulns.reasons],
      };
    },
  };
}
