import { describe, expect, it } from 'vitest';
import { DEPLOYMENTS_QUERY, PULL_REQUESTS_QUERY, VULNERABILITIES_QUERY, VULNERABILITIES_QUERY_KEY, cleanText, graphDelivery, safeUrl, severityFromDescription, toVulnerability } from '../../src/adapters/graph-delivery.js';
import { CUSTOM_QUERY } from '../../src/adapters/graph-enricher.js';
import type { GraphRequest } from '../../src/adapters/graph-enricher.js';

const ISSUE = 'ari:cloud:jira:c0ffee:issue/10042';
const PR_FIELD = 'jiraWorkItemLinkedExternalPullRequests';
const DEP_FIELD = 'jiraWorkItemLinkedExternalDeployments';

const conn = (field: string, nodes: unknown[], next: string | null = null) => ({
  data: { [field]: { edges: nodes.map((node) => ({ node })), pageInfo: { hasNextPage: next !== null, endCursor: next } } },
});

const pr = (id: string, over: Record<string, unknown> = {}) => ({
  __typename: 'ExternalPullRequest', id, displayId: '12', title: 'Verify webhook signatures', url: `https://bitbucket.org/acme/pay/pull-requests/${id}`, status: 'MERGED', lastUpdatedAt: '2026-11-20T10:00:00Z', ...over,
});
const dep = (id: string, over: Record<string, unknown> = {}) => ({
  __typename: 'ExternalDeployment', id, displayName: 'Deploy #42', url: `https://bitbucket.org/acme/pay/deployments/${id}`, state: 'SUCCESSFUL', lastUpdatedAt: '2026-11-21T09:00:00Z',
  environment: { displayName: 'prod-eu', type: 'PRODUCTION' }, ...over,
});

function scripted(byQuery: Map<string, Array<{ data?: unknown; errors?: unknown[] } | Error>>) {
  const calls: Array<{ query: string; vars: Record<string, unknown> }> = [];
  const request: GraphRequest = async (query, vars) => {
    calls.push({ query, vars: vars as Record<string, unknown> });
    // A query the test does not script answers with an empty page (the vulnerability query, in the older tests).
    const queue = byQuery.get(query) ?? [{ data: { customQuery: { edges: [], pageInfo: { hasNextPage: false, endCursor: null } } } }];
    const next = queue.length > 1 ? queue.shift()! : queue[0]!;
    if (next instanceof Error) throw next;
    return next;
  };
  return { request, calls };
}

describe('graphDelivery', () => {
  it('queries both curated fields with the work item ARI and maps nodes', async () => {
    const { request, calls } = scripted(new Map([
      [PULL_REQUESTS_QUERY, [conn(PR_FIELD, [pr('1')])]],
      [DEPLOYMENTS_QUERY, [conn(DEP_FIELD, [dep('d1')])]],
    ]));
    const r = await graphDelivery(request).links(ISSUE);
    expect(calls.map((c) => c.vars)).toEqual([
      { id: ISSUE, first: 25, after: null },
      { id: ISSUE, first: 25, after: null },
      { queryKey: VULNERABILITIES_QUERY_KEY, queryParams: { issueAri: ISSUE }, first: 25, after: null },
    ]);
    expect(r.partial).toBe(false);
    expect(r.pullRequests).toEqual([{ id: '1', title: '#12 Verify webhook signatures', url: 'https://bitbucket.org/acme/pay/pull-requests/1', status: 'MERGED', updatedAt: '2026-11-20T10:00:00.000Z' }]);
    expect(r.deployments).toEqual([
      { id: 'd1', name: 'Deploy #42', url: 'https://bitbucket.org/acme/pay/deployments/d1', state: 'SUCCESSFUL', environment: { name: 'prod-eu', type: 'PRODUCTION' }, at: '2026-11-21T09:00:00.000Z' },
    ]);
  });

  it('a failing field (HTTP 200 with errors) keeps the other field and marks the result partial', async () => {
    const { request } = scripted(new Map([
      [PULL_REQUESTS_QUERY, [{ errors: [{ message: 'nope', extensions: { code: 'FORBIDDEN' } }] }]],
      [DEPLOYMENTS_QUERY, [conn(DEP_FIELD, [dep('d1')])]],
    ]));
    const r = await graphDelivery(request).links(ISSUE);
    expect(r.pullRequests).toEqual([]);
    expect(r.deployments).toHaveLength(1);
    expect(r.partial).toBe(true);
    expect(r.reasons).toEqual([`graph_error:${PR_FIELD}:FORBIDDEN:nope`]);
  });

  it('a thrown request is graph_unavailable, never an exception', async () => {
    const { request } = scripted(new Map<string, Array<{ data?: unknown } | Error>>([
      [PULL_REQUESTS_QUERY, [new Error('network')]],
      [DEPLOYMENTS_QUERY, [new Error('network')]],
    ]));
    const r = await graphDelivery(request).links(ISSUE);
    expect(r).toEqual({ pullRequests: [], deployments: [], vulnerabilities: [], partial: true, reasons: [`graph_unavailable:${PR_FIELD}`, `graph_unavailable:${DEP_FIELD}`] });
  });

  it('follows one cursor, then reports truncation; duplicates are dropped and newest comes first', async () => {
    const { request, calls } = scripted(new Map([
      [PULL_REQUESTS_QUERY, [conn(PR_FIELD, [pr('1', { lastUpdatedAt: '2026-11-01T00:00:00Z' })], 'c1'), conn(PR_FIELD, [pr('2', { lastUpdatedAt: '2026-11-21T00:00:00Z' }), pr('1')], 'c2')]],
      [DEPLOYMENTS_QUERY, [conn(DEP_FIELD, [])]],
    ]));
    const r = await graphDelivery(request).links(ISSUE);
    expect(calls.filter((c) => c.query === PULL_REQUESTS_QUERY).map((c) => c.vars.after)).toEqual([null, 'c1']);
    expect(r.pullRequests.map((p) => p.id)).toEqual(['2', '1']);
    expect(r.reasons).toEqual([`graph_truncated:${PR_FIELD}`]);
  });

  it('treats third-party strings as untrusted: unsafe links dropped, control characters stripped, unknown enums defaulted', async () => {
    const { request } = scripted(new Map([
      [PULL_REQUESTS_QUERY, [conn(PR_FIELD, [pr('1', { url: 'javascript:alert(1)', title: 'Fix\u0000 it‮ now', status: 'weird', displayId: null }), { id: 7 }, null])]],
      [DEPLOYMENTS_QUERY, [conn(DEP_FIELD, [dep('d1', { url: 'http://insecure.example/x', environment: { type: 'moon' }, state: 'successful' })])]],
    ]));
    const r = await graphDelivery(request).links(ISSUE);
    expect(r.pullRequests).toEqual([{ id: '1', title: 'Fix it now', url: null, status: 'UNKNOWN', updatedAt: '2026-11-20T10:00:00.000Z' }]);
    expect(r.deployments[0]).toMatchObject({ url: null, state: 'SUCCESSFUL', environment: { name: 'Unnamed environment', type: 'UNMAPPED' } });
  });

  it('refuses anything that is not a Jira issue ARI without calling the graph', async () => {
    const { request, calls } = scripted(new Map());
    expect(await graphDelivery(request).links('PAY-7')).toEqual({ pullRequests: [], deployments: [], vulnerabilities: [], partial: true, reasons: ['bad_issue_ari'] });
    expect(calls).toEqual([]);
  });
});

describe('operation names (live finding 2026-11-21)', () => {
  // Teamwork Graph rejects anything else with DataFetchingException: "You must set an operation name of the shape
  // `[company]_[operation]` with company >= 3 chars and operation >= 4 chars".
  it.each([PULL_REQUESTS_QUERY, DEPLOYMENTS_QUERY, CUSTOM_QUERY])('every query is named company_operation', (q) => {
    expect(q).toMatch(/^query [A-Za-z0-9]{3,}_[A-Za-z0-9]{4,}\(/);
  });
});

describe('cleanText and safeUrl', () => {
  it('caps length with an ellipsis and ignores non-strings', () => {
    expect(cleanText('a'.repeat(200), 10)).toBe(`${'a'.repeat(9)}…`);
    expect(cleanText(42)).toBe('');
  });
  it('keeps only credential-free https URLs', () => {
    expect(safeUrl('https://github.com/acme/pay/pull/3')).toBe('https://github.com/acme/pay/pull/3');
    expect(safeUrl('https://user:pw@github.com/x')).toBeNull();
    expect(safeUrl('/relative')).toBeNull();
    expect(safeUrl('data:text/html,hi')).toBeNull();
  });

  it('reads linked vulnerabilities from the persisted query: hydrated data only, open and most severe first', async () => {
    const row = (data: unknown) => ({ columns: [{ key: 'vulnerability', value: { __typename: 'CypherQueryResultNode', id: (data as { id?: string })?.id ?? 'x', data } }] });
    // Teamwork Graph's real shape: `type` is the scan kind (SCA/SAST/DAST), severity only appears in the description.
    const v = (id: string, over: Record<string, unknown> = {}) => ({
      __typename: 'ExternalVulnerability', id, displayName: 'SSRF in webhook client', description: '**Severity:** High - 7.5\n\nDetails', url: `https://app.snyk.io/vuln/${id}`, type: 'SCA', status: 'open', introducedAt: '2026-11-01T00:00:00Z', provider: { name: 'Snyk' }, ...over,
    });
    const { request } = scripted(new Map([
      [VULNERABILITIES_QUERY, [conn('customQuery', [row(v('a', { status: 'Fixed' })), row(v('b', { description: 'Severity: CRITICAL' })), row(v('c')), row({ __typename: 'JiraWorkItem', id: 'w' }), row(v('d', { url: 'javascript:alert(1)', type: 'weird', description: null, status: 'In triage' }))])]],
    ]));
    const r = await graphDelivery(request).links(ISSUE);
    expect(r.vulnerabilities.map((x) => [x.id, x.severity, x.kind, x.status, x.open])).toEqual([
      ['b', 'CRITICAL', 'SCA', 'OPEN', true],
      ['c', 'HIGH', 'SCA', 'OPEN', true],
      ['d', 'UNKNOWN', 'UNKNOWN', 'IN_TRIAGE', true],
      ['a', 'HIGH', 'SCA', 'FIXED', false],
    ]);
    expect(r.vulnerabilities.find((x) => x.id === 'd')!.url).toBeNull();
    expect(r.vulnerabilities[0]).toMatchObject({ provider: 'Snyk', url: 'https://app.snyk.io/vuln/b', at: '2026-11-01T00:00:00.000Z' });
  });

  it('a vulnerability query error (the key not yet propagated) leaves the other links and marks the result partial', async () => {
    const { request } = scripted(new Map([
      [PULL_REQUESTS_QUERY, [conn(PR_FIELD, [pr('1')])]],
      [VULNERABILITIES_QUERY, [{ data: { customQuery: null }, errors: [{ message: 'No persisted Cypher query found', extensions: { code: 'QUERY_NOT_FOUND' } }] }]],
    ]));
    const r = await graphDelivery(request).links(ISSUE);
    expect(r.pullRequests).toHaveLength(1);
    expect(r.vulnerabilities).toEqual([]);
    expect(r.partial).toBe(true);
    expect(r.reasons.join()).toContain('graph_error:customQuery:QUERY_NOT_FOUND');
  });

  it('a severity-named type is not read as a severity: Teamwork Graph `type` is the scan kind', () => {
    const r = toVulnerability({ columns: [{ value: { data: { __typename: 'ExternalVulnerability', id: 'x', type: 'HIGH', status: 'OPEN' } } }] });
    expect(r).toMatchObject({ severity: 'UNKNOWN', kind: 'UNKNOWN' });
  });

  it('severityFromDescription reads only a severity word right after "severity"', () => {
    expect(severityFromDescription('**Vulnerability:** x\n\n**Severity:** High - 7.5')).toBe('HIGH');
    expect(severityFromDescription('Severity: **Moderate**')).toBe('MEDIUM');
    expect(severityFromDescription('severity=low')).toBe('LOW');
    expect(severityFromDescription('A high-impact bug; severity unknown')).toBe('UNKNOWN');
    expect(severityFromDescription('Critical path code. No rating.')).toBe('UNKNOWN');
    expect(severityFromDescription(`${'x'.repeat(5000)} Severity: High`)).toBe('UNKNOWN');
    expect(severityFromDescription(42)).toBe('UNKNOWN');
  });

  it('without a severity word, a CVSS base score is rated on the CVSS v3 scale; a bare vector is not', () => {
    expect(severityFromDescription('CVSS 3.1 score: 9.8')).toBe('CRITICAL');
    expect(severityFromDescription('Base score — CVSS: 7.5')).toBe('HIGH');
    expect(severityFromDescription('CVSS v3 base score **5.3**')).toBe('MEDIUM');
    expect(severityFromDescription('cvss 2.1')).toBe('LOW');
    expect(severityFromDescription('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe('UNKNOWN');
    expect(severityFromDescription('CVSS score 12')).toBe('UNKNOWN');
    expect(severityFromDescription('Severity: Low. CVSS 9.8')).toBe('LOW');
  });

  it('toVulnerability ignores rows without hydrated vulnerability data', () => {
    expect(toVulnerability({})).toBeNull();
    expect(toVulnerability({ columns: [{ value: { data: null } }] })).toBeNull();
    expect(toVulnerability({ columns: [{ value: { data: { __typename: 'ExternalVulnerability' } } }] })).toBeNull();
  });
});
