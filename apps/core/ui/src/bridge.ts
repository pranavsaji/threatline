import type { AcceptanceState, AdminPolicyDto, RolesDto, ApiError, InboxDecideDto, InboxDto, DataClass, Exposure, ThreatDiffDto, WhatIfDto, DigestConfig, DrillDto, Evidence, FactDto, OpsConfig, PanelDto, PostureDto, ReleaseReadinessResult, Requirement, RequirementStatus, RunDto, Severity, SitePolicy, Threat, ThreatExplanation, UsageDto, Stride, SuppressionRule, SuppressionsDto } from './types.js';
import { ciApiOver, type CiApi } from './admin/ci-api.js';

import type { ControlsPostureDto, DeliveryDto, EpicModelDto, SeenBeforeDto, StatusDto } from './types.js';

/** A compliance control on the posture page: framework id (SOC2, ISO27001, PCIDSS) and control id. */
export interface ControlDrillQuery {
  framework: string;
  control: string;
  project?: string;
}

/** Calls a resolver by key: Forge's invoke inside Atlassian, or the local end-to-end harness (e2e/local). */
export type Invoke = <T>(key: string, payload?: Record<string, unknown>) => Promise<T>;

/**
 * @forge/bridge 7 types every resolver result as `T | { body: T; metadata }`; it only wraps when the caller passes
 * invoke metadata, which Threatline never does, so the result is the resolver's return value itself.
 */
async function bridgeInvoke(): Promise<Invoke> {
  const { invoke } = await import('@forge/bridge');
  return <T>(key: string, payload?: Record<string, unknown>) => invoke(key, payload) as Promise<T>;
}


export interface AcceptanceInput {
  requirementId: string;
  reason: string;
  controls: string;
  expiryDays: number;
}
/** A DSSE envelope: the attestation as an in-toto Statement (SLSA Verification Summary), signed with the same key. */
export interface DsseEnvelope {
  payloadType: string;
  payload: string;
  signatures: Array<{ keyid: string; sig: string }>;
}
export type AttestationOutcome = { token: string; expiresAt: string; prDescriptionSnippet: string; inTotoEnvelope?: DsseEnvelope } | { blocking: Array<{ code: string; message: string }> };
/** `attestation.check`: a pasted attestation verified against this site's public keys (attestation-check.ts). */
export interface CheckedAttestation {
  kid: string;
  issueKey: string;
  repo: string;
  commitSha: string;
  verdict: 'pass';
  issuedAt: string;
  expiresAt: string;
  requirements: { verified: number; total: number };
  override?: 'warn_only' | 'break_glass';
  partial?: true;
}
export type AttestationCheck =
  | { valid: true; message: string; attestation: CheckedAttestation }
  | {
      valid: false;
      reason: 'malformed' | 'bad_signature' | 'no_keys' | 'schema' | 'expired' | 'not_yet_valid' | 'lifetime' | 'other_repo' | 'other_commit';
      message: string;
      attestation?: CheckedAttestation;
    };
export interface PublicKeyInfo {
  active: { kid: string; publicKey: string };
  previous?: { kid: string; publicKey: string; retireAt: string };
}
export type ChainVerdict =
  | { ok: true; length: number; treeHeads?: number }
  | { ok: false; firstBrokenSeq: number; reason: 'prev_mismatch' | 'hash_mismatch' | 'seq_gap' }
  | { ok: false; firstBrokenSeq: number; treeSize: number; reason: 'truncated' | 'tree_head_mismatch' | 'tree_head_signature' };

export type TriageInput =
  | { threatId: string; op: 'accept' }
  | { threatId: string; op: 'dismiss'; reason: string; note?: string }
  | { threatId: string; op: 'edit'; patch: Partial<Pick<Threat, 'title' | 'likelihood' | 'impact' | 'component'>> }
  | { threatId: string; op: 'merge'; intoThreatId: string }
  | { threatId: string; op: 'split'; parts: Array<{ title: string }> };

export interface CreatedRequirements {
  created: Array<{ requirementId: string; subtaskKey: string }>;
  skipped: Array<{ threatId: string; reason: string }>;
}

/** Everything the panel asks the backend. The Forge implementation and the local mock share this interface. */
export interface PanelApi {
  get(): Promise<PanelDto | ApiError>;
  /**
   * The gate status alone, for the context column (panel.status: the same authorisation and verdict as get, without
   * threats or history). Absent in an API built by hand, where the context column derives it from get.
   */
  status?(): Promise<StatusDto | ApiError>;
  threats(cursor: number): Promise<{ threats: Threat[]; cursor: number | null } | ApiError>;
  rerun(): Promise<{ ok: true } | ApiError>;
  enrich(): Promise<{ added: number; partial: boolean; facts: FactDto[] } | ApiError>;
  /** Teamwork Graph: pull requests and deployments linked to this work item, as the viewer sees them (never stored). */
  delivery?(): Promise<DeliveryDto | ApiError>;
  /**
   * "Seen before" (docs/MEMORY.md): past incidents and the same threat on other work items, per threat, only what the
   * viewer may open. Loaded after `get`; absent in an API built by hand, where the panel shows no history.
   */
  memory?(): Promise<SeenBeforeDto | ApiError>;
  explain(reviewId: string, threatId: string): Promise<ThreatExplanation | ApiError>;
  createRequirements(threatIds: string[]): Promise<CreatedRequirements | ApiError>;
  setStatus(requirementId: string, status: RequirementStatus, evidence?: Pick<Evidence, 'kind' | 'ref'>): Promise<Requirement | ApiError>;
  triage(input: TriageInput): Promise<Threat[] | ApiError>;
  /** Champions: show a team rule's hidden threats on this work item again (ledgered). */
  unhide(ruleId: string): Promise<Threat[] | ApiError>;
  confirm(reviewId: string, kind: 'review' | 'budget'): Promise<{ seq: number } | ApiError>;
  /** Champions: confirm a verified requirement is fixed although the fix check could not show it (docs/FIX_CHECK.md). */
  confirmFix?(requirementId: string): Promise<{ ok: true } | ApiError>;
  /** A security champion confirms a requirement someone else marked Verified (docs/VERIFICATION.md). */
  confirmVerification?(requirementId: string): Promise<Requirement | ApiError>;
  publish(): Promise<{ pageId: string; url: string; created: boolean } | ApiError>;
  /** The latest review's threat model as Markdown and SARIF 2.1.0, scoped to this viewer (docs/EXPORT.md). */
  exportModel?(): Promise<{ name: string; markdown: string; sarif: string; hiddenThreats: number } | ApiError>;
  /**
   * On an epic: one threat model across the epic and the children this viewer can see (docs/EPIC.md). Absent in an API
   * built by hand, where the panel offers no epic model.
   */
  epic?(): Promise<EpicModelDto | ApiError>;
  /** The epic model as Markdown and SARIF 2.1.0, scoped to this viewer (docs/EPIC.md). */
  exportEpic?(): Promise<{ name: string; markdown: string; sarif: string; hiddenThreats: number; hiddenWorkItems: number } | ApiError>;
  requestAcceptance(input: AcceptanceInput): Promise<{ acceptanceId: string; needsApprover: 'none' | 'tech_lead' | 'champion'; entryHash: string } | ApiError>;
  decideAcceptance(acceptanceId: string, decision: 'approve' | 'reject', note?: string): Promise<{ state: AcceptanceState; entryHash: string } | ApiError>;
  revokeAcceptance(acceptanceId: string, reason: string): Promise<{ entryHash: string } | ApiError>;
  /**
   * A Jira administrator's break-glass override. Where the site needs two people (docs/ROLES.md) it answers `pending`
   * with a request id instead, and the override waits for a security champion or another administrator to confirm it.
   */
  breakGlass(reason: string, hours: number): Promise<{ entryHash: string; until: string } | { entryHash: string; pending: true; requestId: string } | ApiError>;
  /** The second person of a two-person break-glass override: a security champion or another administrator, never the requester. */
  confirmOverride(requestId: string): Promise<{ entryHash: string; until: string } | ApiError>;
  attestation(repo: string, commitSha: string): Promise<AttestationOutcome | ApiError>;
  /** Verifies a pasted attestation (optionally for a repository and commit). Any viewer of the work item; records nothing. */
  checkAttestation(token: string, expect?: { repo?: string; commitSha?: string }): Promise<AttestationCheck | ApiError>;
  /** R7: threats added, removed and changed between two revisions (default: the last two). */
  diff(from?: number, to?: number): Promise<ThreatDiffDto | ApiError>;
  /** R12: the score with a different exposure or data classes. Nothing is saved. */
  whatIf(change: { exposure?: Exposure; dataClasses?: DataClass[] }): Promise<WhatIfDto | ApiError>;
  /**
   * Opens a Jira path such as `/browse/PAY-101` in the host product. Inside Forge the app is served from Atlassian's CDN
   * origin, so a relative link would resolve there; @forge/bridge's router resolves it against the site. Absent in the
   * fixture and local bridges, where the plain link is followed.
   */
  navigate?(path: string, opts: { newTab: boolean }): Promise<void>;
}

export async function forgeApi(): Promise<PanelApi> {
  const { router } = await import('@forge/bridge');
  return { ...panelApiOver(await bridgeInvoke()), navigate: (path, { newTab }) => (newTab ? router.open(path) : router.navigate(path)) };
}

export function panelApiOver(invoke: Invoke): PanelApi {
  return {
    get: () => invoke('panel.get'),
    status: () => invoke('panel.status'),
    threats: (cursor) => invoke('panel.threats', { cursor }),
    rerun: () => invoke('panel.rerun'),
    enrich: () => invoke('panel.enrich'),
    delivery: () => invoke('panel.delivery'),
    memory: () => invoke('panel.memory'),
    explain: (reviewId, threatId) => invoke('threat.explain', { reviewId, threatId }),
    createRequirements: (threatIds) => invoke('requirements.create', { threatIds }),
    setStatus: (requirementId, status, evidence) => invoke('requirements.setStatus', { requirementId, status, ...(evidence ? { evidence } : {}) }),
    triage: (input) => invoke('threats.triage', input),
    unhide: (ruleId) => invoke('suppressions.unhide', { ruleId }),
    confirm: (reviewId, kind) => invoke('review.confirm', { reviewId, kind }),
    confirmFix: (requirementId) => invoke('fixCheck.confirm', { requirementId }),
    confirmVerification: (requirementId) => invoke('requirements.confirm', { requirementId }),
    publish: () => invoke('confluence.publish'),
    exportModel: () => invoke('panel.export'),
    epic: () => invoke('panel.epic'),
    exportEpic: () => invoke('panel.epicExport'),
    requestAcceptance: (input) => invoke('acceptance.request', { ...input }),
    decideAcceptance: (acceptanceId, decision, note) => invoke('acceptance.decide', { acceptanceId, decision, ...(note ? { note } : {}) }),
    revokeAcceptance: (acceptanceId, reason) => invoke('acceptance.revoke', { acceptanceId, reason }),
    breakGlass: (reason, hours) => invoke('override.breakglass', { reason, hours }),
    confirmOverride: (requestId) => invoke('override.confirm', { requestId }),
    attestation: (repo, commitSha) => invoke('attestation.copy', { repo, commitSha }),
    checkAttestation: (token, expect = {}) => invoke('attestation.check', { token, ...(expect.repo ? { repo: expect.repo } : {}), ...(expect.commitSha ? { commitSha: expect.commitSha } : {}) }),
    diff: (from, to) => invoke('panel.diff', { ...(from ? { from } : {}), ...(to ? { to } : {}) }),
    whatIf: (change) => invoke('panel.whatIf', { ...change }),
  };
}

export interface SeedResult {
  epicKey: string;
  storyKeys: string[];
  designPageUrl: string | null;
  incidentKeys: string[];
  addedReviewTypes?: string[];
}
export interface GateInstallDto {
  projects: Array<{ projectKey: string; added: string[]; already: string[]; readOnly: string[] }>;
  /** Projects whose workflows Jira refused to change; the gate was still added (and ledgered) in the others. */
  failed?: Array<{ projectKey: string; message: string }>;
}

export interface SetupStatus {
  keys: boolean;
  sqlVersion: number;
  validatorSeenOn: string[];
  automationRuleSeen: boolean;
  mcpEnabledHint: string;
  bitbucketKeyCopied: boolean;
}

/** The admin page's backend calls (Jira administrators only; the server checks). */
export interface AdminApi {
  seed(projectKey: string, spaceKey: string): Promise<SeedResult | ApiError>;
  setupStatus(): Promise<SetupStatus | ApiError>;
  championGroupStatus?(): Promise<import('../../src/resolvers/setup-groups.js').ChampionGroupStatus | ApiError>;
  verifyLedger(): Promise<ChainVerdict | ApiError>;
  exportLedger(projectKey: string, from: string, to: string): Promise<{ csv: string; json: string } | ApiError>;
  publicKeys(): Promise<PublicKeyInfo | ApiError>;
  rotateKey(): Promise<{ kid: string } | ApiError>;
  keyCopied(): Promise<{ ok: true } | ApiError>;
  getPolicy(): Promise<AdminPolicyDto | ApiError>;
  setPolicy(policy: SitePolicy): Promise<{ policy: SitePolicy } | ApiError>;
  /** Who holds each role (groups and members) and what each role may do (docs/ROLES.md). Read-only. */
  roles(): Promise<RolesDto | ApiError>;
  warnOnly(projectKey: string, days: number): Promise<{ projectKey: string; since: string; until: string; entryHash: string } | ApiError>;
  endWarnOnly(projectKey: string): Promise<{ projectKey: string; entryHash: string } | ApiError>;
  purgeProject(projectKey: string, confirm: string): Promise<{ projectKey: string; reviews: number; requirements: number; entryHash: string } | ApiError>;
  runs(): Promise<{ runs: RunDto[] } | ApiError>;
  usage(): Promise<UsageDto | ApiError>;
  /** Clears an out-of-credits pause (ledgered); admins only. */
  resumeReviews(): Promise<{ resumed: true; entryHash: string } | ApiError>;
  /** Leave a key out to keep it; null turns it off. */
  setNotifications(n: { ops?: OpsConfig | null; digest?: DigestConfig | null }): Promise<{ ops: OpsConfig | null; digest: DigestConfig | null } | ApiError>;
  /** House rules (docs/HOUSE_RULES.md): the site's own security requirements, numbered R1… as reviews check them. */
  getHouseRules?(): Promise<{ rules: Array<{ id: string; text: string }>; max: number } | ApiError>;
  /** Replaces the list; empty turns the check off. */
  setHouseRules?(rules: string[]): Promise<{ rules: Array<{ id: string; text: string }>; max: number } | ApiError>;
  projectStatuses(projectKey: string): Promise<{ projectKey: string; statuses: string[] } | ApiError>;
  /** Adds the Done gate to the guarded transition in each enabled project's workflows, as the calling admin. */
  installGate(): Promise<GateInstallDto | ApiError>;
  /** R5: an inclusion proof (JSON) for one ledger entry against the current signed tree head. */
  ledgerProof(seq: number): Promise<{ json: string; seq: number; treeSize: number } | ApiError>;
  treeHead(): Promise<TreeHeadInfo | ApiError>;
  /** Compliance evidence: the controls summary (indicative) for a project and date range, as CSV and JSON. */
  exportControls(projectKey: string, from: string, to: string): Promise<{ csv: string; json: string } | ApiError>;
  /** Team suppression rules (champions and admins): active rules with match counts, and suggestions. */
  suppressions(): Promise<SuppressionsDto | ApiError>;
  createSuppression(input: SuppressionInput): Promise<SuppressionRule | ApiError>;
  revokeSuppression(ruleId: string, reason: string): Promise<SuppressionRule | ApiError>;
  /** Verification from CI: the web trigger URL and the site's CI tokens. */
  ci: CiApi;
}

export interface SuppressionInput {
  projectKey: string;
  stride: Stride;
  title: string;
  component?: string;
  reason: string;
  expiryDays: number;
  evidence?: string[];
}

export interface TreeHeadInfo {
  treeHead: { treeSize: number; rootHash: string; timestamp: string; kid: string };
  publicKey: string | null;
  publishedPageId: string | null;
}

export async function forgeAdminApi(): Promise<AdminApi> {
  return adminApiOver(await bridgeInvoke());
}

export function adminApiOver(invoke: Invoke): AdminApi {
  return {
    seed: (projectKey, spaceKey) => invoke('admin.seed', { projectKey, spaceKey }),
    setupStatus: () => invoke('admin.setupStatus'),
    championGroupStatus: () => invoke('admin.championGroupStatus'),
    verifyLedger: () => invoke('ledger.verify'),
    exportLedger: (projectKey, from, to) => invoke('ledger.export', { projectKey, from, to }),
    publicKeys: () => invoke('keys.public'),
    rotateKey: () => invoke('keys.rotate'),
    keyCopied: () => invoke('keys.copied'),
    getPolicy: () => invoke('admin.getPolicy'),
    setPolicy: (policy) => invoke('admin.setPolicy', { policy }),
    roles: () => invoke('admin.roles'),
    warnOnly: (projectKey, days) => invoke('admin.warnOnly', { projectKey, days }),
    endWarnOnly: (projectKey) => invoke('admin.warnOnlyEnd', { projectKey }),
    purgeProject: (projectKey, confirm) => invoke('admin.purgeProject', { projectKey, confirm }),
    runs: () => invoke('admin.runs'),
    usage: () => invoke('admin.usage'),
    resumeReviews: () => invoke('admin.resumeReviews'),
    setNotifications: (n) => invoke('admin.setNotifications', { ...n }),
    getHouseRules: () => invoke('admin.getHouseRules'),
    setHouseRules: (rules) => invoke('admin.setHouseRules', { rules }),
    projectStatuses: (projectKey) => invoke('admin.projectStatuses', { projectKey }),
    installGate: () => invoke('admin.installGate'),
    ledgerProof: (seq) => invoke('ledger.proof', { seq }),
    treeHead: () => invoke('ledger.treeHead'),
    exportControls: (projectKey, from, to) => invoke('compliance.export', { projectKey, from, to }),
    suppressions: () => invoke('suppressions.list'),
    createSuppression: (input) => invoke('suppressions.create', { ...input }),
    revokeSuppression: (ruleId, reason) => invoke('suppressions.revoke', { ruleId, reason }),
    ci: ciApiOver(invoke),
  };
}

/** What a dashboard number filters on: a severity (KPI), or a heatmap cell (team = project, component). */
export interface DrillQuery {
  severity?: Severity;
  team?: string;
  component?: string;
}

/** The posture page's backend calls; the server scopes every number to work items the viewer can browse. */
export interface PostureApi {
  get(project?: string): Promise<PostureDto | ApiError>;
  drill(q: DrillQuery): Promise<DrillDto | ApiError>;
  release(fixVersion: string): Promise<ReleaseReadinessResult | ApiError>;
  /** Compliance controls (indicative) for the work items the viewer can browse. */
  controls(project?: string): Promise<ControlsPostureDto | ApiError>;
  controlDrill(q: ControlDrillQuery): Promise<DrillDto | ApiError>;
}

export async function forgePostureApi(): Promise<PostureApi> {
  return postureApiOver(await bridgeInvoke());
}

export function postureApiOver(invoke: Invoke): PostureApi {
  return {
    get: (project) => invoke('posture.get', project ? { project } : {}),
    drill: (q) => invoke('posture.drill', { ...q }),
    release: (fixVersion) => invoke('release.report', { fixVersion }),
    controls: (project) => invoke('posture.controls', project ? { project } : {}),
    controlDrill: (q) => invoke('posture.controlDrill', { ...q }),
  };
}

/** A champion's decision on threats waiting in the inbox: confirm (accept), or dismiss with a reason code. */
export type InboxDecisionInput =
  | { decision: 'confirm'; items: Array<{ issueId: string; threatId: string }> }
  | { decision: 'dismiss'; reason: string; note?: string; items: Array<{ issueId: string; threatId: string }> };

/** The champion inbox on the global page (champions and Jira admins; the server checks every call). */
export interface InboxApi {
  list(cursor?: number): Promise<InboxDto | ApiError>;
  /** At most 25 items per call; each is decided, authorised and ledgered on its own. */
  decide(input: InboxDecisionInput): Promise<InboxDecideDto | ApiError>;
}

export async function forgeInboxApi(): Promise<InboxApi> {
  return inboxApiOver(await bridgeInvoke());
}

export function inboxApiOver(invoke: Invoke): InboxApi {
  return {
    list: (cursor) => invoke('inbox.list', cursor ? { cursor } : {}),
    decide: (input) => invoke('inbox.decide', { ...input }),
  };
}

export const isError = <T extends object>(r: T | ApiError): r is ApiError => 'error' in r;

/** Plain words for an error, preferring the server's own message for validation/permission/conflict errors. */
export function errorText(e: ApiError): string {
  if (e.message) return e.message;
  if (e.error === 'forbidden') return 'You do not have permission to do that.';
  if (e.error === 'not_found') return 'That item is no longer available, or you cannot open it.';
  if (e.error === 'rate_limited') return 'Too many requests. Try again later.';
  if (e.error === 'unavailable') return 'Threatline could not reach Jira, or is still finishing its install (a new install can take a minute). Try again in a minute.';
  return 'Threatline could not save that. Try again.';
}
