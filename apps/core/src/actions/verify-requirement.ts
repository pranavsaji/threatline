import type { CoreDeps } from '../deps.js';
import { log } from '../adapters/log.js';
import { setRequirementStatus } from '../services/requirements-service.js';
import { readVerdict } from '../services/verdict-service.js';
import type { ActionPayload } from './common.js';
import { actionError, callerOnIssue, issueUrl, parseInput, SCHEMAS, type ActionError } from './schemas.js';

export interface VerifyRequirementResult {
  requirementId: string;
  status: 'Verified';
  evidence: string;
  verdict: 'pass' | 'block' | 'warn';
  entryHash: string;
  message: string;
}

/**
 * UPDATE (Agent, MCP): a coding agent closes the loop: the pull request that fixes a requirement becomes its evidence.
 * The caller needs edit permission on the work item, exactly as in the panel; the verification is attributed to them,
 * recorded in the ledger as made through an agent, and a reviewer can reopen it in the panel. It cannot accept a risk
 * or mark anything Not applicable.
 */
export async function verifyRequirement(payload: ActionPayload & Record<string, unknown>, deps: CoreDeps): Promise<VerifyRequirementResult | ActionError> {
  const input = parseInput(SCHEMAS.verifyRequirement, payload);
  if (!input.ok) return input.error;
  const found = await deps.requirements.get(input.value.requirementId);
  if (!found.ok) return { error: 'unavailable' };
  if (!found.value) return { error: 'not_found' };
  const who = await callerOnIssue(deps, payload, found.value.issueId, 'edit');
  if (!who.ok) return who.error;
  // The link stays the evidence ref (the panel opens it); the note is stored beside it, not appended to the URL.
  const evidence = { kind: 'pr' as const, ref: input.value.prUrl, ...(input.value.note ? { note: input.value.note } : {}) };
  // The service ledgers the change (as made through an agent) before saving it.
  const r = await setRequirementStatus(deps, who.viewer, { requirementId: found.value.id, status: 'Verified', evidence }, { viaAgent: true });
  if (!r.ok) {
    log('action.verify.refused', { issueId: who.viewer.issueId, code: r.error.code });
    return actionError(r.error);
  }
  const verdict = await readVerdict(deps, who.viewer.issueId);
  const state: VerifyRequirementResult['verdict'] = verdict.ok && verdict.value ? verdict.value.state : 'block';
  // Separation of duties (docs/VERIFICATION.md): an agent's verification waits for a champion or a fix check.
  const held = verdict.ok && verdict.value ? verdict.value.reasons.some((x) => (x.code === 'verification_unconfirmed' || x.code === 'fix_unconfirmed' || x.code === 'fix_check_pending') && x.requirementIds?.includes(found.value!.id)) : false;
  return {
    requirementId: found.value.id,
    status: 'Verified',
    evidence: input.value.prUrl,
    verdict: state,
    entryHash: r.value.entryHash,
    message: `Marked ${found.value.subtaskKey ?? found.value.id} (${found.value.severity}) Verified with ${input.value.prUrl} as evidence; recorded in Threatline's ledger. ${
      state === 'pass' ? 'Nothing else blocks Done.' : held ? 'It counts towards Done once a security champion confirms it, or CI sends the pull request\'s change and the fix check shows it is fixed.' : 'Other requirements still block Done.'
    } Panel: ${await issueUrl(deps, who.issue.key)}`,
  };
}
