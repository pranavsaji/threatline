import { z } from 'zod';
import { SeveritySchema } from './enums.js';

export const AcceptanceStateSchema = z.enum(['pending', 'active', 'expired', 'revoked', 'rejected']);
export type AcceptanceState = z.infer<typeof AcceptanceStateSchema>;

/** A risk acceptance says what reduces the risk meanwhile; a blank or a token word ("none") is not that. */
export const ACCEPTANCE_MIN_CONTROLS = 8;

export const AcceptanceRequestSchema = z
  .object({
    requirementId: z.string().min(1),
    reason: z.string().trim().min(10).max(2000),
    controls: z.string().trim().min(ACCEPTANCE_MIN_CONTROLS).max(2000),
    expiryDays: z.number().int().min(1).max(365),
  })
  .strict();
export type AcceptanceRequest = z.infer<typeof AcceptanceRequestSchema>;

export const AcceptanceSchema = z
  .object({
    id: z.string().min(1),
    requirementId: z.string().min(1),
    issueId: z.string().optional(),
    severity: SeveritySchema,
    reason: z.string(),
    controls: z.string(),
    acceptedBy: z.string(),
    approvedBy: z.string().optional(),
    /** Different approvers this acceptance needs (the site's approval rules, docs/ROLES.md); absent means one. */
    approvalsNeeded: z.union([z.literal(1), z.literal(2)]).optional(),
    /** Who approved so far, in order (never the requester, never twice). */
    approvals: z.array(z.string()).optional(),
    createdAt: z.string(),
    expiresAt: z.string(),
    state: AcceptanceStateSchema,
  })
  .strict();
export type Acceptance = z.infer<typeof AcceptanceSchema>;
