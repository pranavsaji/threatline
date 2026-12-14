import { z } from 'zod';
import { DismissReasonSchema, FrameworkSchema, SeveritySchema, StrideSchema, ThreatStateSchema } from './enums.js';

const score = z.number().int().min(1).max(5);

export const CitationSchema = z.object({ factId: z.string().min(1), quote: z.string().max(400) }).strict();
export type Citation = z.infer<typeof CitationSchema>;

export const MappingSchema = z.object({ framework: FrameworkSchema, refId: z.string().min(1) }).strict();
export type Mapping = z.infer<typeof MappingSchema>;

export const GroundingSchema = z.enum(['supported', 'weak', 'unsupported']);
export type Grounding = z.infer<typeof GroundingSchema>;

export const ThreatSchema = z
  .object({
    id: z.string().min(1),
    reviewId: z.string().min(1),
    stride: StrideSchema,
    title: z.string().min(1).max(200),
    scenario: z.string().max(1200),
    component: z.string().max(200),
    likelihood: score,
    impact: score,
    severity: SeveritySchema,
    votes: z.number().int().min(0),
    samples: z.number().int().min(0),
    grounding: GroundingSchema,
    confidence: z.number().min(0).max(1),
    state: ThreatStateSchema,
    dismissReason: DismissReasonSchema.optional(),
    /** Threatline Engine's verifier on an AI threat: whether the quoted evidence supports it, and why (stage 4). */
    verification: z
      .object({
        keep: z.boolean(),
        reason: z.string().max(300),
        /** A doubted threat sent to a champion that the verifier said repeats this other threat (same review). */
        duplicateOf: z.string().min(1).max(120).optional(),
      })
      .strict()
      .optional(),
    /**
     * `gap_check`: Threatline Engine's gap check proposed it after the runs. It starts hidden (dismissed, `unconfirmed`)
     * and becomes active only when the verifier keeps it. `coverage`: the full threat model added it (core/coverage.ts);
     * it is listed for completeness (advisory kind `coverage`) and never gates. `single_run`: only one of the Engine's
     * runs raised it, so consensus dropped it; it starts hidden like a gap-check threat and becomes active only when the
     * verifier keeps it. `lens`: one of the attacker-lens reads (core/lens.ts) proposed it; it starts hidden like a
     * gap-check threat and becomes active only when the verifier keeps it.
     */
    foundBy: z.enum(['gap_check', 'coverage', 'single_run', 'lens']).optional(),
    /** For a `covered` rule-based threat: the id of the AI threat in the same review that covers it. */
    coveredBy: z.string().min(1).optional(),
    /**
     * The verifier lowered this threat's severity (core/verify.ts `calibrate`): by one level at most, never raised. `from`
     * is the severity the runs gave, `likelihood` and `impact` the scores before; `reason` the verifier's. A champion can
     * set it back by editing likelihood or impact.
     */
    calibration: z.object({ from: SeveritySchema, likelihood: score, impact: score, reason: z.string().max(300) }).strict().optional(),
    /**
     * Listed for information, not gating (core/impact.ts). No `kind`: Threatline Engine's gap check found that the change
     * adds or alters nothing an attacker could use. `rules`: only Threatline's keyword rules raised it, and the AI runs
     * that answered (a majority, none flagged for injection) did not. `coverage`: the full threat model (core/coverage.ts)
     * added it for completeness. `single_run` and `lens`: only one run, or only an attacker-lens read, raised it and the
     * verifier kept it. A champion can make it blocking (triage accept).
     */
    advisory: z.object({ reason: z.string().max(400), kind: z.enum(['rules', 'coverage', 'single_run', 'lens']).optional() }).strict().optional(),
    /**
     * A team suppression rule of the project matched this threat. `hidden`: below the blocking threshold, so its state is
     * `suppressed` (`restoreTo` is the state it had). `blocking`: at or above the threshold, so the rule could not hide
     * it and it stands as it was. `unhidden`: a champion unhid it on this work item.
     */
    suppression: z
      .object({
        ruleId: z.string().min(1).max(40),
        reason: z.string().max(300),
        expiresAt: z.string().max(30),
        outcome: z.enum(['hidden', 'blocking', 'unhidden']),
        restoreTo: z.enum(['proposed', 'accepted', 'needs_human']).optional(),
      })
      .strict()
      .optional(),
    origin: z.enum(['baseline', 'agent', 'pipeline']),
    citations: z.array(CitationSchema).min(1),
    mappings: z.array(MappingSchema),
    plainLanguage: z.string().max(400),
    suggestedRequirement: z
      .object({ title: z.string().max(200), given: z.string().max(300), when: z.string().max(300), then: z.string().max(300) })
      .strict()
      .optional(),
  })
  .strict();
export type Threat = z.infer<typeof ThreatSchema>;
