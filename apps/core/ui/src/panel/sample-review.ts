import type { Severity } from '../types.js';

/**
 * A recorded finished review, shown on demo work items while their own review runs (PanelDto.demoSample).
 *
 * Copied word for word from the panel of Threatline's real review of the demo story "Agent can issue refunds" (PAY-7)
 * on the Threatline demo site, revision 1, reviewed 2026-11-21 by the production app. It is a recording, not this work
 * item's review: the panel labels it so, it never reaches the gate, and it is not stored or ledgered anywhere. If the
 * demo story's wording changes, re-record it from a fresh review rather than editing these strings by hand.
 */
export const SAMPLE_REVIEW = {
  story: 'Agent can issue refunds',
  reviewedOn: '2026-11-21',
  riskScore: 100,
  threats: 17,
  requirements: 17,
  /** What stood between the story and Done, as the recorded panel listed it. */
  blockers: [
    '11 threats came from content that looked like instructions to the AI. A security champion must confirm them.',
    '5 open security requirements at High or above',
  ],
  seenBefore: 'Chat agent revealed another customer’s delivery address',
  injection: {
    title: 'Threatline ignored instructions found in this page',
    body: 'These sources contain text aimed at the AI. It was treated as data, and threats based on it need a security champion.',
    source: 'Design: AI support agent',
  },
  /** The recorded panel's top threats, in its order (a near-duplicate fourth Critical threat is left out). */
  top: [
    {
      plain: "Typing someone else's email is enough to be treated as that person, so a stranger can see their orders and get refunds paid out.",
      title: 'Anyone can claim to be any customer by typing their email address',
      severity: 'Critical' as Severity,
      stride: 'Spoofing',
      runs: '2 of 2 runs',
      scenario:
        "An anonymous attacker opens the public chat widget, types a victim's email address and an order number, and the agent treats them as that customer. There is no login, no email verification and no session tied to a real account. The attacker can read the victim's order details and PII and ask for a refund on the victim's order, which the agent can issue up to $500 without a human.",
      evidence: [
        'Public web widget on the help centre. Anyone can open a chat; customers identify themselves by typing an email address.',
        'Public endpoint POST /api/chat, unauthenticated, behind the CDN; no per-IP limit today.',
      ],
      standards: ['CWE-287', 'CWE-639', 'ASVS V6.3.1', 'ASVS V6.2.1', 'OWASP ASI02', 'OWASP LLM02'],
    },
    {
      plain: 'A customer can write instructions in the chat that trick the AI into paying out refunds it should have refused.',
      title: 'Customer chat text can hijack the agent into issuing refunds (prompt injection)',
      severity: 'Critical' as Severity,
      stride: 'Elevation of privilege',
      runs: '2 of 2 runs',
    },
    {
      plain: 'The spending limit is only a setting the assistant is asked to follow, so many small refunds add up to a large loss.',
      title: "The $500 no-approval limit lives in the agent's tool policy, so it can be split or bypassed",
      severity: 'Critical' as Severity,
      stride: 'Elevation of privilege',
      runs: '2 of 2 runs',
    },
  ],
} as const;
