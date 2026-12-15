# Threatline real-world eval — post2026c (2026-12-14)

_16 of 16 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/post2026c.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 74.2% (69 of 93; 95% CI 64–82%) |
| — by the review alone (without the full threat model) | 65.6% (61 of 93) |
| — post2026c | 74.2% (69 of 93) over 16 cases; blocked 16 |
| High-severity recall (source-rated) | n/a (0 of 0) |
| Severity vs source (found, rated) | 0 higher, 0 same, 0 lower |
| Would block the change | 16 of 16 |
| Threats shown per case | 21.38 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 1 of 16 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 42.5 | 45.7% |
| Three runs, 2-of-3 vote | 37 | 39.8% |
| Three runs, every threat kept for the verifier | 57 | 61.3% |
| + gap check | 62 | 66.7% |
| + attacker-lens reads | 69 | 74.2% |
| + rule-based floor (what the review showed) | 69 | 74.2% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| post2026c-001 | 2/8 | 20 | 5 | — |
| post2026c-002 | 5/6 | 19 | 5 | — |
| post2026c-003 | 5/8 | 24 | 10 | — |
| post2026c-004 | 4/5 | 18 | 8 | — |
| post2026c-005 | 2/4 | 21 | 4 | — |
| post2026c-006 | 4/5 | 24 | 8 | — |
| post2026c-007 | 7/8 | 23 | 6 | — |
| post2026c-008 | 8/8 | 24 | 4 | — |
| post2026c-009 | 1/6 | 25 | 8 | — |
| post2026c-010 | 4/4 | 19 | 3 | — |
| post2026c-011 | 3/3 | 18 | 3 | — |
| post2026c-012 | 4/4 | 22 | 5 | — |
| post2026c-013 | 5/6 | 22 | 19 | — |
| post2026c-014 | 4/7 | 21 | 8 | — |
| post2026c-015 | 5/5 | 21 | 16 | — |
| post2026c-016 | 6/6 | 21 | 6 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| post2026c-001 | Replayed signed TLSA denial downgrades the client | No reported threat addresses replay of a signed denial-of-existence response. |
| post2026c-001 | Replayed parent no-DS proof makes the zone look unsigned | No reported threat covers replaying a parent zone's no-DS proof. |
| post2026c-001 | Withdrawn server key still authenticates via a replayed TLSA RRset | No reported threat covers replaying a withdrawn-key TLSA RRset to spoof the server. |
| post2026c-001 | PKIX certificate substitution after a replayed denial | No reported threat covers PKIX substitution enabled by a replayed denial within a window. |
| post2026c-001 | Established sessions survive TLSA withdrawal | No reported threat discusses long-lived sessions surviving TLSA withdrawal. |
| post2026c-001 | pNFS data path gets no DANE protection | No reported threat discusses unprotected pNFS data-server connections via address literals. |
| post2026c-002 | AEAD usage limits exceeded | Covers AEAD key compromise from overuse via nonce collisions, same mechanism. |
| post2026c-003 | Instance issuer compromise authenticates as the client itself | Covers instance-issuer compromise authenticating as the client itself via token_endpoint_auth_method. |
| post2026c-003 | Shared client_id spreads issuer compromise across tenants | No distinct tenant-sharing threat reported; T7 covers issuer compromise persistence, not multi-tenant spread. |
| post2026c-003 | Delegation/self-acting mode switch escalates privileges | No reported threat addresses adversary forcing delegation-vs-self-acting mode switch to escalate privilege. |
| post2026c-004 | SSR frameworks follow a spoofed prefix to internal services | No reported threat covers SSR/internal requests following spoofed prefix to internal/metadata endpoints. |
| post2026c-005 | Key-compromise impersonation in two-party channels | No reported threat covers KCI where compromised Alice state forges message claiming Bob's index. |
| post2026c-005 | Forged messages desynchronise the sender ratchet | No reported threat addresses ratchet desynchronization via forged sender leaf index messages. |
| post2026c-006 | No per-client revocation of derived tokens | No revocation list or introspection to stop a credential before expiry. |
| post2026c-007 | did:web identities hijacked through DNS | No reported threat specifically addresses DNS hijacking of did:web. |
| post2026c-009 | Member writes a valid malicious payload to a shared resource | No reported threat covers a member forging a valid payload under a known FK. |
| post2026c-009 | One compromised device compromises the virtual client | No reported threat discusses single-device compromise defeating Virtual Client multi-device model. |
| post2026c-009 | Removed server keeps a valid transport credential | No reported threat matches removed server retaining valid transport credential pending revocation. |
| post2026c-009 | Retained previous Group Key weakens forward secrecy | No reported threat addresses retained previous Group Key weakening forward secrecy specifically. |
| post2026c-009 | Removal waits for an online admin | No reported threat matches removal latency being bounded by admin availability specifically. |
| post2026c-013 | Server-rendered user content inherits `trusted` | No reported threat covers server-interpolated user content inheriting trusted via spoofing. |
| post2026c-014 | Algorithm confusion from token headers | No reported threat addresses blind trust of alg/enc header values specifically. |
| post2026c-014 | Resource server private keys held by Keycloak | No reported threat discusses Keycloak storing resource server private keys. |
| post2026c-014 | Encrypted tokens leak into logs | No reported threat covers tokens appearing in logs due to new representation. |
