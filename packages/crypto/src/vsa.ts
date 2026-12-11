import { AttestationPayloadSchema, canonicalJson, err, ok, type AttestationPayload, type Result } from '@threatline/shared';
import { fromB64, fromB64url, fromUtf8, toB64, toB64url, utf8 } from './b64.js';
import { signB64, verifyB64, type KeyPair } from './ed25519.js';
import { sha256Hex } from './hash.js';

/**
 * The merge attestation as an in-toto Statement v1 carrying a SLSA Verification Summary Attestation (VSA) v1, in a DSSE
 * envelope signed with the same Ed25519 key (and key id) as the `threatline-att.v1` token. It is an export for
 * supply-chain tooling: the token stays what the merge checks read, and neither format changes the other.
 *
 * Domain separation: the key signs token payloads (canonical JSON, first byte `{`), ledger tree heads (`threatline-tree-head-v1\n…`)
 * and DSSE pre-authentication encodings (`DSSEv1 …`), so a signature made for one can never verify as another.
 */
export const DSSE_IN_TOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const IN_TOTO_STATEMENT_V1 = 'https://in-toto.io/Statement/v1';
export const SLSA_VSA_V1 = 'https://slsa.dev/verification_summary/v1';
/**
 * What the VSA's `verifiedLevels` says Threatline checked. Not a SLSA build level: the VSA spec allows custom values that
 * do not start with `SLSA_`. A lenient verdict gets its own value, so a policy that wants a real pass can require it.
 */
export const THREATLINE_VSA_LEVELS = {
  pass: 'THREATLINE_SECURITY_REVIEW_PASSED',
  warn_only: 'THREATLINE_SECURITY_REVIEW_WARN_ONLY',
  break_glass: 'THREATLINE_SECURITY_REVIEW_BREAK_GLASS',
} as const;

export interface DsseSignature {
  keyid: string;
  sig: string;
}
export interface DsseEnvelope {
  payloadType: string;
  /** Standard base64 of the serialized statement. */
  payload: string;
  signatures: DsseSignature[];
}

/** in-toto ResourceDescriptor v1 (only the fields Threatline sets). */
export interface ResourceDescriptor {
  name?: string;
  uri?: string;
  digest?: Record<string, string>;
  annotations?: Record<string, unknown>;
}

/** Threatline's facts the VSA has no field for, on `predicate.policy.annotations` (a standard ResourceDescriptor field). */
export interface ThreatlineVsaAnnotations {
  issueKey: string;
  requirements: Array<{ id: string; status: string }>;
  /** When the matching `threatline-att.v1` token stops verifying. A VSA has no expiry of its own. */
  expiresAt: string;
  /** The token's nonce: ties this VSA to the `attestation.issued` ledger entry. */
  attestationNonce: string;
  override?: 'warn_only' | 'break_glass';
  partial?: true;
}

export interface VsaStatement {
  _type: typeof IN_TOTO_STATEMENT_V1;
  subject: Array<{ name: string; digest: { gitCommit: string } }>;
  predicateType: typeof SLSA_VSA_V1;
  predicate: {
    verifier: { id: string };
    timeVerified: string;
    resourceUri: string;
    policy: { uri: string; digest: { sha256: string }; annotations: ThreatlineVsaAnnotations };
    verificationResult: 'PASSED';
    verifiedLevels: string[];
  };
}

export interface VsaContext {
  /** Who verified: a URI naming Threatline and the Jira site. */
  verifierId: string;
  /** The policy: the work item whose security requirements were checked (its browse URL). */
  policyUri: string;
  /** Defaults to `git:<repo>@<commitSha>` (Threatline names repositories without their host). */
  resourceUri?: string;
}

/** DSSE v1 pre-authentication encoding: `"DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`, lengths in bytes as ASCII decimal. */
export function dssePae(payloadType: string, body: Uint8Array): Uint8Array {
  const type = utf8(payloadType);
  const head = utf8(`DSSEv1 ${type.length} ${payloadType} ${body.length} `);
  const out = new Uint8Array(head.length + body.length);
  out.set(head, 0);
  out.set(body, head.length);
  return out;
}

/** A DSSE envelope over `body`, signed with `key` (keyid = Threatline key id). */
export function signDsse(payloadType: string, body: Uint8Array, key: KeyPair): DsseEnvelope {
  const sig = fromB64url(signB64(dssePae(payloadType, body), key.privateKey));
  if (!sig) throw new Error('signDsse: signing failed');
  return { payloadType, payload: toB64(body), signatures: [{ keyid: key.kid, sig: toB64(sig) }] };
}

export type DsseError = 'malformed' | 'unknown_key' | 'bad_signature';

/** DSSE allows standard or URL-safe base64, with or without padding. */
const anyB64 = (s: string): Uint8Array | null => fromB64(s) ?? fromB64url(s.replace(/=+$/, ''));
const MAX_SIGNATURES = 8;

/**
 * Verifies a DSSE envelope against trusted Ed25519 keys (key id → base64url public key, as for tokens). At least one
 * signature must verify over the PAE of the payload type and payload. The keyid is a hint, not authenticated: an
 * unknown one is reported as an invalid signature, as for tokens. Returns the payload bytes and the key that signed.
 */
export function verifyDsse(envelope: unknown, publicKeys: Record<string, string>): Result<{ payloadType: string; payload: Uint8Array; keyid: string }, { code: DsseError; message: string }> {
  const fail = (code: DsseError, message: string) => err({ code, message });
  const e = envelope as Partial<Record<keyof DsseEnvelope, unknown>> | null;
  if (typeof e !== 'object' || e === null || typeof e.payloadType !== 'string' || typeof e.payload !== 'string' || !Array.isArray(e.signatures))
    return fail('malformed', 'not a DSSE envelope (payloadType, payload, signatures)');
  if (e.signatures.length === 0 || e.signatures.length > MAX_SIGNATURES) return fail('malformed', 'a DSSE envelope needs 1 to 8 signatures');
  const body = anyB64(e.payload);
  if (!body) return fail('malformed', 'payload is not base64');
  if (Object.keys(publicKeys).length === 0) return fail('unknown_key', 'no trusted Threatline public keys are configured');
  const pae = dssePae(e.payloadType, body);
  for (const s of e.signatures as unknown[]) {
    const { keyid, sig } = (typeof s === 'object' && s !== null ? s : {}) as { keyid?: unknown; sig?: unknown };
    if (typeof sig !== 'string' || (keyid !== undefined && typeof keyid !== 'string')) return fail('malformed', 'a signature is not { keyid, sig }');
    const raw = anyB64(sig);
    if (!raw) continue;
    const candidates = keyid ? (publicKeys[keyid] ? [keyid] : []) : Object.keys(publicKeys);
    const hit = candidates.find((k) => verifyB64(toB64url(raw), pae, publicKeys[k]!));
    if (hit) return ok({ payloadType: e.payloadType, payload: body, keyid: hit });
  }
  return fail('bad_signature', 'no signature verifies with a trusted Threatline key');
}

/** sha256 of the canonical JSON of the work item and its requirement states: the exact policy that was checked. */
export function vsaPolicyDigest(issueKey: string, requirements: Array<{ id: string; status: string }>): string {
  return sha256Hex(canonicalJson({ issueKey, requirements: requirements.map((r) => ({ id: r.id, status: r.status })) }));
}

/** The in-toto Statement (SLSA VSA v1 predicate) for the same signed facts as a `threatline-att.v1` token. */
export function vsaStatement(p: AttestationPayload, ctx: VsaContext): VsaStatement {
  const requirements = p.requirements.map((r) => ({ id: r.id, status: r.status }));
  return {
    _type: IN_TOTO_STATEMENT_V1,
    subject: [{ name: p.repo, digest: { gitCommit: p.commitSha } }],
    predicateType: SLSA_VSA_V1,
    predicate: {
      verifier: { id: ctx.verifierId },
      timeVerified: new Date(p.iat * 1000).toISOString(),
      resourceUri: ctx.resourceUri ?? `git:${p.repo}@${p.commitSha}`,
      policy: {
        uri: ctx.policyUri,
        digest: { sha256: vsaPolicyDigest(p.issueKey, requirements) },
        annotations: {
          issueKey: p.issueKey,
          requirements,
          expiresAt: new Date(p.exp * 1000).toISOString(),
          attestationNonce: p.nonce,
          ...(p.override ? { override: p.override } : {}),
          ...(p.partial ? { partial: true as const } : {}),
        },
      },
      verificationResult: 'PASSED',
      verifiedLevels: [THREATLINE_VSA_LEVELS[p.override ?? 'pass']],
    },
  };
}

/** The DSSE envelope (one line of a `.intoto.jsonl` file once JSON-serialized) for an attestation payload. */
export function encodeVsa(p: AttestationPayload, key: KeyPair, ctx: VsaContext): DsseEnvelope {
  if (p.kid !== key.kid) throw new Error('encodeVsa: payload kid does not match signing key');
  for (const [name, uri] of [['verifierId', ctx.verifierId], ['policyUri', ctx.policyUri], ['resourceUri', ctx.resourceUri]] as const)
    if (uri !== undefined && !/^[a-z][a-z0-9+.-]*:\S+$/i.test(uri)) throw new Error(`encodeVsa: ${name} is not an absolute URI`);
  const statement = vsaStatement(AttestationPayloadSchema.parse(p), ctx);
  return signDsse(DSSE_IN_TOTO_PAYLOAD_TYPE, utf8(canonicalJson(statement)), key);
}

export type VsaError = DsseError | 'payload_type' | 'statement';

/** Verifies the envelope, then checks it carries an in-toto Statement v1 with a SLSA VSA v1 predicate. */
export function decodeVsa(envelope: unknown, publicKeys: Record<string, string>): Result<{ statement: VsaStatement; keyid: string }, { code: VsaError; message: string }> {
  const v = verifyDsse(envelope, publicKeys);
  if (!v.ok) return v;
  const fail = (code: VsaError, message: string) => err({ code, message });
  if (v.value.payloadType !== DSSE_IN_TOTO_PAYLOAD_TYPE) return fail('payload_type', `payloadType is ${v.value.payloadType}, not ${DSSE_IN_TOTO_PAYLOAD_TYPE}`);
  let s: Partial<VsaStatement>;
  try {
    s = JSON.parse(fromUtf8(v.value.payload)) as Partial<VsaStatement>;
  } catch {
    return fail('statement', 'payload is not JSON');
  }
  if (s?._type !== IN_TOTO_STATEMENT_V1) return fail('statement', 'not an in-toto Statement v1');
  if (s.predicateType !== SLSA_VSA_V1) return fail('statement', 'predicate is not a SLSA Verification Summary v1');
  const sub = Array.isArray(s.subject) ? s.subject[0] : undefined;
  if (!sub || typeof sub.digest?.gitCommit !== 'string' || typeof s.predicate?.verificationResult !== 'string') return fail('statement', 'statement has no git commit subject or verification result');
  return ok({ statement: s as VsaStatement, keyid: v.value.keyid });
}
