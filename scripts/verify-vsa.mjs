#!/usr/bin/env node
// Verifies Threatline's in-toto export of a merge attestation offline, with no dependencies beyond Node.js (18+):
//   node scripts/verify-vsa.mjs <file.intoto.jsonl | envelope.json> --public-key <base64url key> [--repo owner/name] [--commit <sha>]
//   node scripts/verify-vsa.mjs --public-key <base64url key> --print-pem
// The file holds DSSE envelopes (one per line, or one JSON document) as the Jira panel's "Download .intoto.jsonl" saves
// them. Each must carry an in-toto Statement v1 with a SLSA Verification Summary (v1) predicate, signed with Ed25519
// over the DSSE pre-authentication encoding by the key you pass: the active (or previous) key from Threatline admin →
// Signing keys, the same key that verifies threatline-att.v1 tokens. It also recomputes the policy digest from the
// requirement states in the statement and, when given, checks the repository and commit.
// --print-pem prints the key as an SPKI PEM for general DSSE / in-toto tooling that takes a PEM public key.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const PAYLOAD_TYPE = 'application/vnd.in-toto+json';
const STATEMENT_V1 = 'https://in-toto.io/Statement/v1';
const VSA_V1 = 'https://slsa.dev/verification_summary/v1';
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

/** Same canonical JSON as Threatline: keys sorted, no whitespace. */
export function canonicalJson(v) {
  if (v === null) return 'null';
  if (typeof v === 'string' || typeof v === 'number') return JSON.stringify(v);
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  throw new TypeError('canonicalJson: unsupported value');
}

/** Threatline's key id: the first 16 hex characters of sha256(raw 32-byte public key); null for a non-key. */
export function kidOfPublicKey(publicKey) {
  if (typeof publicKey !== 'string') return null;
  const raw = Buffer.from(publicKey, 'base64url');
  return raw.length === 32 && raw.toString('base64url') === publicKey ? createHash('sha256').update(raw).digest('hex').slice(0, 16) : null;
}

export const pemOf = (publicKey) => createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(publicKey, 'base64url')]), format: 'der', type: 'spki' }).export({ format: 'pem', type: 'spki' }).toString();

/** DSSE v1 PAE: "DSSEv1" SP len(type) SP type SP len(body) SP body (lengths in bytes). */
export const pae = (type, body) => Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type, 'utf8')} ${type} ${body.length} `, 'utf8'), body]);

/** DSSE allows standard or URL-safe base64. */
const b64 = (s) => (typeof s === 'string' && /^[A-Za-z0-9+/_-]*={0,2}$/.test(s) ? Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64') : null);

/** { ok: true, statement } or { ok: false, reason }. */
export function verifyEnvelope(env, publicKey, expect = {}) {
  const kid = kidOfPublicKey(publicKey);
  if (!kid) return { ok: false, reason: 'public_key' };
  if (!env || typeof env.payloadType !== 'string' || typeof env.payload !== 'string' || !Array.isArray(env.signatures) || env.signatures.length === 0) return { ok: false, reason: 'format' };
  const body = b64(env.payload);
  if (!body) return { ok: false, reason: 'format' };
  const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(publicKey, 'base64url')]), format: 'der', type: 'spki' });
  const message = pae(env.payloadType, body);
  const signed = env.signatures.some((s) => {
    const sig = b64(s?.sig);
    // The keyid is a hint: one naming another key is not this key's signature.
    if (!sig || sig.length !== 64 || (s.keyid && s.keyid !== kid)) return false;
    try {
      return verify(null, message, key, sig);
    } catch {
      return false;
    }
  });
  if (!signed) return { ok: false, reason: 'signature' };
  if (env.payloadType !== PAYLOAD_TYPE) return { ok: false, reason: 'payload_type' };
  let s;
  try {
    s = JSON.parse(body.toString('utf8'));
  } catch {
    return { ok: false, reason: 'statement' };
  }
  if (s?._type !== STATEMENT_V1 || s.predicateType !== VSA_V1 || !Array.isArray(s.subject) || typeof s.subject[0]?.digest?.gitCommit !== 'string') return { ok: false, reason: 'statement' };
  const p = s.predicate ?? {};
  if (p.verificationResult !== 'PASSED') return { ok: false, reason: 'not_passed' };
  const a = p.policy?.annotations ?? {};
  const digest = createHash('sha256').update(canonicalJson({ issueKey: a.issueKey, requirements: (a.requirements ?? []).map((r) => ({ id: r.id, status: r.status })) }), 'utf8').digest('hex');
  if (p.policy?.digest?.sha256 !== digest) return { ok: false, reason: 'policy_digest' };
  if (expect.repo && s.subject[0].name !== expect.repo) return { ok: false, reason: 'repo' };
  if (expect.commit && s.subject[0].digest.gitCommit !== expect.commit.toLowerCase()) return { ok: false, reason: 'commit' };
  return { ok: true, statement: s };
}

/** The envelopes in a .intoto.jsonl file (one per line) or a single JSON envelope. */
export function envelopesIn(text) {
  try {
    const one = JSON.parse(text);
    if (one && !Array.isArray(one)) return [one];
  } catch {
    // not one JSON document: JSON Lines
  }
  return text.split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const publicKey = opt('--public-key');
  const valued = new Set(['--public-key', '--repo', '--commit']);
  const file = args.find((a, i) => !a.startsWith('--') && !valued.has(args[i - 1]));
  if (!kidOfPublicKey(publicKey) || (!file && !args.includes('--print-pem'))) {
    console.error('usage: node scripts/verify-vsa.mjs <file.intoto.jsonl> --public-key <base64url Ed25519 public key> [--repo owner/name] [--commit <sha>]');
    console.error('       node scripts/verify-vsa.mjs --public-key <base64url Ed25519 public key> --print-pem');
    process.exit(2);
  }
  if (args.includes('--print-pem')) {
    process.stdout.write(pemOf(publicKey));
    if (!file) process.exit(0);
  }
  let failed = 0;
  for (const env of envelopesIn(readFileSync(file, 'utf8'))) {
    const r = verifyEnvelope(env, publicKey, { repo: opt('--repo'), commit: opt('--commit') });
    if (!r.ok) {
      console.error(`FAILED: ${r.reason}`);
      failed++;
      continue;
    }
    const s = r.statement;
    const a = s.predicate.policy.annotations ?? {};
    console.log(`OK: ${s.subject[0].name} at ${s.subject[0].digest.gitCommit}: ${s.predicate.verificationResult} (${s.predicate.verifiedLevels.join(', ')}) for ${a.issueKey}.`);
    console.log(`Verified ${s.predicate.timeVerified} by ${s.predicate.verifier.id}; policy ${s.predicate.policy.uri}.`);
    if (a.override) console.log(`Issued under ${a.override === 'break_glass' ? 'a break-glass override' : 'warn-only'}.`);
    if (a.expiresAt) console.log(`The matching merge attestation ${Date.parse(a.expiresAt) <= Date.now() ? 'expired' : 'expires'} ${a.expiresAt}.`);
    console.log(`Signed by key id ${kidOfPublicKey(publicKey)}.`);
  }
  process.exit(failed ? 1 : 0);
}
