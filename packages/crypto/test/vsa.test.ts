import { describe, expect, it } from 'vitest';
import type { AttestationPayload } from '@threatline/shared';
import {
  decodeAttestation,
  decodeVsa,
  dssePae,
  encodeAttestation,
  encodeVsa,
  fromB64,
  fromUtf8,
  generateKeyPair,
  signDsse,
  toB64,
  utf8,
  verifyB64,
  verifyDsse,
  vsaPolicyDigest,
  type DsseEnvelope,
  type KeyPair,
} from '../src/index.js';

const key = generateKeyPair();
const now = 1_800_000_000;
const payload: AttestationPayload = {
  v: 1,
  kid: key.kid,
  issueKey: 'PROJ-142',
  repo: 'acme/shop',
  commitSha: 'b'.repeat(40),
  verdict: 'pass',
  requirements: [
    { id: 'req_1', status: 'Verified' },
    { id: 'req_2', status: 'AcceptedRisk' },
  ],
  iat: now,
  exp: now + 86400,
  nonce: 'abcd1234',
};
const keys = { [key.kid]: key.publicKey };
const ctx = { verifierId: 'https://github.com/pranavsaji/threatline/jira?site=acme.atlassian.net', policyUri: 'https://acme.atlassian.net/browse/PROJ-142' };
const statementOf = (env: DsseEnvelope) => JSON.parse(fromUtf8(fromB64(env.payload)!)) as Record<string, unknown>;

describe('DSSE (in-toto envelope)', () => {
  it('PAE known answer: the DSSE spec example, byte for byte', () => {
    const pae = dssePae('http://example.com/HelloWorld', utf8('hello world'));
    expect(fromUtf8(pae)).toBe('DSSEv1 29 http://example.com/HelloWorld 11 hello world');
    // Lengths count bytes, not characters.
    expect(fromUtf8(dssePae('t', utf8('é')))).toBe('DSSEv1 1 t 2 é');
    expect(fromUtf8(dssePae('', new Uint8Array()))).toBe('DSSEv1 0  0 ');
  });

  it('Ed25519 known answer: signs the PAE, and matches a signature made independently with Node crypto', () => {
    // Seed 0x07 * 32; expected values computed with node:crypto (sign(null, pae, key)), not with this package.
    const fixed: KeyPair = { kid: 'fe812c12f3ab4ce6', privateKey: 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc', publicKey: '6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw' };
    const env = signDsse('http://example.com/HelloWorld', utf8('hello world'), fixed);
    expect(env).toEqual({
      payloadType: 'http://example.com/HelloWorld',
      payload: 'aGVsbG8gd29ybGQ=',
      signatures: [{ keyid: 'fe812c12f3ab4ce6', sig: 'x8C42/OkU4z37LDC5pamTcQZTQfPyTXZ3TA7/ZdCmyoiJJmF0LSYTZNSyG/fVxKWqjpw4Jevlqk8rCoETixLDA==' }],
    });
    expect(verifyDsse(env, { [fixed.kid]: fixed.publicKey })).toMatchObject({ ok: true, value: { keyid: fixed.kid } });
  });

  it('accepts URL-safe base64 and a missing keyid (DSSE allows both); refuses an unknown keyid as a bad signature', () => {
    const env = signDsse('x/y', utf8('{"a":1}'), key);
    const sig = env.signatures[0]!.sig;
    const urlSafe = { ...env, payload: env.payload.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), signatures: [{ keyid: key.kid, sig: sig.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') }] };
    expect(verifyDsse(urlSafe, keys).ok).toBe(true);
    expect(verifyDsse({ ...env, signatures: [{ sig }] }, keys).ok).toBe(true);
    expect(verifyDsse({ ...env, signatures: [{ keyid: 'someone-else', sig }] }, keys)).toMatchObject({ ok: false, error: { code: 'bad_signature' } });
    expect(verifyDsse(env, {})).toMatchObject({ ok: false, error: { code: 'unknown_key' } });
    expect(verifyDsse(env, { [key.kid]: generateKeyPair().publicKey })).toMatchObject({ ok: false, error: { code: 'bad_signature' } });
  });

  it('refuses malformed envelopes', () => {
    const env = signDsse('x/y', utf8('{}'), key);
    for (const bad of [null, 'text', {}, { ...env, signatures: [] }, { ...env, payload: '***' }, { ...env, signatures: [{ keyid: 1, sig: 'AA==' }] }, { ...env, signatures: Array(9).fill(env.signatures[0]) }])
      expect(verifyDsse(bad, keys)).toMatchObject({ ok: false, error: { code: 'malformed' } });
  });
});

describe('SLSA VSA export of the merge attestation', () => {
  it('round trip: the envelope verifies with the token’s key and carries the same facts as the token', () => {
    const env = encodeVsa(payload, key, ctx);
    expect(env.payloadType).toBe('application/vnd.in-toto+json');
    expect(env.signatures).toEqual([{ keyid: key.kid, sig: expect.any(String) }]);
    const r = decodeVsa(env, keys);
    if (!r.ok) throw new Error(r.error.message);
    expect(r.value.keyid).toBe(key.kid);
    expect(r.value.statement).toEqual({
      _type: 'https://in-toto.io/Statement/v1',
      subject: [{ name: 'acme/shop', digest: { gitCommit: 'b'.repeat(40) } }],
      predicateType: 'https://slsa.dev/verification_summary/v1',
      predicate: {
        verifier: { id: ctx.verifierId },
        timeVerified: '2027-01-15T08:00:00.000Z',
        resourceUri: `git:acme/shop@${'b'.repeat(40)}`,
        policy: {
          uri: ctx.policyUri,
          digest: { sha256: vsaPolicyDigest('PROJ-142', payload.requirements) },
          annotations: { issueKey: 'PROJ-142', requirements: payload.requirements, expiresAt: '2027-01-16T08:00:00.000Z', attestationNonce: 'abcd1234' },
        },
        verificationResult: 'PASSED',
        verifiedLevels: ['THREATLINE_SECURITY_REVIEW_PASSED'],
      },
    });
    // The token for the same payload is unaffected and still decodes.
    expect(decodeAttestation(encodeAttestation(payload, key), keys, now + 10)).toEqual({ ok: true, value: payload });
  });

  it('never claims a SLSA level; a lenient verdict says so in verifiedLevels and the annotations', () => {
    expect(JSON.stringify(statementOf(encodeVsa(payload, key, ctx)))).not.toMatch(/SLSA_/);
    for (const [override, level] of [['warn_only', 'THREATLINE_SECURITY_REVIEW_WARN_ONLY'], ['break_glass', 'THREATLINE_SECURITY_REVIEW_BREAK_GLASS']] as const) {
      const r = decodeVsa(encodeVsa({ ...payload, override, partial: true }, key, ctx), keys);
      expect(r.ok && r.value.statement.predicate.verifiedLevels).toEqual([level]);
      expect(r.ok && r.value.statement.predicate.policy.annotations).toMatchObject({ override, partial: true });
    }
  });

  it('the policy digest pins the exact requirement states', () => {
    const d = vsaPolicyDigest('PROJ-142', payload.requirements);
    expect(d).toMatch(/^[0-9a-f]{64}$/);
    expect(vsaPolicyDigest('PROJ-142', [{ id: 'req_1', status: 'Verified' }, { id: 'req_2', status: 'Open' }])).not.toBe(d);
    expect(vsaPolicyDigest('PROJ-143', payload.requirements)).not.toBe(d);
  });

  it('tamper: any changed payload or signature byte fails', () => {
    const env = encodeVsa(payload, key, ctx);
    const body = fromB64(env.payload)!;
    for (let i = 0; i < body.length; i += 7) {
      const b = body.slice();
      b[i] = b[i]! ^ 1;
      expect(decodeVsa({ ...env, payload: toB64(b) }, keys).ok).toBe(false);
    }
    const sig = fromB64(env.signatures[0]!.sig)!;
    sig[5] = sig[5]! ^ 1;
    expect(decodeVsa({ ...env, signatures: [{ keyid: key.kid, sig: toB64(sig) }] }, keys)).toMatchObject({ ok: false, error: { code: 'bad_signature' } });
    // The payload type is signed too.
    expect(decodeVsa({ ...env, payloadType: 'application/json' }, keys)).toMatchObject({ ok: false, error: { code: 'bad_signature' } });
  });

  it('a validly signed envelope that is not a VSA is refused', () => {
    expect(decodeVsa(signDsse('application/json', utf8('{}'), key), keys)).toMatchObject({ ok: false, error: { code: 'payload_type' } });
    expect(decodeVsa(signDsse('application/vnd.in-toto+json', utf8('{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1"}'), key), keys)).toMatchObject({ ok: false, error: { code: 'statement' } });
    expect(decodeVsa(signDsse('application/vnd.in-toto+json', utf8('not json'), key), keys)).toMatchObject({ ok: false, error: { code: 'statement' } });
  });

  it('domain separation: the DSSE signature does not verify as a signature over the statement bytes (so it cannot become a token)', () => {
    const env = encodeVsa(payload, key, ctx);
    const sig = fromB64(env.signatures[0]!.sig)!;
    const b64url = (b: Uint8Array) => toB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    expect(verifyB64(b64url(sig), fromB64(env.payload)!, key.publicKey)).toBe(false);
  });

  it('refuses a key that is not the payload’s, a payload the token schema refuses, and URIs that are not absolute', () => {
    expect(() => encodeVsa(payload, generateKeyPair(), ctx)).toThrow(/kid/);
    expect(() => encodeVsa({ ...payload, commitSha: 'XYZ' }, key, ctx)).toThrow();
    expect(() => encodeVsa(payload, key, { ...ctx, policyUri: '/browse/PROJ-142' })).toThrow(/absolute URI/);
    expect(() => encodeVsa(payload, key, { ...ctx, verifierId: '' })).toThrow(/absolute URI/);
  });
});

describe('standard base64', () => {
  it('round trips and refuses base64url, missing padding and non-canonical spellings', () => {
    for (const n of [0, 1, 2, 3, 4, 31, 64]) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + 250) & 0xff);
      expect(fromB64(toB64(b))).toEqual(b);
    }
    expect(fromB64('-_8=')).toBeNull();
    expect(fromB64('aGk')).toBeNull();
    expect(fromB64('aGl=')).toBeNull();
    expect(fromB64('aGk=')).toEqual(utf8('hi'));
  });
});
