import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  decodeAttestation,
  encodeAttestation,
  generateKeyPair,
  MAX_ATTESTATION_LIFETIME_SEC,
  type KeyPair,
} from '@threatline/crypto';
import { namedIssueKeys, type AttestationPayload } from '@threatline/shared';
import { DEFAULT_REPO_SETTINGS, evaluateMergeCheck, TRUNCATED_PATH, type RepoSettings } from '../../src/merge-gate.js';
import type { DiffFile } from '../../src/diffscore.js';
import { runs } from './arbitraries.js';

/**
 * The merge gate (docs/GITHUB.md, Bitbucket merge check): a pull request that touches security-sensitive files passes
 * only with a valid attestation (a signature from a trusted, unretired key over an unexpired payload) for its exact
 * head commit, its repository, and every work item it names. Ground truth comes from how each token was made, never
 * from decoding it.
 */

const RUNS = runs(300);
const NOW_SEC = Math.floor(Date.parse('2026-12-10T12:00:00Z') / 1000);
const SKEW = 300;
const [K1, K2, K3] = [generateKeyPair(), generateKeyPair(), generateKeyPair()] as [KeyPair, KeyPair, KeyPair];
const HEAD = 'a1'.repeat(20);
const OTHER = 'b2'.repeat(20);
const REPO = 'acme/payments';
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

interface Made {
  token: string;
  key: 'k1' | 'k2' | 'k3';
  issueKey: string;
  repo: string;
  commit: string;
  iat: number;
  exp: number;
  tampered: boolean;
  /** How many requirements the attested review had (0: it raised none). */
  reqs: number;
}

/** How a token was made decides whether it is valid at NOW_SEC for a repository whose key k2 may be retired. */
const validAt = (m: Made, k2Retired: boolean): boolean =>
  !m.tampered &&
  (m.key === 'k1' || (m.key === 'k2' && !k2Retired)) &&
  NOW_SEC < m.exp &&
  m.iat <= NOW_SEC + SKEW &&
  m.exp - m.iat <= MAX_ATTESTATION_LIFETIME_SEC + SKEW;

function tamper(token: string, at: number, ch: string): string {
  const head = 'threatline-att.v1.'.length;
  const i = head + (at % (token.length - head));
  const c = token[i] === ch ? (ch === 'A' ? 'B' : 'A') : ch;
  return token.slice(0, i) + c + token.slice(i + 1);
}

const issueKey = fc.constantFrom('PAY-1', 'PAY-2', 'OPS-7');
/** Half the tokens are made to be valid for this pull request (so passes are common); the rest vary every field. */
const tokenArb: fc.Arbitrary<Made> = fc
  .oneof(
    {
      weight: 3,
      arbitrary: fc.record({
        key: fc.constant<Made['key']>('k1'),
        issueKey: fc.constantFrom('PAY-1', 'PAY-1', 'PAY-1', 'PAY-2', 'OPS-7'),
        repo: fc.constantFrom(REPO, 'ACME/Payments'),
        commit: fc.constant(HEAD),
        iatAgo: fc.constantFrom(60, 3600),
        life: fc.constantFrom(3600, 86_400),
        tamper: fc.constant(undefined),
        reqs: fc.constantFrom(1, 1, 1, 0),
      }),
    },
    {
      weight: 2,
      arbitrary: fc.record({
        key: fc.constantFrom<Made['key']>('k1', 'k2', 'k2', 'k3'),
        issueKey,
        repo: fc.constantFrom(REPO, 'ACME/Payments', 'acme/web'),
        commit: fc.constantFrom(HEAD, HEAD, OTHER),
        iatAgo: fc.constantFrom(60, 3600, -200, -1000, 8 * 86_400),
        life: fc.constantFrom(3600, 86_400, MAX_ATTESTATION_LIFETIME_SEC, MAX_ATTESTATION_LIFETIME_SEC + SKEW + 1),
        tamper: fc.option(fc.tuple(fc.nat(), fc.constantFrom(...B64)), { nil: undefined, freq: 2 }),
        reqs: fc.constantFrom(0, 1),
      }),
    },
  )
  .map((o) => {
    const key = { k1: K1, k2: K2, k3: K3 }[o.key];
    const iat = NOW_SEC - o.iatAgo;
    const payload: AttestationPayload = {
      v: 1,
      kid: key.kid,
      issueKey: o.issueKey,
      repo: o.repo,
      commitSha: o.commit,
      verdict: 'pass',
      requirements: o.reqs > 0 ? [{ id: 'r', status: 'Verified' }] : [],
      iat,
      exp: iat + o.life,
      nonce: 'n0nce',
    };
    const clean = encodeAttestation(payload, key);
    const token = o.tamper ? tamper(clean, o.tamper[0], o.tamper[1]) : clean;
    return {
      token,
      key: o.key,
      issueKey: o.issueKey,
      repo: o.repo,
      commit: o.commit,
      iat,
      exp: iat + o.life,
      tampered: token !== clean,
      reqs: o.reqs,
    };
  });

const sensitiveFiles: fc.Arbitrary<DiffFile[]> = fc
  .subarray<DiffFile>(
    [
      { path: 'src/payments/refund.ts', status: 'modified', linesAdded: 3 },
      { path: '.github/workflows/ci.yml', status: 'modified', linesAdded: 1 },
      { path: TRUNCATED_PATH, status: 'modified', linesAdded: 0 },
    ],
    { minLength: 1 },
  )
  .chain((s) =>
    fc.subarray<DiffFile>([{ path: 'docs/readme.md', status: 'modified', linesAdded: 2 }]).map((o) => [...o, ...s]),
  );

const prCase: fc.Arbitrary<PrCase> = fc.record({
  tokens: fc.array(tokenArb, { minLength: 1, maxLength: 4 }),
  noise: fc.constantFrom('', 'threatline-att.v1.garbage.sig', 'redline-att.v1.eyJ9.AA', 'see threatline-att.v1.\\_x.y'),
  title: fc.constantFrom(
    'PAY-1 refunds',
    'PAY-1 refunds',
    'PAY-1 and PAY-2',
    'fix: refunds',
    'OPS-7',
    'pay-1 lowercase only',
  ),
  branch: fc.constantFrom('', '', 'feature/PAY-1', 'PAY-2-hotfix', 'main'),
  head: fc.constantFrom(HEAD, HEAD, HEAD, HEAD.toUpperCase(), OTHER, HEAD.slice(0, 12)),
  files: sensitiveFiles,
  k2Retired: fc.boolean(),
  mode: fc.constantFrom<RepoSettings['mode']>('block', 'block', 'warn'),
  warnUntil: fc.option(fc.constantFrom('2026-12-01T00:00:00Z', '2026-12-20T00:00:00Z'), { nil: undefined }),
});

const settingsFor = (c: {
  k2Retired: boolean;
  mode: RepoSettings['mode'];
  warnUntil?: string | undefined;
}): RepoSettings => ({
  ...DEFAULT_REPO_SETTINGS,
  publicKeys: { [K1.kid]: K1.publicKey, [K2.kid]: K2.publicKey },
  ...(c.k2Retired ? { keyRetireAt: { [K2.kid]: '2026-12-09T00:00:00.000Z' } } : {}),
  mode: c.mode,
  ...(c.warnUntil ? { warnUntil: c.warnUntil } : {}),
});

type PrCase = {
  tokens: Made[];
  noise: string;
  title: string;
  branch: string;
  head: string;
  files: DiffFile[];
  k2Retired: boolean;
  mode: RepoSettings['mode'];
  warnUntil?: string | undefined;
};
async function check(c: PrCase) {
  return evaluateMergeCheck({
    pr: {
      description: `Change.\n${c.tokens.map((t) => t.token).join('\n')}\n${c.noise}`,
      headSha: c.head,
      repoFullName: REPO,
      destSha: OTHER,
      title: c.title,
      branch: c.branch,
    },
    files: c.files,
    repoPolicyYaml: null,
    settings: settingsFor(c),
    nowSec: NOW_SEC,
  });
}

// Every case signs and verifies Ed25519 tokens: slow on a loaded machine, so these get a time limit of their own
// (the number of generated cases stays the same).
describe('merge gate properties', { timeout: 120_000 }, () => {
  it('a sensitive change passes as attested only with a valid token for its head commit, its repository and every work item it names', async () => {
    await fc.assert(
      fc.asyncProperty(prCase, async (c) => {
        const r = await check({ ...c, mode: 'block' });
        expect(r.outcome).not.toBe('pass_not_sensitive');
        if (r.outcome !== 'pass_attested') {
          expect(r.success).toBe(false);
          return;
        }
        expect(r.success).toBe(true);
        const named = namedIssueKeys(c.title, c.branch);
        expect(named.length).toBeGreaterThan(0);
        const head = c.head.toLowerCase();
        expect(head).toMatch(/^[0-9a-f]{40}$/);
        for (const key of named) {
          const backing = c.tokens.filter(
            (t) =>
              validAt(t, c.k2Retired) &&
              t.issueKey === key &&
              t.commit === head &&
              t.repo.toLowerCase() === REPO.toLowerCase(),
          );
          expect(backing.length, `no valid token backs ${key}`).toBeGreaterThan(0);
        }
        // ...and at least one of them comes from a review that raised a requirement (no attestation borrowing).
        const raised = c.tokens.some((t) => validAt(t, c.k2Retired) && named.includes(t.issueKey) && t.commit === head && t.repo.toLowerCase() === REPO.toLowerCase() && t.reqs > 0);
        expect(raised, 'every backing review raised no requirement').toBe(true);
      }),
      // About one case in seven passes as attested (measured): 500 runs check a pass some seventy times.
      runs(500),
    );
  });

  it('a pull request whose valid tokens all name its head and its work items passes, whatever invalid tokens sit beside them', async () => {
    await fc.assert(
      fc.asyncProperty(prCase, async (c0) => {
        const named = namedIssueKeys(c0.title, c0.branch);
        if (named.length === 0) return;
        const make = (issueKey: string, iatAgo: number): Made => {
          const payload: AttestationPayload = {
            v: 1,
            kid: K1.kid,
            issueKey,
            repo: REPO,
            commitSha: HEAD,
            verdict: 'pass',
            requirements: [{ id: 'r', status: 'Verified' }],
            iat: NOW_SEC - iatAgo,
            exp: NOW_SEC - iatAgo + 3600,
            nonce: 'n0nce',
          };
          return {
            token: encodeAttestation(payload, K1),
            key: 'k1',
            issueKey,
            repo: REPO,
            commit: HEAD,
            iat: payload.iat,
            exp: payload.exp,
            tampered: false,
            reqs: 1,
          };
        };
        // Every other token for this repository is invalid (whatever its claimed time), so it must not hide these.
        const invalid = c0.tokens.filter(
          (t) => t.repo.toLowerCase() !== REPO.toLowerCase() || !validAt(t, c0.k2Retired),
        );
        const tokens = [...invalid, ...named.map((k, n) => make(k, 60 + n))];
        const r = await check({ ...c0, head: HEAD, tokens, mode: 'block' });
        expect(r.outcome).toBe('pass_attested');
      }),
      RUNS,
    );
  });

  it('only warn mode before its end lets a failing check through, and says so', async () => {
    await fc.assert(
      fc.asyncProperty(prCase, async (c) => {
        const r = await check(c);
        if (!r.success) return;
        if (r.outcome === 'warn') {
          expect(c.mode).toBe('warn');
          expect(Date.parse(c.warnUntil!) / 1000).toBeGreaterThan(NOW_SEC);
          expect(r.message.startsWith('Warning: ')).toBe(true);
        } else expect(r.outcome).toBe('pass_attested');
      }),
      RUNS,
    );
  });

  it('a change that touches nothing sensitive passes whatever its description says', async () => {
    await fc.assert(
      fc.asyncProperty(prCase, async (c) => {
        const r = await check({ ...c, files: [{ path: 'docs/readme.md', status: 'modified', linesAdded: 2 }] });
        expect(r.outcome).toBe('pass_not_sensitive');
      }),
      runs(100),
    );
  });
});

describe('attestation token properties (packages/crypto)', { timeout: 120_000 }, () => {
  const payloadArb = fc.record({
    issueKey: fc.stringMatching(/^[A-Z][A-Z0-9_]{1,6}-[1-9]\d{0,4}$/),
    repo: fc.stringMatching(/^[a-z][a-z0-9-]{0,10}\/[a-z][a-z0-9-]{0,10}$/),
    commitSha: fc.stringMatching(/^[0-9a-f]{40}$/),
    iat: fc.integer({ min: NOW_SEC - 10 * 86_400, max: NOW_SEC + 86_400 }),
    life: fc.integer({ min: 1, max: MAX_ATTESTATION_LIFETIME_SEC }),
    requirements: fc.array(
      fc.record({
        id: fc.stringMatching(/^req_[0-9a-f]{4}$/),
        status: fc.constantFrom<AttestationPayload['requirements'][number]['status']>(
          'Open',
          'Verified',
          'NotApplicable',
          'AcceptedRisk',
          'InProgress',
        ),
      }),
      { maxLength: 3 },
    ),
    override: fc.option(fc.constantFrom<'warn_only' | 'break_glass'>('warn_only', 'break_glass'), { nil: undefined }),
  });
  type Gen = typeof payloadArb extends fc.Arbitrary<infer T> ? T : never;
  const toPayload = (o: Gen, key: KeyPair): AttestationPayload => ({
    v: 1,
    kid: key.kid,
    issueKey: o.issueKey,
    repo: o.repo,
    commitSha: o.commitSha,
    verdict: 'pass',
    requirements: o.requirements,
    iat: o.iat,
    exp: o.iat + o.life,
    nonce: 'n0nce',
    ...(o.override ? { override: o.override } : {}),
  });
  const trusted = { [K1.kid]: K1.publicKey, [K2.kid]: K2.publicKey };

  it('round-trips: a token signed by a trusted key decodes to exactly its payload while valid', () => {
    fc.assert(
      fc.property(payloadArb, fc.integer({ min: 0, max: MAX_ATTESTATION_LIFETIME_SEC }), (o, t) => {
        const p = toPayload(o, K1);
        const now = Math.min(p.exp - 1, Math.max(p.iat - SKEW, p.iat + t));
        const r = decodeAttestation(encodeAttestation(p, K1), trusted, now);
        expect(r.ok && r.value).toEqual(p);
      }),
      RUNS,
    );
  });

  it('never verifies once expired, before its issue time (beyond skew), signed by an untrusted key, or with any character changed', () => {
    fc.assert(
      fc.property(
        payloadArb,
        fc.nat(),
        fc.constantFrom(...B64, '.'),
        fc.integer({ min: 0, max: 10 * 86_400 }),
        (o, at, ch, late) => {
          const p = toPayload(o, K1);
          const token = encodeAttestation(p, K1);
          const at0 = p.iat;
          expect(decodeAttestation(token, trusted, p.exp + late).ok).toBe(false);
          expect(decodeAttestation(token, trusted, at0 - SKEW - 1 - late).ok).toBe(false);
          expect(decodeAttestation(encodeAttestation(toPayload(o, K3), K3), trusted, at0).ok).toBe(false);
          expect(decodeAttestation(token, {}, at0).ok).toBe(false);
          const bad = tamper(token, at, ch);
          expect(bad).not.toBe(token);
          expect(decodeAttestation(bad, trusted, at0).ok).toBe(false);
          // Moving the payload under another trusted key's id never verifies either.
          const [, , body, sig] = token.split('.');
          const swapped = JSON.parse(Buffer.from(body!, 'base64url').toString()) as AttestationPayload;
          const forged = `threatline-att.v1.${Buffer.from(JSON.stringify({ ...swapped, kid: K2.kid })).toString('base64url')}.${sig}`;
          expect(decodeAttestation(forged, trusted, at0).ok).toBe(false);
        },
      ),
      RUNS,
    );
  });

  it('refuses a token valid for longer than Threatline ever issues, however it was signed', () => {
    fc.assert(
      fc.property(payloadArb, fc.integer({ min: SKEW + 1, max: 30 * 86_400 }), (o, extra) => {
        const p = { ...toPayload(o, K1), exp: o.iat + MAX_ATTESTATION_LIFETIME_SEC + extra };
        const r = decodeAttestation(encodeAttestation(p, K1), trusted, o.iat);
        expect(r.ok).toBe(false);
        if (!r.ok) expect(r.error.code).toBe('lifetime');
      }),
      RUNS,
    );
  });
});
