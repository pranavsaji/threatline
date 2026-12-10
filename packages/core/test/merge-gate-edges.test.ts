import { describe, expect, it } from 'vitest';
import { encodeAttestation, generateKeyPair, toB64url, utf8, type KeyPair } from '@threatline/crypto';
import type { AttestationPayload } from '@threatline/shared';
import {

  allAddedText,
  commitMatches,
  DIFF_UNREAD_PATH,
  evaluateMergeCheck,
  MAX_DIFF_TEXT,
  parseTrustedKeys,
  TRUNCATED_PATH,
  withAddedText,
  type DiffFile,
  type RepoSettings,
} from '../src/index.js';

/** A fake AWS key id, assembled at runtime so no key-shaped literal sits in the source (secret scanners). */
const FAKE_KEY_ID = ['AKIA', 'ABCDEFGHIJKLMNOP'].join('');

/** The merge gate's edges that mutation testing found unasserted (docs/TESTING.md); the Bitbucket suite covers the rest. */

const HEAD = 'b'.repeat(40);
const NOW = 1_763_208_000; // 2025-11-15T12:00:00Z
const REPO = 'acme/payments';
const key = generateKeyPair();
const settings = (o: Partial<RepoSettings> = {}, k: KeyPair = key): RepoSettings => ({ publicKeys: { [k.kid]: k.publicKey }, sensitivePaths: [], mode: 'block', diffScoreThreshold: 40, ...o });
const token = (o: Partial<AttestationPayload> = {}, k: KeyPair = key) =>
  encodeAttestation({ v: 1, kid: k.kid, issueKey: 'PAY-7', repo: REPO, commitSha: HEAD, verdict: 'pass', requirements: [{ id: 'r', status: 'Verified' }], iat: NOW - 60, exp: NOW + 3600, nonce: 'n0nce1', ...o }, k);
const AUTH: DiffFile[] = [{ path: 'src/auth/webhook.ts', status: 'modified', linesAdded: 4 }];
const run = (description: string, o: { files?: DiffFile[]; yaml?: string | null; s?: RepoSettings; head?: string; title?: string; branch?: string } = {}) =>
  evaluateMergeCheck({
    pr: { description, headSha: o.head ?? HEAD, repoFullName: REPO, destSha: 'd'.repeat(12), title: o.title ?? 'PAY-7 refunds', branch: o.branch ?? '' },
    files: o.files ?? AUTH,
    repoPolicyYaml: o.yaml ?? null,
    settings: o.s ?? settings(),
    nowSec: NOW,
  });

describe('diff text', () => {
  it('collects exactly the added lines, without their plus', () => {
    expect(allAddedText('+a\n b\n-c\n+\n++d')).toBe('a\n\n+d\n');
    expect(allAddedText('')).toBe('');
  });
  it('marks diff text it could not read, or that is over the limit, as unreadable', () => {
    const f: DiffFile[] = [{ path: 'x', status: 'modified', linesAdded: 1 }];
    expect(withAddedText(f, null)).toBe(f);
    expect(withAddedText(f, { ok: false })).toEqual([...f, { path: DIFF_UNREAD_PATH, status: 'modified', linesAdded: 0 }]);
    expect(withAddedText(f, { ok: true, value: 'x'.repeat(MAX_DIFF_TEXT + 1) }).at(-1)!.path).toBe(DIFF_UNREAD_PATH);
    expect(withAddedText(f, { ok: true, value: `+${'x'.repeat(MAX_DIFF_TEXT - 1)}` }).at(-1)).toEqual({ path: '(added lines)', status: 'modified', linesAdded: 0, addedText: `${'x'.repeat(MAX_DIFF_TEXT - 1)}\n` });
  });
});

describe('parseTrustedKeys', () => {
  it('reads keys with surrounding space and retire dates (a date, a zoneless time as UTC, a time with a zone)', () => {
    const k = generateKeyPair();
    expect(parseTrustedKeys([`  ${k.publicKey}  `])).toEqual({ ok: true, publicKeys: { [k.kid]: k.publicKey }, keyRetireAt: {} });
    const at = (u: string) => (parseTrustedKeys([`${k.publicKey} until=${u}`]) as { keyRetireAt: Record<string, string> }).keyRetireAt[k.kid];
    expect(at('2026-12-01')).toBe('2026-12-01T00:00:00.000Z');
    expect(at('2026-12-01T10:30')).toBe('2026-12-01T10:30:00.000Z');
    expect(at('2026-12-01T10:30:00+02:00')).toBe('2026-12-01T08:30:00.000Z');
  });
  it('says which line is wrong and why', () => {
    const k = generateKeyPair();
    expect(parseTrustedKeys([k.publicKey, 'not-a-key-at-all'])).toEqual({ ok: false, line: 2, reason: 'key', message: '"not-a-key-at…" is not a Threatline public key' });
    const until = { ok: false, line: 1, reason: 'until', message: 'after the key, only until=<ISO date> (for example until=2026-12-01) is allowed' };
    expect(parseTrustedKeys([`${k.publicKey} until=soon`])).toEqual(until);
    expect(parseTrustedKeys([`${k.publicKey} until=x2026-12-01`])).toEqual(until);
    expect(parseTrustedKeys([`${k.publicKey} until=2026-1-01`])).toEqual(until);
    expect(parseTrustedKeys([`${k.publicKey} until=2026-12-01 extra`])).toEqual(until);
    expect(parseTrustedKeys([`${k.publicKey} 2026-12-01`])).toEqual(until);
  });
});

describe('evaluateMergeCheck edges', () => {
  it('matches a commit only on the full hash, never one with anything before or after it', () => {
    expect(commitMatches(HEAD, HEAD.toUpperCase())).toBe(true);
    expect(commitMatches(`x${HEAD}`, `x${HEAD}`)).toBe(false);
    expect(commitMatches(`${HEAD}x`, `${HEAD}x`)).toBe(false);
  });

  it('an unreadable policy file makes every changed file sensitive; a readable one can only lower the threshold', async () => {
    const docs: DiffFile[] = [{ path: 'README.md', status: 'modified', linesAdded: 1 }];
    expect((await run('', { files: docs, yaml: 'sensitivePaths: [' })).message).toBe(
      'Threatline: this change touches security-sensitive files (README.md) and has no attestation. Ask your IDE agent for get-merge-attestation on PAY-7, or click Copy attestation in Jira.',
    );
    expect((await run('', { files: docs, yaml: 'sensitivePaths: []\n' })).outcome).toBe('pass_not_sensitive');
    // A dependency manifest scores 20 or so: under 40, over a threshold of 10, and a file cannot raise it to 90.
    const manifest: DiffFile[] = [{ path: 'package.json', status: 'modified', linesAdded: 1 }];
    expect((await run('', { files: manifest })).outcome).toBe('pass_not_sensitive');
    expect((await run('', { files: manifest, yaml: 'diffScoreThreshold: 10\n' })).message).toContain('(package.json)');
    expect((await run('', { files: manifest, s: settings({ diffScoreThreshold: 10 }), yaml: 'diffScoreThreshold: 90\n' })).outcome).toBe('fail_missing');
  });

  it('a truncated file list is sensitive and named; a high score with no sensitive path names the changed files', async () => {
    const r = await run('', { files: [{ path: 'docs/a.md', status: 'modified', linesAdded: 1 }, { path: TRUNCATED_PATH, status: 'modified', linesAdded: 0 }] });
    expect(r.message).toContain(`(${TRUNCATED_PATH})`);
    const secret: DiffFile[] = [{ path: 'docs/a.md', status: 'modified', linesAdded: 1, addedText: `aws_secret_access_key = "${FAKE_KEY_ID}"\n-----BEGIN RSA PRIVATE KEY-----` }, { path: 'lib/b.ts', status: 'modified', linesAdded: 1 }];
    const s = await run('', { files: secret, s: settings({ diffScoreThreshold: 1 }) });
    expect(s.message).toContain('(docs/a.md, lib/b.ts)');
    expect((await run('', { title: '' })).message).toContain('get-merge-attestation on the linked issue,');
  });

  it('tokens for other repositories: named when every one is readable, an invalid signature when one is not', async () => {
    const other = token({ repo: 'acme/web' });
    const third = token({ repo: 'acme/api' });
    expect((await run(`${other}\n${third}\n${token({ repo: 'acme/x' })}`)).message).toBe(
      'Threatline: the attestation in this pull request is for acme/web, acme/api, not acme/payments. Request one for this repository.',
    );
    const unreadable = `threatline-att.v1.${toB64url(utf8(JSON.stringify({ repo: 7, iat: NOW })))}.AAAA`;
    expect(await run(`${other}\n${unreadable}`)).toEqual({ success: false, outcome: 'fail_signature', message: 'Threatline: attestation signature invalid. Copy a fresh attestation from the Jira issue panel.' });
    const noIat = `threatline-att.v1.${toB64url(utf8(JSON.stringify({ repo: REPO })))}.AAAA`;
    expect((await run(noIat)).outcome).toBe('fail_signature');
    expect((await run('threatline-att.v1.e30.AAAA')).outcome).toBe('fail_signature');
  });

  it('with no key configured says where to paste it', async () => {
    expect((await run(token(), { s: settings({ publicKeys: {}, keyHint: 'Paste it in the action input.' }) })).message).toBe(
      'Threatline: no Threatline public key is configured for this repository. Paste it in the action input.',
    );
    expect((await run(token(), { s: settings({ publicKeys: {} }) })).message).toBe(
      'Threatline: no Threatline public key is configured for this repository. A repository admin must paste it in Repository settings → Threatline.',
    );
  });

  it('a key retired exactly now is retired, and its tokens say so even when it was the only key', async () => {
    const retired = settings({ keyRetireAt: { [key.kid]: new Date(NOW * 1000).toISOString() } });
    expect((await run(token(), { s: retired })).message).toBe(
      `Threatline: this attestation is signed with key ${key.kid}, which this repository retired at 2025-11-15 12:00 UTC. Request a new attestation (it is signed with Threatline's current key).`,
    );
    expect((await run(token(), { s: settings({ keyRetireAt: { [key.kid]: new Date((NOW + 1) * 1000).toISOString() } }) })).outcome).toBe('pass_attested');
    // A token from a key that was never trusted is just an invalid signature.
    const stranger = generateKeyPair();
    expect((await run(token({}, stranger), { s: { ...retired, publicKeys: { ...retired.publicKeys, x: generateKeyPair().publicKey } } })).message).toMatch(/^Threatline: attestation signature invalid/);
  });

  it('a head that is not a full hash is named (or "(none)"), and the other-issue message names both', async () => {
    expect((await run(token(), { head: '' })).message).toBe('Threatline: the PR head commit (none) is not a full 40-character hash, so the attestation cannot be matched to it. Re-run the check.');
    expect((await run(token(), { head: 'abcdef1234567890' })).message).toContain('head commit abcdef123456 is not');
    expect((await run(token({ issueKey: 'PAY-9' }), { title: 'PAY-7 and PAY-8' })).message).toBe('Threatline: the attestation is for PAY-9, but this pull request is for PAY-7, PAY-8. Request an attestation from PAY-7.');
  });

  it('a work item named twice needs only its own attestation; warn-only attestations say so', async () => {
    expect((await run(token(), { title: 'PAY-7 refunds', branch: 'PAY-7-fix' })).outcome).toBe('pass_attested');
    expect((await run(token({ override: 'warn_only' }))).message).toBe('Warning: attested under warn-only mode. Threatline: attested by PAY-7, 1 requirements verified.');
  });

  it('an attestation whose review raised no requirement cannot carry a sensitive change (attestation borrowing)', async () => {
    const none = await run(token({ requirements: [] }));
    expect(none).toMatchObject({ success: false, outcome: 'fail_no_requirements' });
    expect(none.message).toBe(
      'Threatline: this change touches security-sensitive files (src/auth/webhook.ts), but the review of PAY-7 raised no security requirements, so its attestation cannot vouch for this change. Describe the change in PAY-7 and re-run its review, name the work item this change belongs to, or ask a security champion for a break-glass override.',
    );
    // Any requirement counts, whatever its state: the review found something to decide.
    expect((await run(token({ requirements: [{ id: 'r', status: 'NotApplicable' }] }))).outcome).toBe('pass_attested');
    // A break-glass or warn-only attestation is the explicit escape hatch, and the pass says so.
    expect((await run(token({ requirements: [], override: 'break_glass' }))).message).toBe('Warning: attested under a break-glass override. Threatline: attested by PAY-7, 0 requirements verified.');
    // Two named items: one with requirements is enough; a token for another commit does not count.
    const both = `${token({ requirements: [] })}\n${token({ issueKey: 'PAY-8', nonce: 'n0nce2' })}`;
    expect((await run(both, { title: 'PAY-7 and PAY-8' })).outcome).toBe('pass_attested');
    const stale = `${token({ requirements: [] })}\n${token({ issueKey: 'PAY-8', nonce: 'n0nce2', commitSha: 'c'.repeat(40), iat: NOW - 120 })}`;
    expect((await run(stale, { title: 'PAY-7 and PAY-8' })).outcome).toBe('fail_other_issue');
    // A change that touches nothing sensitive never needs an attestation at all.
    expect((await run(token({ requirements: [] }), { files: [{ path: 'docs/readme.md', status: 'modified', linesAdded: 1 }] })).outcome).toBe('pass_not_sensitive');
  });

  it('warn mode ends at its instant, and without an end date it blocks', async () => {
    const at = (warnUntil?: string) => run('', { s: settings({ mode: 'warn', ...(warnUntil ? { warnUntil } : {}) }) });
    expect((await at(new Date(NOW * 1000).toISOString())).message).toMatch(/^Threatline: warn-only mode ended 2025-11-15 12:00 UTC, so this check blocks again\. Threatline: this change/);
    expect(await at(new Date((NOW + 60) * 1000).toISOString())).toMatchObject({ success: true, outcome: 'warn' });
    expect((await at()).message).toMatch(/^Threatline: warn-only mode has no end date, so this check blocks\. Threatline: this change/);
  });
});
