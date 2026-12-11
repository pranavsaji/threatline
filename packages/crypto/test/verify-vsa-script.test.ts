import { describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { AttestationPayload } from '@threatline/shared';
import { decodeVsa, encodeVsa, fromB64, generateKeyPair, toB64, type DsseEnvelope } from '../src/index.js';

const SCRIPT = resolve(__dirname, '../../../scripts/verify-vsa.mjs');
type Script = { verifyEnvelope: (e: unknown, publicKey: string, expect?: { repo?: string; commit?: string }) => { ok: boolean; reason?: string }; pemOf: (k: string) => string };

const key = generateKeyPair();
const sha = 'c'.repeat(40);
const payload: AttestationPayload = { v: 1, kid: key.kid, issueKey: 'PAY-7', repo: 'acme/payments', commitSha: sha, verdict: 'pass', requirements: [{ id: 'req_1', status: 'Verified' }], iat: 1_800_000_000, exp: 1_800_086_400, nonce: 'n0nce123' };
const ctx = { verifierId: 'https://github.com/pranavsaji/threatline/jira?site=acme.atlassian.net', policyUri: 'https://acme.atlassian.net/browse/PAY-7' };

describe('scripts/verify-vsa.mjs (no Threatline code, Node built-ins only)', () => {
  it('agrees with decodeVsa on a valid envelope and on tampering', async () => {
    const { verifyEnvelope } = (await import(SCRIPT)) as Script;
    const env = encodeVsa(payload, key, ctx);
    expect(verifyEnvelope(env, key.publicKey, { repo: 'acme/payments', commit: sha.toUpperCase() })).toMatchObject({ ok: true });
    expect(verifyEnvelope(env, key.publicKey, { repo: 'acme/other' })).toEqual({ ok: false, reason: 'repo' });
    expect(verifyEnvelope(env, key.publicKey, { commit: 'd'.repeat(40) })).toEqual({ ok: false, reason: 'commit' });
    expect(verifyEnvelope(env, generateKeyPair().publicKey)).toEqual({ ok: false, reason: 'signature' });
    const body = fromB64(env.payload)!;
    body[40] = body[40]! ^ 1;
    const tampered: DsseEnvelope = { ...env, payload: toB64(body) };
    expect(verifyEnvelope(tampered, key.publicKey)).toEqual({ ok: false, reason: 'signature' });
    expect(decodeVsa(tampered, { [key.kid]: key.publicKey }).ok).toBe(false);
  });

  it('the command line verifies a downloaded .intoto.jsonl, fails a tampered one, and prints the key as PEM', () => {
    const dir = mkdtempSync(join(tmpdir(), 'threatline-vsa-'));
    const good = join(dir, 'good.intoto.jsonl');
    writeFileSync(good, `${JSON.stringify(encodeVsa(payload, key, ctx))}\n`);
    const out = execFileSync(process.execPath, [SCRIPT, good, '--public-key', key.publicKey, '--repo', 'acme/payments', '--commit', sha], { encoding: 'utf8' });
    expect(out).toMatch(/^OK: acme\/payments at c{40}: PASSED \(THREATLINE_SECURITY_REVIEW_PASSED\) for PAY-7\./);
    const env = encodeVsa(payload, key, ctx);
    const bad = join(dir, 'bad.intoto.jsonl');
    writeFileSync(bad, `${JSON.stringify({ ...env, payloadType: 'application/json' })}\n`);
    const r = spawnSync(process.execPath, [SCRIPT, bad, '--public-key', key.publicKey], { encoding: 'utf8' });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/FAILED: signature/);
    const pem = execFileSync(process.execPath, [SCRIPT, '--public-key', key.publicKey, '--print-pem'], { encoding: 'utf8' });
    expect(pem).toMatch(/^-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA/);
    expect(spawnSync(process.execPath, [SCRIPT, good], { encoding: 'utf8' }).status).toBe(2);
  });
});
