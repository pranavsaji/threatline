import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  agentPrompt,
  automationPrompt,
  coverageCheckPrompt,
  coveragePrompt,
  extractPrompt,
  fixCheckPrompt,
  gapPrompt,
  proposePrompt,
  PROPOSE_PROMPT_VERSION,
  surfacePrompt,
  verifyPrompt,
} from '@threatline/prompts';
import type { ContextFact } from '@threatline/shared';
import { judgeSystemPrompt, judgeUserPrompt } from './judge.js';
import { matchSystemPrompt, matchUserPrompt } from './match.js';
import { currentVersion, type Stage } from './versions.js';

/**
 * A prompt version means one prompt text. Replays are checked by version (versions.ts), so editing a prompt without
 * bumping its version would replay the old prompt's outputs as if they were the new one's. Each prompt is rendered
 * here with fixed inputs and hashed; the hash is stored per version. Changed a prompt? Bump its version constant,
 * re-record the stage, and add the new version's fingerprint below (the failure message prints it). Taken 2026-12-03:
 * each text was unchanged since the commit that set its version (git log -p packages/prompts/src), so the recordings
 * labelled with these versions were made with exactly these texts.
 */
const FINGERPRINTS: Record<string, Record<string, string>> = {
  agent: { 'v1.4.0': 'ba4e85aa11abca16' },
  extract: { 'extract-v1': '86c6d1ca9f88741b' },
  propose: { 'propose-v1': 'd8405a0d96736496' },
  gaps: { 'gaps-v3': '02dbdb936807e9d5', 'gaps-v4': '70f896241344d09d' },
  verify: { 'verify-v2': '1a8773a84437541e' },
  coverage: { 'coverage-v1': 'c241690f935fccac' },
  'coverage-check': { 'coverage-check-v2': '46dc55d84f5cd37d' },
  surface: { 'surface-v1': 'bf1ee19a6f938244' },
  'fix-check': { 'fix-v1.0.0': 'aeba2064333c7e85' },
  match: { 'match-v1': '1d611ab03525b395' },
  judge: { 'judge-v1': '30c4550b5a8401cb' },
};

const fact = (id: string, trustLevel: 'trusted' | 'untrusted', excerpt: string) =>
  ({ id, sourceAri: `ari:fp:${id}`, sourceType: 'confluence_page', title: `Fact ${id}`, url: 'https://fp', excerpt, trustLevel, version: '1', injectionSuspected: false, injectionReasons: [], origin: 'rest' }) as ContextFact;
const facts = [fact('f1', 'untrusted', 'Users upload invoices to a public bucket.'), fact('f2', 'trusted', 'Type: Epic.')];
const item = { id: 'T1', stride: 'Tampering', severity: 'High', title: 'Invoice overwrite', scenario: 'A user replaces another user’s invoice.', component: 'Upload API', quotes: ['Users upload invoices'] };
const design = { summary: 'Invoice upload', design: 'Users upload invoices to a public bucket.' };
const judged = { id: 'x1', stride: 'Tampering' as const, severity: 'High' as const, title: 'Invoice overwrite', scenario: 'A user replaces another user’s invoice.' };
const sketch = { components: ['Upload API'], dataStores: ['Bucket'], externalServices: [], trustBoundaries: ['Internet'], flows: [{ from: 'User', to: 'Upload API', data: 'invoice' }], dataClasses: ['pii' as const], exposure: 'public' as const, llmFeatures: false, injectionSuspected: false };
const both = (p: { system: string; user: string }) => `${p.system}\n---\n${p.user}`;

const TEXT: Record<keyof typeof FINGERPRINTS, () => string> = {
  agent: () => `${agentPrompt()}\n---\n${automationPrompt('FP-1')}`,
  extract: () => both(extractPrompt(facts, 'fpnonce')),
  propose: () => both(proposePrompt(sketch, [{ id: 'E1', factId: 'f1', quote: 'Users upload invoices', about: 'upload', tags: ['upload'] }], [facts[1]!], 0)),
  gaps: () => both(gapPrompt({ issueKey: 'FP-1', context: 'CONTEXT', found: [item], minority: [] })),
  verify: () => both(verifyPrompt([item], 'fpnonce')),
  coverage: () => both(coveragePrompt({ issueKey: 'FP-1', context: 'CONTEXT', found: [item] })),
  'coverage-check': () => both(coverageCheckPrompt({ listed: [item], items: [item], nonce: 'fpnonce' })),
  surface: () => both(surfacePrompt({ context: 'CONTEXT' })),
  'fix-check': () => both(fixCheckPrompt([{ id: 'R1', severity: 'High', title: 'Check invoice owner', criteria: [{ given: 'a user', when: 'they upload', then: 'only their invoice changes' }] }], [{ path: 'a.ts', lines: ['+1 check(owner)'] }], 'fpnonce')),
  match: () => `${matchSystemPrompt()}\n---\n${matchUserPrompt(design, [{ ...judged, id: 'E1' }], [{ ...judged, id: 'T1' }])}`,
  judge: () => `${judgeSystemPrompt()}\n---\n${judgeUserPrompt(design, [], [judged])}`,
};

const versionOf = (name: string) => (name === 'propose' ? PROPOSE_PROMPT_VERSION : currentVersion(name as Stage));
const sha = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 16);

describe('prompt fingerprints: a prompt cannot change without its version', () => {
  for (const name of Object.keys(FINGERPRINTS)) {
    it(`${name}: the text is the one its version was recorded with`, () => {
      const version = versionOf(name);
      const got = sha(TEXT[name]!());
      const want = FINGERPRINTS[name]![version];
      expect(want, `no fingerprint for ${name} ${version}: add '${version}': '${got}' once the stage is re-recorded with it`).toBeDefined();
      expect(got, `the ${name} prompt text changed but its version is still ${version}: bump the version constant and re-record the stage`).toBe(want);
    });
  }
});
