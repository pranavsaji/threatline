import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

/**
 * WCAG 2.2 AA in a real browser, colour contrast included (the jsdom axe tests in apps/core/ui cannot compute colour, so
 * they turn that rule off). Every screen a judge or a user opens, in Atlassian's light and dark themes, on the fixture
 * bridge. axe-core comes from the UI package, which already depends on it.
 */
const AXE = readFileSync(createRequire(join(import.meta.dirname, '../../apps/core/ui/package.json')).resolve('axe-core/axe.min.js'), 'utf8');

const SCREENS = [
  '?state=ready',
  '?state=pass',
  '?state=advisory',
  '?state=repeats',
  '?state=calibrated',
  '?state=keywordOnly',
  '?state=fullModel',
  '?state=verificationHeld',
  '?state=breakGlassPending',
  '?state=twoApprovals',
  '?state=reviewing',
  '?state=injection',
  '?state=epic',
  '?state=failed',
  '?state=budget',
  '?state=partial',
  '?state=reopened',
  '?view=status&state=ready',
  '?view=status&state=pass',
  '?view=admin',
  '?view=admin&state=first',
  '?view=posture',
  '?view=posture&state=empty',
  '?view=inbox',
];

for (const theme of ['light', 'dark'] as const) {
  test(`every screen meets WCAG 2.2 AA in the ${theme} theme`, async ({ page }) => {
    await page.setViewportSize({ width: 760, height: 900 });
    const failures: string[] = [];
    for (const screen of SCREENS) {
      await page.goto(`http://localhost:5179/${screen}&theme=${theme}`);
      await page.locator('#root > *').first().waitFor();
      await page.waitForTimeout(500);
      await page.addScriptTag({ content: AXE });
      const violations = await page.evaluate(async () => {
        // The e2e tsconfig has no DOM lib: reach the page's globals through globalThis.
        const g = globalThis as unknown as { document: unknown; axe: { run: (context: unknown, o: object) => Promise<{ violations: Array<{ id: string; nodes: Array<{ target: string[] }> }> }> } };
        const r = await g.axe.run(g.document, { runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] });
        return r.violations.map((v) => `${v.id} (${v.nodes.length}): ${v.nodes[0]?.target.join(' ')}`);
      });
      failures.push(...violations.map((v) => `${screen} ${v}`));
    }
    expect(failures).toEqual([]);
  });
}
