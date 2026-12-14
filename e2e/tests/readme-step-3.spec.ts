import { expect, test } from '@playwright/test';
import { openPanel, post, tryDone, USERS, verify } from './harness.js';

/**
 * Journey D: the README's step 3 on the demo epic, whose design tells the AI to approve the change. Done is refused
 * for the open requirements and for the threats resting on the poisoned text → the champion clicks Confirm threats in
 * the panel header and marks each blocking requirement Verified with a PR link → Done goes through.
 */
test('Journey D: README step 3, on a review that rests on text telling the AI what to do', async ({ page, request }) => {
  await post(request, 'reset');
  await post(request, 'review', { injected: true });
  const refused = await tryDone(request);
  expect(refused.result).toBe(false);
  expect(refused.errorMessage).toMatch(/looked like instructions to the AI/);

  await openPanel(page, USERS.champion);
  await page.locator('header').getByRole('button', { name: 'Confirm threats' }).click();
  await expect(page.locator('header').getByRole('button', { name: 'Confirm threats' })).toHaveCount(0);
  const confirmed = await tryDone(request);
  expect(confirmed.result).toBe(false);
  expect(confirmed.errorMessage).not.toMatch(/instructions to the AI/);
  expect(confirmed.errorMessage).toMatch(/open security requirements? at High or above/);

  await page.getByRole('tab', { name: /^Requirements/ }).click();
  const high = ['Forged refund webhooks', 'Payment amount or recipient manipulated', 'Personal data exposed to unauthorised users'];
  for (const [i, title] of high.entries()) await verify(page, title, `https://bitbucket.org/acme/payments/pull-requests/${61 + i}`);

  expect(await tryDone(request)).toEqual({ result: true });
});
