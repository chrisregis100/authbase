import { expect, test } from '@playwright/test';

import { fillLogin } from '../src/auth.js';
import { INVALID_CREDENTIALS_MESSAGE, loadE2eEnv } from '../src/env.js';
import { waitForLockoutEmail, waitForVerificationUrl } from '../src/mailpit.js';
import { verifyEmailViaApi } from '../src/verify.js';

const env = loadE2eEnv();
const PASSWORD = 'violet-orbit-lantern-92';

test('lockout returns the generic A28 /login message and sends the A28 email', async ({ page }) => {
  const email = `e2e-lock-${String(Date.now())}@example.com`;
  await page.goto(`${env.origin}/register`);
  await page.getByLabel('Nom').fill('Lockout E2E');
  await page.getByLabel('Email').fill(email);
  await page.getByRole('textbox', { name: 'Mot de passe' }).fill(PASSWORD);
  await page.getByRole('button', { name: 'Créer le compte' }).click();
  const verifyUrl = await waitForVerificationUrl({ mailpitOrigin: env.mailpitOrigin, to: email });
  await verifyEmailViaApi(env.origin, verifyUrl);

  await page.goto(`${env.origin}/login`);
  for (let attempt = 0; attempt < 5; attempt += 1) {
    await fillLogin(page, email, 'wrong-password-value');
    await expect(page.getByText(INVALID_CREDENTIALS_MESSAGE)).toBeVisible();
  }

  await fillLogin(page, email, PASSWORD);
  await expect(page.getByText(INVALID_CREDENTIALS_MESSAGE)).toBeVisible();
  await expect(page.getByText(/verrouill|5 min|15 min|locked_until/i)).toHaveCount(0);

  const lockoutMail = await waitForLockoutEmail({ mailpitOrigin: env.mailpitOrigin, to: email });
  expect(lockoutMail.toLowerCase()).toMatch(/verrouill/);
});

test('login page shows the generic A28 message after any invalid credentials', async ({ page }) => {
  await page.goto(`${env.origin}/login`);
  await fillLogin(page, 'nobody@example.com', 'wrong-password-value');
  await expect(page.getByText(INVALID_CREDENTIALS_MESSAGE)).toBeVisible();
});
