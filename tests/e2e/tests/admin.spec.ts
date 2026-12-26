import { expect, test } from '@playwright/test';

import { loginPortal } from '../src/auth.js';
import { loadE2eEnv } from '../src/env.js';

const env = loadE2eEnv();

test('admin console creates a confidential client, shows the secret once, edits URIs, rotates and disables', async ({
  page,
}) => {
  await loginPortal(page, env.origin, env.adminEmail, env.adminPassword);
  await expect(page).toHaveURL(new RegExp(`${env.origin}/account`));

  await page.goto(`${env.origin}/admin/clients/new`);
  await page.getByLabel('Nom').fill(`E2E Client ${String(Date.now())}`);
  await page.getByLabel('URI de redirection 1').fill('http://localhost:3999/callback');
  await page.getByRole('button', { name: 'Créer le client' }).click();
  await expect(page.getByRole('heading', { name: 'Secret client' })).toBeVisible();
  const secret = (await page.locator('dd').nth(1).innerText()).trim();
  expect(secret.startsWith('ab_sec_')).toBe(true);
  await page.getByRole('button', { name: 'J’ai copié le secret' }).click();
  await expect(page.getByRole('heading', { name: 'Secret client' })).toHaveCount(0);
  await expect(page.getByText(secret)).toHaveCount(0);

  await page.getByLabel('URI de redirection 1').fill('http://localhost:3999/callback/v2');
  await page.getByRole('button', { name: 'Enregistrer' }).click();
  await expect(page.getByText('Client mis à jour.')).toBeVisible();

  await page.getByRole('button', { name: 'Faire tourner le secret' }).click();
  await page.getByRole('button', { name: 'Faire tourner', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Secret client' })).toBeVisible();
  const rotated = (await page.locator('dd').nth(1).innerText()).trim();
  expect(rotated.startsWith('ab_sec_')).toBe(true);
  expect(rotated).not.toBe(secret);
  await page.getByRole('button', { name: 'J’ai copié le secret' }).click();

  await page.getByLabel('Statut').selectOption('disabled');
  await page.getByRole('button', { name: 'Enregistrer' }).click();
  await expect(page.getByLabel('Statut')).toHaveValue('disabled');
});

test('admin editor refuses a private URI scheme', async ({ page }) => {
  await loginPortal(page, env.origin, env.adminEmail, env.adminPassword);
  await page.goto(`${env.origin}/admin/clients/new`);
  await page.getByLabel('Nom').fill('Private Scheme');
  await page.getByLabel('URI de redirection 1').fill('com.example.app:/callback');
  await page.getByRole('button', { name: 'Créer le client' }).click();
  await expect(page.locator('#redirect-uris-0-error')).toHaveText(
    'Seul le schéma https:// est autorisé.',
  );
  await expect(page.getByRole('heading', { name: 'Secret client' })).toHaveCount(0);
});
