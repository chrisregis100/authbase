import { expect, test, type Page } from '@playwright/test';

import { approveConsent, dashboardClaim, fillLogin } from '../src/auth.js';
import { loadE2eEnv } from '../src/env.js';
import { waitForVerificationUrl } from '../src/mailpit.js';
import { verifyEmailViaApi } from '../src/verify.js';

const env = loadE2eEnv();
const PASSWORD = 'violet-orbit-lantern-92';

test('registers, verifies email via Mailpit, then logs in with consent, userinfo and refresh on demo-app-1', async ({
  page,
}) => {
  const email = `e2e-${String(Date.now())}@example.com`;
  await registerAndVerify(page, email);

  await page.goto(`${env.demoApp1}/`);
  await page.getByRole('link', { name: 'Se connecter avec AuthBase' }).click();
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.origin)}/login`));
  await fillLogin(page, email, PASSWORD);
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.origin)}/consent`));
  await approveConsent(page);
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.demoApp1)}/dashboard`));
  const sub = (await dashboardClaim(page, 'sub').innerText()).trim();
  const sid = (await dashboardClaim(page, 'sid').innerText()).trim();
  expect(sub.length).toBeGreaterThan(0);
  expect(sid.length).toBeGreaterThan(0);
  await expect(dashboardClaim(page, 'email')).toHaveText(email);

  await page.getByRole('button', { name: 'Rafraîchir les jetons' }).click();
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.demoApp1)}/dashboard`));
  await expect(dashboardClaim(page, 'sub')).toHaveText(sub);
});

test('first-party demo-app-2 first visit with an existing IdP session skips login and consent', async ({
  page,
}) => {
  const email = `e2e-sso-${String(Date.now())}@example.com`;
  await registerAndVerify(page, email);
  await loginDemoApp1(page, email);

  const sub = (await dashboardClaim(page, 'sub').innerText()).trim();
  const sid = (await dashboardClaim(page, 'sid').innerText()).trim();

  await page.goto(`${env.demoApp2}/`);
  await page.getByRole('link', { name: 'Se connecter avec AuthBase' }).click();
  await expect(
    page,
    'Spec 8.2 step 2, FR-OIDC-03 and Phase 1 exit gate 10.4: first visit to first-party demo-app-2 with an existing IdP session must skip password entry and the consent screen. Observed leftover from p1-13: implicit consent is persisted only during the login interaction, so this first visit still opens /consent.',
  ).toHaveURL(new RegExp(`${escapeRegex(env.demoApp2)}/dashboard`));
  await expect(page.getByRole('heading', { name: 'Autoriser l’application' })).toHaveCount(0);
  await expect(dashboardClaim(page, 'sub')).toHaveText(sub);
  await expect(dashboardClaim(page, 'sid')).toHaveText(sid);
});

test('after a demo-app-2 grant, prompt=none is silent; account revoke and RP logout invalidate the session', async ({
  page,
}) => {
  const email = `e2e-flow-${String(Date.now())}@example.com`;
  await registerAndVerify(page, email);
  await loginDemoApp1(page, email);
  const sub = (await dashboardClaim(page, 'sub').innerText()).trim();
  const sid = (await dashboardClaim(page, 'sid').innerText()).trim();

  await page.goto(`${env.demoApp2}/`);
  await page.getByRole('link', { name: 'Se connecter avec AuthBase' }).click();
  await page.waitForURL(/\/consent|localhost:3002\/dashboard/, { timeout: 20_000 });
  if (page.url().includes('/consent')) {
    await approveConsent(page);
  }
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.demoApp2)}/dashboard`));
  await expect(dashboardClaim(page, 'sub')).toHaveText(sub);
  await expect(dashboardClaim(page, 'sid')).toHaveText(sid);

  await page.goto(`${env.demoApp2}/api/auth/login?prompt=none&returnTo=/dashboard`);
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.demoApp2)}/dashboard`));
  await expect(dashboardClaim(page, 'sid')).toHaveText(sid);

  await page.goto(`${env.origin}/account/apps`);
  await expect(page.getByText('Demo App 1')).toBeVisible();
  await expect(page.getByText('Demo App 2')).toBeVisible();
  const demo1 = page.locator('li', { hasText: 'Demo App 1' });
  await demo1.getByRole('button', { name: 'Révoquer l’accès' }).click();
  await page.getByRole('button', { name: 'Révoquer', exact: true }).click();
  await expect(page.getByText('Demo App 1')).toHaveCount(0);

  await page.goto(`${env.demoApp1}/dashboard`);
  await page.getByRole('button', { name: 'Rafraîchir les jetons' }).click();
  await expect(
    page.getByText('Le rafraîchissement des jetons a échoué. Reconnectez-vous.'),
  ).toBeVisible();

  await page.goto(`${env.origin}/account/sessions`);
  await page.getByRole('button', { name: 'Déconnecter', exact: true }).first().click();
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.origin)}/login`));

  await page.goto(`${env.demoApp1}/`);
  await page.getByRole('link', { name: 'Se connecter avec AuthBase' }).click();
  await fillLogin(page, email, PASSWORD);
  await approveConsent(page);
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.demoApp1)}/dashboard`));
  await page.getByRole('link', { name: 'Se déconnecter' }).click();
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.demoApp1)}/?`));

  await page.goto(`${env.demoApp2}/api/auth/login?prompt=none&returnTo=/dashboard`);
  await expect(page.getByText(/login_required|aucune session AuthBase/i)).toBeVisible();
});

async function registerAndVerify(page: Page, email: string): Promise<void> {
  await page.goto(`${env.origin}/register`);
  await page.getByLabel('Nom').fill('E2E User');
  await page.getByLabel('Email').fill(email);
  await page.getByRole('textbox', { name: 'Mot de passe' }).fill(PASSWORD);
  await page.getByRole('button', { name: 'Créer le compte' }).click();
  await expect(page.getByText('Si cette adresse peut être utilisée')).toBeVisible();
  const verifyUrl = await waitForVerificationUrl({ mailpitOrigin: env.mailpitOrigin, to: email });
  await verifyEmailViaApi(env.origin, verifyUrl);
}

async function loginDemoApp1(page: Page, email: string): Promise<void> {
  await page.goto(`${env.demoApp1}/`);
  await page.getByRole('link', { name: 'Se connecter avec AuthBase' }).click();
  await fillLogin(page, email, PASSWORD);
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.origin)}/consent`));
  await approveConsent(page);
  await expect(page).toHaveURL(new RegExp(`${escapeRegex(env.demoApp1)}/dashboard`));
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
