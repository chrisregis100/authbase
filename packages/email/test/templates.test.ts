import { describe, expect, it } from 'vitest';

import {
  renderAccountLocked,
  renderEmailVerification,
  renderExistingAccount,
  renderPasswordChanged,
  renderPasswordReset,
  renderPasswordResetConfirmation,
} from '../src/index.js';

import {
  FORGOT_URL,
  LOGIN_URL,
  RESET_URL,
  TOKEN_RESET,
  TOKEN_VERIFY,
  VERIFY_URL,
} from './helpers.js';

describe('email templates', () => {
  it('renders verification HTML and plain text with the action URL', async () => {
    const rendered = await renderEmailVerification({
      name: 'Ada Lovelace',
      verifyUrl: VERIFY_URL,
    });
    expect(rendered.subject).toContain('Confirmez');
    expect(rendered.html).toContain('lang="fr"');
    expect(rendered.html).toContain('Ada Lovelace');
    expect(rendered.html).toContain(VERIFY_URL);
    expect(rendered.html).toContain('Confirmer mon adresse email');
    expect(rendered.text).toContain(VERIFY_URL);
    expect(rendered.text.length).toBeGreaterThan(0);
  });

  it('escapes HTML in the display name', async () => {
    const rendered = await renderEmailVerification({
      name: '<script>alert(1)</script>',
      verifyUrl: VERIFY_URL,
    });
    expect(rendered.html).not.toContain('<script>alert(1)</script>');
    expect(rendered.html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  });

  it('renders the password reset email with a 30 minute expiry notice', async () => {
    const rendered = await renderPasswordReset({ resetUrl: RESET_URL });
    expect(rendered.html).toContain('30 minutes');
    expect(rendered.text).toContain(RESET_URL);
    expect(rendered.html).toContain('Choisir un nouveau mot de passe');
  });

  it('renders confirmation and password-changed alerts without tokens', async () => {
    const confirmation = await renderPasswordResetConfirmation({ loginUrl: LOGIN_URL });
    const changed = await renderPasswordChanged({ resetUrl: FORGOT_URL });
    expect(confirmation.html).not.toContain(TOKEN_RESET);
    expect(changed.html).not.toContain(TOKEN_VERIFY);
    expect(confirmation.text).toContain('sessions');
    expect(changed.html).toContain('Mot de passe modifié');
  });

  it('renders the existing-account notice without a verification token', async () => {
    const rendered = await renderExistingAccount({
      loginUrl: LOGIN_URL,
      resetUrl: FORGOT_URL,
    });
    expect(rendered.html).toContain('compte existe');
    expect(rendered.html).not.toContain('token=');
  });

  it('renders the Phase 1 lockout alert without tokens, duration or attempt counts', async () => {
    const rendered = await renderAccountLocked({
      name: 'Ada',
      resetUrl: FORGOT_URL,
    });
    const combined = `${rendered.subject}\n${rendered.html}\n${rendered.text}`;
    expect(combined).toContain('verrouillé après plusieurs essais');
    expect(combined).toContain('Attendez ou réinitialisez');
    expect(combined).not.toContain(TOKEN_RESET);
    expect(combined).not.toContain(TOKEN_VERIFY);
    expect(combined).not.toMatch(/\b5 min/);
    expect(combined).not.toMatch(/\b15 min/);
    expect(combined).not.toMatch(/\b60 min/);
    expect(combined).not.toMatch(/failed_login_attempts/);
    expect(combined).not.toMatch(/locked_until/);
    expect(rendered.html).toContain('lang="fr"');
  });

  it('rejects javascript and credentialed action URLs', async () => {
    await expect(
      renderEmailVerification({ verifyUrl: 'javascript:alert(1)' }),
    ).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });
    await expect(
      renderPasswordReset({ resetUrl: 'https://user:pass@auth.authbase.local/reset' }),
    ).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });
  });

  it('rejects http action URLs in production', async () => {
    await expect(
      renderAccountLocked({
        resetUrl: 'http://auth.authbase.local/forgot-password',
        nodeEnv: 'production',
      }),
    ).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });
  });
});
