import { describe, expect, it } from 'vitest';

import {
  DEFAULT_EMAIL_FROM,
  DEFAULT_SMTP_HOST,
  DEFAULT_SMTP_PORT,
  loadEmailConfig,
} from '../src/index.js';

describe('loadEmailConfig', () => {
  it('defaults to smtp toward local Mailpit', () => {
    const config = loadEmailConfig({});
    expect(config.provider).toBe('smtp');
    expect(config.from).toBe(DEFAULT_EMAIL_FROM);
    expect(config.smtp).toEqual({ host: DEFAULT_SMTP_HOST, port: DEFAULT_SMTP_PORT });
  });

  it('selects the console transport', () => {
    expect(loadEmailConfig({ EMAIL_PROVIDER: 'console' }).provider).toBe('console');
  });

  it('selects Resend when the API key is present', () => {
    const config = loadEmailConfig({
      EMAIL_PROVIDER: 'resend',
      RESEND_API_KEY: 're_test_key_not_a_real_secret',
      EMAIL_FROM: 'AuthBase <no-reply@authbase.dev>',
    });
    expect(config.provider).toBe('resend');
    expect(config.resendApiKey).toBe('re_test_key_not_a_real_secret');
    expect(config.from).toBe('AuthBase <no-reply@authbase.dev>');
  });

  it('fails fast when Resend is selected without an API key', () => {
    expect(() => loadEmailConfig({ EMAIL_PROVIDER: 'resend' })).toThrow(
      expect.objectContaining({
        name: 'EmailError',
        code: 'INVALID_CONFIG',
        message: 'RESEND_API_KEY is required when EMAIL_PROVIDER=resend',
      }),
    );
  });

  it('rejects an unknown provider without echoing the value', () => {
    try {
      loadEmailConfig({ EMAIL_PROVIDER: 'ses' });
      expect.unreachable();
    } catch (error) {
      expect(error).toMatchObject({ name: 'EmailError', code: 'INVALID_CONFIG' });
      expect(String(error)).not.toContain('ses');
    }
  });

  it('reads optional SMTP credentials', () => {
    const config = loadEmailConfig({
      EMAIL_PROVIDER: 'smtp',
      SMTP_HOST: 'smtp.example.test',
      SMTP_PORT: '587',
      SMTP_USER: 'mailer',
      SMTP_PASS: 'smtp-secret-password',
    });
    expect(config.smtp).toEqual({
      host: 'smtp.example.test',
      port: 587,
      user: 'mailer',
      pass: 'smtp-secret-password',
    });
  });

  it('rejects a partial SMTP credential pair without echoing secrets', () => {
    expect(() =>
      loadEmailConfig({
        EMAIL_PROVIDER: 'smtp',
        SMTP_USER: 'mailer',
      }),
    ).toThrow(
      expect.objectContaining({
        name: 'EmailError',
        code: 'INVALID_CONFIG',
        message: 'SMTP_USER and SMTP_PASS must both be set or both be omitted',
      }),
    );

    try {
      loadEmailConfig({
        EMAIL_PROVIDER: 'smtp',
        SMTP_PASS: 'smtp-secret-password',
      });
      expect.unreachable();
    } catch (error) {
      expect(error).toMatchObject({ name: 'EmailError', code: 'INVALID_CONFIG' });
      expect(String(error)).not.toContain('smtp-secret-password');
    }
  });
});
