import { describe, expect, it } from 'vitest';

import * as api from '../src/index.js';

describe('public API', () => {
  it('exports the reviewed surface', () => {
    expect(Object.keys(api).sort()).toEqual(
      [
        'DEFAULT_EMAIL_FROM',
        'DEFAULT_SMTP_HOST',
        'DEFAULT_SMTP_PORT',
        'EMAIL_PROVIDERS',
        'EMAIL_TEMPLATE_IDS',
        'EmailError',
        'createConsoleTransport',
        'createEmailTransport',
        'createFetchResendClient',
        'createMailer',
        'createMailerFromEnv',
        'createResendTransport',
        'createSmtpTransport',
        'escapeHtml',
        'loadEmailConfig',
        'redactForLog',
        'redactString',
        'renderAccountLocked',
        'renderEmailVerification',
        'renderExistingAccount',
        'renderPasswordChanged',
        'renderPasswordReset',
        'renderPasswordResetConfirmation',
        'sanitizeDisplayName',
        'sendOutOfBand',
        'smtpConnectionOptions',
      ].sort(),
    );
  });
});
