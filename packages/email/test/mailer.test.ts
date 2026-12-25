import { describe, expect, it } from 'vitest';

import { createMailer, createMailerFromEnv } from '../src/index.js';
import type { EmailTransport } from '../src/index.js';

import {
  FORGOT_URL,
  LOGIN_URL,
  RESET_URL,
  TOKEN_RESET,
  TOKEN_VERIFY,
  VERIFY_URL,
  createMemoryTransport,
  createRecordingLogger,
  logsContainSecret,
} from './helpers.js';

describe('mailer', () => {
  it('sends a verification email through the selected transport', async () => {
    const transport = createMemoryTransport('smtp');
    const logger = createRecordingLogger();
    const mailer = createMailer({
      from: 'AuthBase <no-reply@authbase.local>',
      nodeEnv: 'test',
      transport,
      logger,
    });

    const result = await mailer.sendEmailVerification({
      to: 'User@Example.TEST',
      name: 'Ada',
      verifyUrl: VERIFY_URL,
    });

    expect(result.provider).toBe('smtp');
    expect(transport.sent).toHaveLength(1);
    expect(transport.sent[0]?.to).toBe('user@example.test');
    expect(transport.sent[0]?.html).toContain(VERIFY_URL);
    expect(transport.sent[0]?.text).toContain(TOKEN_VERIFY);
    expect(logsContainSecret(logger.records, TOKEN_VERIFY)).toBe(false);
    expect(logsContainSecret(logger.records, VERIFY_URL)).toBe(false);
    expect(logger.records[0]?.fields).toEqual({
      template: 'email-verification',
      provider: 'smtp',
      messageId: 'mem-1',
    });
  });

  it('never logs reset tokens on success or failure', async () => {
    const logger = createRecordingLogger();
    const failing: EmailTransport = {
      provider: 'resend',
      send() {
        return Promise.reject(new Error(`provider rejected ${TOKEN_RESET} re_live_secret`));
      },
    };
    const mailer = createMailer({
      from: 'AuthBase <no-reply@authbase.local>',
      nodeEnv: 'test',
      transport: failing,
      logger,
    });

    await expect(
      mailer.sendPasswordReset({ to: 'user@example.test', resetUrl: RESET_URL }),
    ).rejects.toMatchObject({ code: 'DELIVERY_FAILED' });

    expect(logsContainSecret(logger.records, TOKEN_RESET)).toBe(false);
    expect(logsContainSecret(logger.records, 're_live_secret')).toBe(false);
    expect(JSON.stringify(logger.records)).not.toContain(RESET_URL);
  });

  it('sends the lockout alert out of band without throwing to the caller', async () => {
    const logger = createRecordingLogger();
    let release: (() => void) | undefined;
    const delayed: EmailTransport = {
      provider: 'console',
      send() {
        return new Promise((resolve) => {
          release = () => {
            resolve({ provider: 'console', messageId: 'late' });
          };
        });
      },
    };
    const mailer = createMailer({
      from: 'AuthBase <no-reply@authbase.local>',
      nodeEnv: 'test',
      transport: delayed,
      logger,
    });

    mailer.sendAccountLockedAlertOutOfBand({
      to: 'user@example.test',
      resetUrl: FORGOT_URL,
    });
    expect(logger.records).toHaveLength(0);
    await viWaitFor(() => release !== undefined);
    release?.();
    await viWaitFor(() => logger.records.length > 0);
    expect(logger.records[0]?.fields.template).toBe('account-locked');
    expect(logsContainSecret(logger.records, TOKEN_RESET)).toBe(false);
  });

  it('logs out-of-band lockout failures without secrets', async () => {
    const logger = createRecordingLogger();
    const failing: EmailTransport = {
      provider: 'smtp',
      send() {
        return Promise.reject(new Error(`locked ${TOKEN_RESET}`));
      },
    };
    const mailer = createMailer({
      from: 'AuthBase <no-reply@authbase.local>',
      nodeEnv: 'test',
      transport: failing,
      logger,
    });

    mailer.sendAccountLockedAlertOutOfBand({
      to: 'user@example.test',
      resetUrl: FORGOT_URL,
    });
    await viWaitFor(() => logger.records.some((record) => record.level === 'error'));
    expect(logsContainSecret(logger.records, TOKEN_RESET)).toBe(false);
  });

  it('builds a mailer from environment defaults', () => {
    const mailer = createMailerFromEnv({ EMAIL_PROVIDER: 'console' });
    expect(mailer.provider).toBe('console');
  });

  it('rejects a recipient list so token emails cannot fan out', async () => {
    const transport = createMemoryTransport();
    const mailer = createMailer({
      from: 'AuthBase <no-reply@authbase.local>',
      nodeEnv: 'test',
      transport,
    });

    await expect(
      mailer.sendPasswordReset({
        to: 'victim@example.com,attacker@example.com',
        resetUrl: RESET_URL,
      }),
    ).rejects.toMatchObject({
      name: 'EmailError',
      code: 'INVALID_ARGUMENT',
      message: 'Recipient email is invalid',
    });
    expect(transport.sent).toHaveLength(0);
  });

  it('sends confirmation, password-changed and existing-account notices', async () => {
    const transport = createMemoryTransport();
    const mailer = createMailer({
      from: 'AuthBase <no-reply@authbase.local>',
      nodeEnv: 'test',
      transport,
    });
    await mailer.sendPasswordResetConfirmation({ to: 'user@example.test', loginUrl: LOGIN_URL });
    await mailer.sendPasswordChangedAlert({ to: 'user@example.test', resetUrl: FORGOT_URL });
    await mailer.sendExistingAccountNotice({
      to: 'user@example.test',
      loginUrl: LOGIN_URL,
      resetUrl: FORGOT_URL,
    });
    expect(transport.sent).toHaveLength(3);
    expect(transport.sent.every((item) => !item.html.includes('token='))).toBe(true);
  });
});

async function viWaitFor(predicate: () => boolean): Promise<void> {
  const deadline = Date.now() + 1000;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error('timed out waiting for mailer');
    }
    await new Promise((resolve) => {
      setTimeout(resolve, 10);
    });
  }
}
