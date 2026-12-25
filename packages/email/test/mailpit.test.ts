import { createConnection } from 'node:net';

import { describe, expect, it } from 'vitest';

import { createMailerFromEnv } from '../src/index.js';

import { VERIFY_URL } from './helpers.js';

async function isMailpitReachable(): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = createConnection({ host: '127.0.0.1', port: 1025 });
    const finish = (ok: boolean) => {
      socket.removeAllListeners();
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(300);
    socket.once('connect', () => {
      finish(true);
    });
    socket.once('timeout', () => {
      finish(false);
    });
    socket.once('error', () => {
      finish(false);
    });
  });
}

describe('Mailpit smtp', () => {
  it('delivers a verification email when Mailpit is listening', async () => {
    if (!(await isMailpitReachable())) {
      return;
    }

    const mailer = createMailerFromEnv({
      EMAIL_PROVIDER: 'smtp',
      SMTP_HOST: '127.0.0.1',
      SMTP_PORT: '1025',
      EMAIL_FROM: 'AuthBase <no-reply@authbase.local>',
      NODE_ENV: 'test',
    });

    const result = await mailer.sendEmailVerification({
      to: 'mailpit-user@example.test',
      verifyUrl: VERIFY_URL,
    });
    expect(result.provider).toBe('smtp');
    expect(result.messageId.length).toBeGreaterThan(0);
  });
});
