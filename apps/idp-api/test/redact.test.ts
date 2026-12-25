import { describe, expect, it } from 'vitest';

import { toSafeLogError } from '../src/logging/db-error.js';
import { createLogger } from '../src/logging/logger.js';
import { createLogSink } from './helpers.js';

const SECRETS = {
  password: 'correct-horse-battery',
  currentPassword: 'old-password-value',
  newPassword: 'new-password-value',
  client_secret: 'ab_sec_super_secret',
  access_token: 'access-token-value',
  refresh_token: 'refresh-token-value',
  authorization: 'Bearer leaked-token',
  cookie: '__Host-authbase_sid=raw-cookie',
  csrfToken: 'csrf-token-value',
  sessionId: 'session-id-value',
  smtpPass: 'smtp-password',
  privateKey: 'private-key-material',
};

describe('SEC-14 log redaction', () => {
  it('never writes secrets into serialized pino logs', () => {
    const sink = createLogSink();
    const logger = createLogger({ level: 'info', destination: sink.stream });

    logger.info(
      {
        password: SECRETS.password,
        nested: {
          currentPassword: SECRETS.currentPassword,
          newPassword: SECRETS.newPassword,
          client_secret: SECRETS.client_secret,
          access_token: SECRETS.access_token,
          refresh_token: SECRETS.refresh_token,
          smtpPass: SECRETS.smtpPass,
          privateKey: SECRETS.privateKey,
          csrfToken: SECRETS.csrfToken,
          sessionId: SECRETS.sessionId,
        },
        req: {
          headers: {
            authorization: SECRETS.authorization,
            cookie: SECRETS.cookie,
          },
        },
        res: {
          headers: {
            'set-cookie': SECRETS.cookie,
          },
        },
      },
      'sensitive payload',
    );

    const output = sink.lines.join('');
    expect(output).toContain('[REDACTED]');
    for (const secret of Object.values(SECRETS)) {
      expect(output).not.toContain(secret);
    }
  });

  it('logs only safe database driver fields', () => {
    const error = Object.assign(new Error('duplicate key value password=hunter2'), {
      name: 'DatabaseError',
      code: '23505',
      constraint: 'users_email_unique',
      table: 'users',
      detail: 'Key (email)=(user@example.com) already exists.',
      params: ['hunter2'],
    });

    expect(toSafeLogError(error)).toEqual({
      name: 'DatabaseError',
      sqlState: '23505',
      constraint: 'users_email_unique',
      table: 'users',
    });

    const sink = createLogSink();
    const logger = createLogger({ level: 'info', destination: sink.stream });
    logger.error({ err: error }, 'database failed');
    const output = sink.lines.join('');
    expect(output).toContain('23505');
    expect(output).not.toContain('hunter2');
    expect(output).not.toContain('user@example.com');
    expect(output).not.toContain('already exists');
  });
});
