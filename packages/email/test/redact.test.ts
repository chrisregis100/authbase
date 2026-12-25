import { describe, expect, it } from 'vitest';

import { redactForLog, redactString, toSafeLogError } from '../src/redact.js';
import { escapeHtml, sanitizeDisplayName } from '../src/escape.js';
import { sendOutOfBand } from '../src/out-of-band.js';

import { createRecordingLogger } from './helpers.js';

describe('SEC-14 redaction', () => {
  it('redacts tokens in query strings and Resend keys', () => {
    expect(redactString('https://auth.local/reset?token=abc123')).toBe(
      'https://auth.local/reset?token=[REDACTED]',
    );
    expect(redactString('key re_abcDEF123')).toBe('key [REDACTED]');
  });

  it('redacts sensitive object keys', () => {
    expect(
      redactForLog({
        template: 'password-reset',
        token: 'secret-token',
        html: '<a href="https://x?token=abc">',
        nested: { password: 'p', ok: true },
      }),
    ).toEqual({
      template: 'password-reset',
      token: '[REDACTED]',
      html: '[REDACTED]',
      nested: { password: '[REDACTED]', ok: true },
    });
  });

  it('does not copy error messages into log fields', () => {
    const safe = toSafeLogError(new Error('smtp failed with token=abc and re_secret'));
    expect(safe).toEqual({ name: 'Error' });
    expect(JSON.stringify(safe)).not.toContain('token=abc');
  });
});

describe('escape helpers', () => {
  it('escapes HTML metacharacters', () => {
    expect(escapeHtml(`<a href="x">'&`)).toBe('&lt;a href=&quot;x&quot;&gt;&#39;&amp;');
  });

  it('strips control characters from display names', () => {
    expect(sanitizeDisplayName('Ada\nLovelace')).toBe('AdaLovelace');
    expect(sanitizeDisplayName('   ')).toBeUndefined();
  });
});

describe('sendOutOfBand', () => {
  it('returns before the task settles and swallows rejection', async () => {
    const logger = createRecordingLogger();
    let settled = false;
    sendOutOfBand(async () => {
      await new Promise((resolve) => {
        setTimeout(resolve, 15);
      });
      settled = true;
      throw new Error('token=should-not-log');
    }, logger);
    expect(settled).toBe(false);
    await new Promise((resolve) => {
      setTimeout(resolve, 40);
    });
    expect(settled).toBe(true);
    expect(logger.records[0]?.level).toBe('error');
    expect(JSON.stringify(logger.records)).not.toContain('should-not-log');
  });
});
