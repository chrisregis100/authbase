import { describe, expect, it } from 'vitest';

import { assertRecipientEmail } from '../src/urls.js';

describe('assertRecipientEmail', () => {
  it('normalizes a single mailbox', () => {
    expect(assertRecipientEmail(' User@Example.TEST ')).toBe('user@example.test');
  });

  it.each([
    'victim@example.com,attacker@example.com',
    'victim@example.com;attacker@example.com',
    'Name <user@example.test>',
    'user@example.test attacker@example.test',
    'not-an-email',
    '',
  ])('rejects %j', (value) => {
    expect(() => assertRecipientEmail(value)).toThrow(
      expect.objectContaining({
        name: 'EmailError',
        code: 'INVALID_ARGUMENT',
        message: 'Recipient email is invalid',
      }),
    );
  });
});
