import { describe, expect, it } from 'vitest';

import { INVALID_CREDENTIALS_MESSAGE } from '../src/lib/messages.js';

describe('A28 login copy', () => {
  it('uses one generic message without lockout duration', () => {
    expect(INVALID_CREDENTIALS_MESSAGE).toContain('Identifiants invalides');
    expect(INVALID_CREDENTIALS_MESSAGE.toLowerCase()).not.toContain('verrouill');
    expect(INVALID_CREDENTIALS_MESSAGE).not.toMatch(/\d+\s*(min|minute|seconde)/i);
  });
});
