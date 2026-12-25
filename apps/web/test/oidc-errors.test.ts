import { describe, expect, it } from 'vitest';

import { oidcErrorCode, oidcErrorMessage } from '../src/lib/oidc-errors.js';

const FALLBACK = 'La demande d’autorisation n’a pas pu aboutir.';

describe('OIDC error lookup', () => {
  it('returns the mapped message for a known code', () => {
    expect(oidcErrorCode('access_denied')).toBe('access_denied');
    expect(oidcErrorMessage('access_denied')).toBe('L’accès a été refusé.');
  });

  it('falls back for unknown codes and inherited object keys', () => {
    for (const error of ['not_a_real_code', 'constructor', 'toString', 'valueOf', '__proto__']) {
      expect(oidcErrorCode(error)).toBeUndefined();
      expect(oidcErrorMessage(error)).toBe(FALLBACK);
    }
    expect(oidcErrorCode(undefined)).toBeUndefined();
    expect(oidcErrorMessage(undefined)).toBe(FALLBACK);
  });
});
