import { describe, expect, it } from 'vitest';

import * as api from '../src/index.js';

describe('public API', () => {
  it('exports exactly the reviewed surface', () => {
    expect(Object.keys(api).sort()).toEqual([
      'ARGON2_DEFAULT_MEMORY_COST_KIB',
      'ARGON2_MAX_MEMORY_COST_KIB',
      'ARGON2_MIN_MEMORY_COST_KIB',
      'CryptoError',
      'RECOVERY_CODE_COUNT',
      'SIGNING_ALGORITHMS',
      'computeJwkThumbprint',
      'computeS256CodeChallenge',
      'constantTimeEqual',
      'createDummyPasswordHash',
      'createMasterKeyring',
      'decryptAtRest',
      'encryptAtRest',
      'generateClientId',
      'generateClientSecret',
      'generateKid',
      'generateOpaqueToken',
      'generateRecoveryCodes',
      'generateSigningKey',
      'hashClientSecret',
      'hashOpaqueToken',
      'hashPassword',
      'isValidCodeVerifier',
      'isValidS256CodeChallenge',
      'mfaTotpAad',
      'parsePrivateSigningJwk',
      'passwordHashNeedsRehash',
      'signingKeyAad',
      'toPublicSigningJwk',
      'verifyClientSecret',
      'verifyPassword',
      'verifyS256CodeChallenge',
    ]);
  });

  it('offers no PKCE plain method', () => {
    expect(Object.keys(api).filter((name) => /plain/i.test(name))).toEqual([]);
  });

  it('throws CryptoError instances that carry a code', () => {
    const error = new api.CryptoError('INVALID_ARGUMENT', 'message');

    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe('CryptoError');
    expect(error.code).toBe('INVALID_ARGUMENT');
  });
});
