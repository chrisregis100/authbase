import { describe, expect, it } from 'vitest';

import { ApiRequestError } from '../src/http/api-error.js';
import { assertRedirectUris } from '../src/services/admin-clients.js';
import { loadTestEnv } from './helpers.js';

describe('admin SEC-08 redirect URI policy', () => {
  it('rejects a private-scheme redirect URI with INVALID_REDIRECT_URI', () => {
    const env = loadTestEnv();
    expect(() => {
      assertRedirectUris(env, {
        redirectUris: ['com.example.app:/callback'],
        postLogoutRedirectUris: [],
        backchannelLogoutUri: null,
      });
    }).toThrow(ApiRequestError);
    try {
      assertRedirectUris(env, {
        redirectUris: ['com.example.app:/callback'],
        postLogoutRedirectUris: [],
        backchannelLogoutUri: null,
      });
    } catch (error) {
      expect(error).toBeInstanceOf(ApiRequestError);
      expect((error as ApiRequestError).code).toBe('INVALID_REDIRECT_URI');
    }
  });

  it('allows http loopback outside production', () => {
    const env = loadTestEnv();
    expect(() => {
      assertRedirectUris(env, {
        redirectUris: ['http://localhost:3001/callback'],
        postLogoutRedirectUris: ['http://127.0.0.1:3001'],
        backchannelLogoutUri: null,
      });
    }).not.toThrow();
  });
});
