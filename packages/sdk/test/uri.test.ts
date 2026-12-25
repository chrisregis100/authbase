import { describe, expect, it } from 'vitest';

import { createAuthBaseClient, findRedirectUriViolation } from '../src/index.js';

describe('redirect URI rules (A29 / SEC-08)', () => {
  it('accepts https and loopback http when allowed', () => {
    expect(findRedirectUriViolation('https://app.example/callback')).toBeNull();
    expect(
      findRedirectUriViolation('http://localhost:3001/api/auth/callback', {
        allowInsecureLoopback: true,
      }),
    ).toBeNull();
    expect(
      findRedirectUriViolation('http://127.0.0.1:3001/api/auth/callback', {
        allowInsecureLoopback: true,
      }),
    ).toBeNull();
  });

  it('refuses private schemes, fragments, wildcards and non-loopback http', () => {
    expect(findRedirectUriViolation('com.example.app:/callback')).toBe('forbidden_scheme');
    expect(findRedirectUriViolation('https://app.example/callback#token')).toBe('fragment');
    expect(findRedirectUriViolation('https://*.example/callback')).toBe('wildcard');
    expect(findRedirectUriViolation('http://app.example/callback')).toBe('insecure_scheme');
    expect(findRedirectUriViolation('http://localhost:3001/callback')).toBe('insecure_scheme');
  });

  it('rejects a private-scheme redirectUri at client construction', () => {
    expect(() =>
      createAuthBaseClient({
        issuer: 'https://auth.authbase.dev',
        clientId: 'ab_cli_testdemoapp00000001',
        redirectUri: 'com.example.app:/callback',
        allowInsecureLoopback: false,
      }),
    ).toThrow(/redirectUri/);
  });
});
