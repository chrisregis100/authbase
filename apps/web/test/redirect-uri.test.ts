import { describe, expect, it } from 'vitest';

import { firstUriListError, redirectUriError } from '../src/lib/redirect-uri.js';

describe('SEC-08 redirect URI editor', () => {
  it('accepts https and loopback http', () => {
    expect(redirectUriError('https://app.example/callback')).toBeUndefined();
    expect(redirectUriError('http://localhost:3001/callback')).toBeUndefined();
    expect(redirectUriError('http://127.0.0.1:3001/callback')).toBeUndefined();
  });

  it('rejects private schemes, wildcards, and fragments', () => {
    expect(redirectUriError('com.example.app:/callback')).toBeDefined();
    expect(redirectUriError('https://app.example/*')).toBeDefined();
    expect(redirectUriError('https://app.example/callback#token')).toBeDefined();
  });

  it('requires at least one redirect URI', () => {
    expect(firstUriListError([], true)).toBeDefined();
    expect(firstUriListError(['https://app.example/callback'], true)).toBeUndefined();
  });
});
