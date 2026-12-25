import { describe, expect, it } from 'vitest';

import { isSafeInteractionResume, loginHref, safeReturnTo } from '../src/lib/safe-redirect.js';

describe('isSafeInteractionResume', () => {
  it('accepts the OIDC resume path', () => {
    expect(isSafeInteractionResume('/oauth/authorize/abc_DEF-123')).toBe(true);
  });

  it('rejects open redirects', () => {
    expect(isSafeInteractionResume('https://evil.example/oauth/authorize/abc')).toBe(false);
    expect(isSafeInteractionResume('//evil.example')).toBe(false);
    expect(isSafeInteractionResume('/login')).toBe(false);
  });
});

describe('safeReturnTo', () => {
  it('accepts portal paths', () => {
    expect(safeReturnTo('/account/profile')).toBe('/account/profile');
    expect(safeReturnTo('/admin/clients')).toBe('/admin/clients');
    expect(safeReturnTo('/consent?interaction=abc')).toBe('/consent?interaction=abc');
  });

  it('rejects open redirects', () => {
    expect(safeReturnTo('https://evil.example/account')).toBeUndefined();
    expect(safeReturnTo('//evil.example')).toBeUndefined();
    expect(safeReturnTo('/login')).toBeUndefined();
    expect(safeReturnTo('/oauth/authorize/abc')).toBeUndefined();
  });
});

describe('loginHref', () => {
  it('preserves a safe return path', () => {
    expect(loginHref('/account/sessions')).toBe('/login?returnTo=%2Faccount%2Fsessions');
  });
});
