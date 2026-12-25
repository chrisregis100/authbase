import { describe, expect, it } from 'vitest';

import { shouldProxyToIdp } from '../src/server/proxy-idp.js';

describe('shouldProxyToIdp', () => {
  it('proxies API and OIDC paths only', () => {
    expect(shouldProxyToIdp('/api/v1/auth/login')).toBe(true);
    expect(shouldProxyToIdp('/oauth/authorize')).toBe(true);
    expect(shouldProxyToIdp('/login')).toBe(false);
    expect(shouldProxyToIdp('/error')).toBe(false);
  });
});
