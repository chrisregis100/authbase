import { describe, expect, it } from 'vitest';

import { approvedConsentScopes } from '../src/lib/consent-scopes.js';

describe('approvedConsentScopes', () => {
  it('submits openid and every known requested scope', () => {
    expect(
      approvedConsentScopes([
        { name: 'openid' },
        { name: 'profile' },
        { name: 'email' },
        { name: 'unknown_scope' },
      ]),
    ).toEqual(['openid', 'profile', 'email']);
  });

  it('adds openid when the request omitted it', () => {
    expect(approvedConsentScopes([{ name: 'profile' }])).toEqual(['openid', 'profile']);
  });
});
