import { describe, expect, it } from 'vitest';

import { isSafeInteractionResume } from '../src/lib/safe-redirect.js';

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
