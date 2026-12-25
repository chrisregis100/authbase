import { describe, expect, it } from 'vitest';

import { isCrossSiteRequest } from '../src/lib/http.js';

describe('isCrossSiteRequest', () => {
  it('allows a same-origin form POST whose Origin is null under no-referrer', () => {
    const request = new Request('http://localhost:3001/api/auth/refresh', {
      method: 'POST',
      headers: {
        host: 'localhost:3001',
        origin: 'null',
      },
    });
    expect(isCrossSiteRequest(request)).toBe(false);
  });

  it('rejects a cross-site Origin', () => {
    const request = new Request('http://localhost:3001/api/auth/refresh', {
      method: 'POST',
      headers: {
        host: 'localhost:3001',
        origin: 'https://evil.example',
      },
    });
    expect(isCrossSiteRequest(request)).toBe(true);
  });
});
