import { describe, expect, it } from 'vitest';

import { readCsrfCookie } from '../src/lib/csrf-cookie.js';

describe('readCsrfCookie', () => {
  it('prefers the __Host- cookie', () => {
    expect(
      readCsrfCookie('authbase_csrf=insecure; __Host-authbase_csrf=secure-token; other=1'),
    ).toBe('secure-token');
  });

  it('falls back to the HTTP development cookie', () => {
    expect(readCsrfCookie('authbase_csrf=dev-token')).toBe('dev-token');
  });
});
