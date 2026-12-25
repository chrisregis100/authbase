import { describe, expect, it } from 'vitest';

import { CSRF_TTL_SEC } from '../src/http/cookies.js';
import {
  csrfTokensMatch,
  issueCsrfToken,
  originAllowed,
  parseCsrfToken,
} from '../src/services/csrf.js';
import { TEST_COOKIE_SECRET, TEST_ORIGIN } from './helpers.js';

describe('CSRF helpers', () => {
  it('issues an HMAC token bound to the session and accepts rotated secrets', () => {
    const issued = issueCsrfToken({
      secrets: [TEST_COOKIE_SECRET],
      sessionId: 'session-1',
      nowMs: 1_700_000_000_000,
    });
    const parsed = parseCsrfToken(issued.token, [
      'other-secret-that-is-long-enough',
      TEST_COOKIE_SECRET,
    ]);
    expect(parsed).toEqual({
      tokenId: issued.tokenId,
      sessionId: 'session-1',
      issuedAt: 1_700_000_000_000,
    });
    expect(issued.record.sessionId).toBe('session-1');
  });

  it('rejects a tampered token and a mismatched double-submit pair', () => {
    const issued = issueCsrfToken({ secrets: [TEST_COOKIE_SECRET] });
    expect(parseCsrfToken(`${issued.token}x`, [TEST_COOKIE_SECRET])).toBeUndefined();
    expect(csrfTokensMatch(issued.token, `${issued.token}x`)).toBe(false);
    expect(csrfTokensMatch(issued.token, issued.token)).toBe(true);
  });

  it('requires Origin or Referer to match AUTHBASE_PUBLIC_ORIGIN', () => {
    expect(originAllowed(TEST_ORIGIN, TEST_ORIGIN, undefined)).toBe(true);
    expect(originAllowed(TEST_ORIGIN, 'https://evil.example', TEST_ORIGIN)).toBe(false);
    expect(originAllowed(TEST_ORIGIN, undefined, `${TEST_ORIGIN}/login`)).toBe(true);
    expect(originAllowed(TEST_ORIGIN, undefined, undefined)).toBe(false);
  });

  it('keeps the CSRF cookie lifetime aligned with token TTL', () => {
    expect(CSRF_TTL_SEC).toBe(60 * 60);
  });
});
