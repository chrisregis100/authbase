import { describe, expect, it } from 'vitest';

import { decryptCookieValue, sessionCookieName } from '@authbase/sdk/next';

import {
  buildSessionPayload,
  sessionEncryptionKey,
  writeSessionCookies,
} from '../src/lib/rp-session.js';

const SECRET = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';

describe('writeSessionCookies', () => {
  it('writes an SDK-compatible encrypted session cookie without exposing tokens in the name', () => {
    const payload = buildSessionPayload(
      {
        accessToken: 'access-token-value',
        idToken: 'id-token-value',
        refreshToken: 'refresh-token-value',
        tokenType: 'Bearer',
        expiresIn: 900,
        expiresAt: Math.floor(Date.now() / 1000) + 900,
        scope: 'openid profile email offline_access',
      },
      {
        sub: 'user-1',
        sid: 'session-1',
        authTime: Math.floor(Date.now() / 1000),
        email: 'user@authbase.local',
      },
      Math.floor(Date.now() / 1000),
    );
    const cookies = writeSessionCookies({
      requestUrl: 'http://localhost:3001/api/auth/refresh',
      cookiePrefix: 'demo_app_1_rp_',
      sessionSecret: SECRET,
      payload,
      cookieHeader: null,
    });
    const name = sessionCookieName('demo_app_1_rp_', 'http://localhost:3001/api/auth/refresh');
    const written = cookies.find(
      (cookie) => cookie.startsWith(`${name}=`) && !cookie.includes('Max-Age=0'),
    );
    expect(written).toBeDefined();
    expect(written).toContain('HttpOnly');
    expect(written).not.toContain('access-token-value');
    const value = written?.slice(name.length + 1).split(';')[0] ?? '';
    const plaintext = decryptCookieValue(value, sessionEncryptionKey(SECRET), name);
    expect(JSON.parse(plaintext)).toMatchObject({
      user: { sub: 'user-1', sid: 'session-1' },
    });
  });
});
