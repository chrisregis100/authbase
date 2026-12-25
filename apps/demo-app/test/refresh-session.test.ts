import { AuthBaseError } from '@authbase/sdk';
import type { AuthBaseClient, AuthBaseTokens, AuthBaseUserClaims } from '@authbase/sdk';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  clearSessionLoggedOut,
  markSessionLoggedOut,
  refreshDemoSession,
  resetRefreshStateForTests,
} from '../src/lib/refresh-session.js';

const USER: AuthBaseUserClaims = {
  sub: 'user-1',
  sid: 'session-1',
  authTime: 1_700_000_000,
};

function tokens(suffix: string): AuthBaseTokens {
  return {
    accessToken: `access-${suffix}`,
    idToken: `id-${suffix}`,
    refreshToken: `refresh-${suffix}`,
    tokenType: 'Bearer',
    expiresIn: 900,
    expiresAt: Math.floor(Date.now() / 1000) + 900,
    scope: 'openid profile email offline_access',
  };
}

function clientStub(overrides: Partial<AuthBaseClient> = {}): AuthBaseClient {
  return {
    discover: vi.fn(),
    createAuthorizationUrl: vi.fn(),
    handleCallback: vi.fn(),
    verifyIdToken: vi.fn().mockResolvedValue(USER),
    verifyAccessToken: vi.fn().mockResolvedValue({
      sub: USER.sub,
      sid: USER.sid,
      clientId: 'demo-app-1',
      scopes: ['openid'],
      exp: Math.floor(Date.now() / 1000) + 900,
    }),
    refreshTokens: vi.fn().mockResolvedValue(tokens('next')),
    fetchUserInfo: vi.fn(),
    revokeToken: vi.fn(),
    createLogoutUrl: vi.fn(),
    verifyLogoutToken: vi.fn(),
    ...overrides,
  };
}

afterEach(() => {
  resetRefreshStateForTests();
  vi.useRealTimers();
});

describe('refreshDemoSession', () => {
  it('reuses one in-flight refresh for the same rotating token', async () => {
    let resolveRefresh: ((value: AuthBaseTokens) => void) | undefined;
    const refreshTokens = vi.fn().mockImplementation(
      () =>
        new Promise<AuthBaseTokens>((resolve) => {
          resolveRefresh = resolve;
        }),
    );
    const client = clientStub({ refreshTokens });

    const first = refreshDemoSession({
      client,
      refreshToken: 'refresh-current',
      user: USER,
    });
    const second = refreshDemoSession({
      client,
      refreshToken: 'refresh-current',
      user: USER,
    });
    await Promise.resolve();
    resolveRefresh?.(tokens('next'));

    await expect(first).resolves.toMatchObject({ kind: 'ok' });
    await expect(second).resolves.toMatchObject({ kind: 'ok' });
    expect(refreshTokens).toHaveBeenCalledTimes(1);
  });

  it('keeps the session on a transient token endpoint failure', async () => {
    const client = clientStub({
      refreshTokens: vi
        .fn()
        .mockRejectedValue(
          new AuthBaseError('TOKEN_REQUEST_FAILED', 'Token endpoint request failed'),
        ),
    });

    await expect(
      refreshDemoSession({ client, refreshToken: 'refresh-current', user: USER }),
    ).resolves.toEqual({ kind: 'transient' });
  });

  it('returns invalid_grant only when the token endpoint rejects the grant', async () => {
    const client = clientStub({
      refreshTokens: vi
        .fn()
        .mockRejectedValue(
          new AuthBaseError(
            'TOKEN_REQUEST_FAILED',
            'Token endpoint rejected the request',
            'invalid_grant',
          ),
        ),
    });

    await expect(
      refreshDemoSession({ client, refreshToken: 'refresh-current', user: USER }),
    ).resolves.toEqual({ kind: 'invalid_grant' });
  });

  it('replays the rotated session when a late request reuses the previous refresh token', async () => {
    const refreshTokens = vi.fn().mockResolvedValue(tokens('next'));
    const client = clientStub({ refreshTokens });
    const first = await refreshDemoSession({
      client,
      refreshToken: 'refresh-current',
      user: USER,
    });
    const second = await refreshDemoSession({
      client,
      refreshToken: 'refresh-current',
      user: USER,
    });

    expect(first).toMatchObject({ kind: 'ok' });
    expect(second).toEqual(first);
    expect(refreshTokens).toHaveBeenCalledTimes(1);
  });

  it('clears the session when refresh rotates the token and ID-token verification fails', async () => {
    const client = clientStub({
      refreshTokens: vi
        .fn()
        .mockRejectedValue(new AuthBaseError('INVALID_ID_TOKEN', 'ID token verification failed')),
    });

    await expect(
      refreshDemoSession({ client, refreshToken: 'refresh-current', user: USER }),
    ).resolves.toEqual({ kind: 'invalid_grant' });
  });

  it('does not replay a rotated session after logout', async () => {
    const refreshTokens = vi.fn().mockResolvedValue(tokens('next'));
    const client = clientStub({ refreshTokens });
    await refreshDemoSession({
      client,
      refreshToken: 'refresh-current',
      user: USER,
    });
    markSessionLoggedOut(USER.sid, 'refresh-current');

    await expect(
      refreshDemoSession({ client, refreshToken: 'refresh-current', user: USER }),
    ).resolves.toEqual({ kind: 'invalid_grant' });
    expect(refreshTokens).toHaveBeenCalledTimes(1);
  });

  it('allows refresh after a fresh login clears the logout mark for the same sid', async () => {
    const refreshTokens = vi.fn().mockResolvedValue(tokens('fresh'));
    const client = clientStub({ refreshTokens });
    markSessionLoggedOut(USER.sid, 'refresh-current');
    clearSessionLoggedOut(USER.sid);

    await expect(
      refreshDemoSession({ client, refreshToken: 'refresh-new-login', user: USER }),
    ).resolves.toMatchObject({ kind: 'ok' });
    await expect(
      refreshDemoSession({ client, refreshToken: 'refresh-current', user: USER }),
    ).resolves.toEqual({ kind: 'invalid_grant' });
    expect(refreshTokens).toHaveBeenCalledTimes(1);
  });

  it('evicts unused replay entries after the grace window', async () => {
    vi.useFakeTimers();
    const refreshTokens = vi.fn().mockResolvedValue(tokens('next'));
    const client = clientStub({ refreshTokens });
    await refreshDemoSession({
      client,
      refreshToken: 'refresh-current',
      user: USER,
    });
    vi.advanceTimersByTime(30_001);
    await refreshDemoSession({
      client,
      refreshToken: 'refresh-other',
      user: USER,
    });
    await refreshDemoSession({
      client,
      refreshToken: 'refresh-current',
      user: USER,
    });

    expect(refreshTokens).toHaveBeenCalledTimes(3);
    vi.useRealTimers();
  });
});
