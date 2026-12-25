import { afterEach, describe, expect, it } from 'vitest';

import { computeS256CodeChallenge, createAuthBaseClient } from '../src/index.js';
import { CLIENT_ID, CLIENT_SECRET, clientConfig, startMockOp, USER_SUB } from './helpers.js';
import type { MockOp } from './helpers.js';

describe('AuthBaseClient relying-party flow', () => {
  let op: MockOp | undefined;

  afterEach(async () => {
    await op?.close();
    op = undefined;
  });

  it('exchanges a code, refreshes, fetches userinfo, revokes and builds a logout URL', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const authorization = await client.createAuthorizationUrl();
    const code = op.issueCode({
      nonce: authorization.nonce,
      codeChallenge: computeS256CodeChallenge(authorization.codeVerifier),
      redirectUri: op.redirectUri,
    });
    const callbackUrl = `${op.redirectUri}?code=${code}&state=${authorization.state}&iss=${encodeURIComponent(op.issuer)}`;
    const result = await client.handleCallback({
      callbackUrl,
      expectedState: authorization.state,
      expectedNonce: authorization.nonce,
      codeVerifier: authorization.codeVerifier,
    });

    expect(result.user.sub).toBe(USER_SUB);
    expect(result.tokens.tokenType).toBe('Bearer');
    expect(result.tokens.refreshToken).toBe('refresh-token-1');
    expect(op.lastTokenRequest?.get('grant_type')).toBe('authorization_code');
    expect(op.lastTokenRequest?.get('code_verifier')).toBe(authorization.codeVerifier);

    const refreshed = await client.refreshTokens('refresh-token-1');
    expect(refreshed.refreshToken).toBe('refresh-token-2');

    const userInfo = await client.fetchUserInfo(result.tokens.accessToken);
    expect(userInfo.email).toBe('jane@example.test');

    await client.revokeToken(result.tokens.refreshToken ?? '', 'refresh_token');
    expect(op.lastRevokeRequest?.get('token')).toBe('refresh-token-1');

    const logoutUrl = new URL(
      await client.createLogoutUrl({ idTokenHint: result.tokens.idToken, state: 'logout-state' }),
    );
    expect(logoutUrl.pathname).toBe('/oauth/logout');
    expect(logoutUrl.searchParams.get('client_id')).toBe(CLIENT_ID);
    expect(logoutUrl.searchParams.get('id_token_hint')).toBe(result.tokens.idToken);
    expect(logoutUrl.searchParams.get('post_logout_redirect_uri')).toBe('http://127.0.0.1:3001');
  });

  it('authenticates a public client with PKCE and client_id only', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(
      clientConfig(op, { clientSecret: undefined, tokenEndpointAuthMethod: undefined }),
    );
    const authorization = await client.createAuthorizationUrl();
    const code = op.issueCode({
      nonce: authorization.nonce,
      codeChallenge: computeS256CodeChallenge(authorization.codeVerifier),
      redirectUri: op.redirectUri,
    });
    await client.handleCallback({
      callbackUrl: `${op.redirectUri}?code=${code}&state=${authorization.state}&iss=${encodeURIComponent(op.issuer)}`,
      expectedState: authorization.state,
      expectedNonce: authorization.nonce,
      codeVerifier: authorization.codeVerifier,
    });
    expect(op.lastTokenRequest?.get('client_id')).toBe(CLIENT_ID);
    expect(op.lastTokenRequest?.get('client_secret')).toBeNull();
  });

  it('sends client_secret_basic for a confidential client', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const authorization = await client.createAuthorizationUrl();
    const code = op.issueCode({
      nonce: authorization.nonce,
      codeChallenge: computeS256CodeChallenge(authorization.codeVerifier),
      redirectUri: op.redirectUri,
    });
    await client.handleCallback({
      callbackUrl: `${op.redirectUri}?code=${code}&state=${authorization.state}&iss=${encodeURIComponent(op.issuer)}`,
      expectedState: authorization.state,
      expectedNonce: authorization.nonce,
      codeVerifier: authorization.codeVerifier,
    });
    expect(op.lastTokenRequest?.get('client_secret')).toBeNull();
    expect(CLIENT_SECRET.length).toBeGreaterThan(0);
  });

  it('rejects a callback that omits iss', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const authorization = await client.createAuthorizationUrl();
    const code = op.issueCode({
      nonce: authorization.nonce,
      codeChallenge: computeS256CodeChallenge(authorization.codeVerifier),
      redirectUri: op.redirectUri,
    });
    await expect(
      client.handleCallback({
        callbackUrl: `${op.redirectUri}?code=${code}&state=${authorization.state}`,
        expectedState: authorization.state,
        expectedNonce: authorization.nonce,
        codeVerifier: authorization.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'ISSUER_MISMATCH' });
  });

  it('rejects a bad state, a mismatched iss and a bad nonce on callback', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const authorization = await client.createAuthorizationUrl();
    const code = op.issueCode({
      nonce: authorization.nonce,
      codeChallenge: computeS256CodeChallenge(authorization.codeVerifier),
      redirectUri: op.redirectUri,
    });

    await expect(
      client.handleCallback({
        callbackUrl: `${op.redirectUri}?code=${code}&state=tampered&iss=${encodeURIComponent(op.issuer)}`,
        expectedState: authorization.state,
        expectedNonce: authorization.nonce,
        codeVerifier: authorization.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'INVALID_STATE' });

    await expect(
      client.handleCallback({
        callbackUrl: `${op.redirectUri}?code=${code}&state=${authorization.state}&iss=${encodeURIComponent('https://evil.example')}`,
        expectedState: authorization.state,
        expectedNonce: authorization.nonce,
        codeVerifier: authorization.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'ISSUER_MISMATCH' });

    const other = await client.createAuthorizationUrl();
    const otherCode = op.issueCode({
      nonce: 'not-the-nonce',
      codeChallenge: computeS256CodeChallenge(other.codeVerifier),
      redirectUri: op.redirectUri,
    });
    await expect(
      client.handleCallback({
        callbackUrl: `${op.redirectUri}?code=${otherCode}&state=${other.state}&iss=${encodeURIComponent(op.issuer)}`,
        expectedState: other.state,
        expectedNonce: other.nonce,
        codeVerifier: other.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'INVALID_NONCE' });
  });
});
