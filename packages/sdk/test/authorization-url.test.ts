import { afterEach, describe, expect, it } from 'vitest';

import { computeS256CodeChallenge, createAuthBaseClient } from '../src/index.js';
import { CLIENT_ID, clientConfig, startMockOp } from './helpers.js';
import type { MockOp } from './helpers.js';

describe('authorization URL builder', () => {
  let op: MockOp | undefined;

  afterEach(async () => {
    await op?.close();
    op = undefined;
  });

  it('builds a query-mode PKCE S256 request that includes openid', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const request = await client.createAuthorizationUrl({
      prompt: 'login',
      loginHint: 'jane@example.test',
      uiLocales: 'fr',
      resource: 'https://api.example.test',
      maxAge: 60,
    });
    const url = new URL(request.url);
    expect(url.origin + url.pathname).toBe(`${op.issuer}/oauth/authorize`);
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('response_mode')).toBe('query');
    expect(url.searchParams.get('client_id')).toBe(CLIENT_ID);
    expect(url.searchParams.get('redirect_uri')).toBe(op.redirectUri);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toBe(
      computeS256CodeChallenge(request.codeVerifier),
    );
    expect(url.searchParams.get('scope')?.split(' ')).toContain('openid');
    expect(url.searchParams.get('state')).toBe(request.state);
    expect(url.searchParams.get('nonce')).toBe(request.nonce);
    expect(url.searchParams.get('prompt')).toBe('login');
    expect(url.searchParams.get('login_hint')).toBe('jane@example.test');
    expect(url.searchParams.get('ui_locales')).toBe('fr');
    expect(url.searchParams.get('resource')).toBe('https://api.example.test');
    expect(url.searchParams.get('max_age')).toBe('60');
  });

  it('refuses a scope set without openid', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    await expect(
      client.createAuthorizationUrl({ scopes: ['profile', 'email'] }),
    ).rejects.toMatchObject({ code: 'INVALID_SCOPE' });
  });

  it('refuses response_mode=fragment', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    await expect(client.createAuthorizationUrl({ responseMode: 'fragment' })).rejects.toMatchObject(
      {
        code: 'UNSUPPORTED_RESPONSE_MODE',
      },
    );
  });
});
