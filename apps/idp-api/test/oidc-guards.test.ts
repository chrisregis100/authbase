import { describe, expect, it } from 'vitest';

import { loadTestEnv } from './helpers.js';
import { keygripCookieHeader, readKeygripCookie, signKeygripCookie } from '../src/oidc/cookies.js';
import { buildDiscoveryDocument } from '../src/oidc/discovery.js';
import {
  authorizationErrorRedirect,
  evaluateAuthorizeGuards,
  resumeGuardAllows,
} from '../src/oidc/guards.js';
import { applyTrustedForwardedHeaders } from '../src/oidc/proxy.js';
import type { IncomingMessage } from 'node:http';

const env = loadTestEnv();
const secrets = env.cookieSigningSecrets;
const client = {
  clientId: 'demo-app-1',
  redirectUris: ['http://localhost:3001/api/auth/callback'],
  status: 'active' as const,
};

function authorizeParams(overrides: Record<string, string> = {}): URLSearchParams {
  return new URLSearchParams({
    response_type: 'code',
    client_id: 'demo-app-1',
    redirect_uri: 'http://localhost:3001/api/auth/callback',
    scope: 'openid profile',
    code_challenge: 'a'.repeat(43),
    code_challenge_method: 'S256',
    state: 'xyz',
    ...overrides,
  });
}

describe('OIDC discovery document', () => {
  it('matches specification 3.1 including query-only response modes', () => {
    const document = buildDiscoveryDocument('https://auth.authbase.local');
    expect(document.response_modes_supported).toEqual(['query']);
    expect(document.grant_types_supported).toEqual(['authorization_code', 'refresh_token']);
    expect(document.code_challenge_methods_supported).toEqual(['S256']);
    expect(document.authorization_endpoint).toBe('https://auth.authbase.local/oauth/authorize');
    expect(document.token_endpoint).toBe('https://auth.authbase.local/oauth/token');
    expect(document.userinfo_endpoint).toBe('https://auth.authbase.local/oauth/userinfo');
    expect(document.revocation_endpoint).toBe('https://auth.authbase.local/oauth/revoke');
    expect(document.end_session_endpoint).toBe('https://auth.authbase.local/oauth/logout');
  });
});

describe('A31 authorize guards', () => {
  it('rejects scope without openid as invalid_scope', () => {
    const result = evaluateAuthorizeGuards({
      params: authorizeParams({ scope: 'profile email' }),
      client,
      env,
    });
    expect(result).toMatchObject({ kind: 'redirect', error: 'invalid_scope' });
  });

  it('rejects a missing scope parameter as invalid_scope', () => {
    const params = authorizeParams();
    params.delete('scope');
    const result = evaluateAuthorizeGuards({
      params,
      client,
      env,
    });
    expect(result).toMatchObject({ kind: 'redirect', error: 'invalid_scope' });
  });

  it('rejects a duplicated scope parameter before the engine', () => {
    const params = authorizeParams();
    params.append('scope', 'profile');
    const result = evaluateAuthorizeGuards({
      params,
      client,
      env,
    });
    expect(result).toMatchObject({ kind: 'redirect', error: 'invalid_request' });
  });

  it('rejects response_mode=fragment as unsupported_response_mode', () => {
    const result = evaluateAuthorizeGuards({
      params: authorizeParams({ response_mode: 'fragment' }),
      client,
      env,
    });
    expect(result).toMatchObject({ kind: 'redirect', error: 'unsupported_response_mode' });
  });

  it('rejects a non-exact redirect_uri without redirecting to it', () => {
    const result = evaluateAuthorizeGuards({
      params: authorizeParams({
        redirect_uri: 'http://localhost:3001/api/auth/callback/',
      }),
      client,
      env,
    });
    expect(result).toEqual({ kind: 'error_page', error: 'invalid_redirect_uri' });
  });

  it('rejects a private-scheme redirect_uri under SEC-08', () => {
    const result = evaluateAuthorizeGuards({
      params: authorizeParams({ redirect_uri: 'com.example.app:/callback' }),
      client: { ...client, redirectUris: ['com.example.app:/callback'] },
      env,
    });
    expect(result).toEqual({ kind: 'error_page', error: 'invalid_redirect_uri' });
  });

  it('treats a disabled client as invalid_client', () => {
    const result = evaluateAuthorizeGuards({
      params: authorizeParams(),
      client: { ...client, status: 'disabled' },
      env,
    });
    expect(result).toEqual({ kind: 'error_page', error: 'invalid_client' });
  });

  it('appends iss on redirected authorize errors', () => {
    const location = authorizationErrorRedirect({
      redirectUri: client.redirectUris[0] ?? '',
      error: 'invalid_scope',
      state: 'xyz',
      issuer: env.issuer,
    });
    const url = new URL(location);
    expect(url.searchParams.get('error')).toBe('invalid_scope');
    expect(url.searchParams.get('state')).toBe('xyz');
    expect(url.searchParams.get('iss')).toBe(env.issuer);
  });
});

describe('E10 resume guard', () => {
  it('accepts matching signed interaction and resume cookies', () => {
    const uid = 'interaction-uid-1';
    const cookie = [
      keygripCookieHeader('__Host-authbase_interaction', uid, secrets),
      keygripCookieHeader('__Secure-authbase_resume', uid, secrets),
    ].join('; ');
    expect(
      resumeGuardAllows({
        uid,
        cookieHeader: cookie,
        cookieSecure: true,
        cookieSigningSecrets: secrets,
      }),
    ).toBe(true);
  });

  it('rejects a resume cookie from another interaction', () => {
    const cookie = [
      keygripCookieHeader('__Host-authbase_interaction', 'uid-a', secrets),
      keygripCookieHeader('__Secure-authbase_resume', 'uid-b', secrets),
    ].join('; ');
    expect(
      resumeGuardAllows({
        uid: 'uid-a',
        cookieHeader: cookie,
        cookieSecure: true,
        cookieSigningSecrets: secrets,
      }),
    ).toBe(false);
  });

  it('rejects a missing interaction cookie', () => {
    expect(
      resumeGuardAllows({
        uid: 'uid-a',
        cookieHeader: keygripCookieHeader('__Secure-authbase_resume', 'uid-a', secrets),
        cookieSecure: true,
        cookieSigningSecrets: secrets,
      }),
    ).toBe(false);
  });

  it('round-trips Keygrip signatures used by the engine', () => {
    const header = keygripCookieHeader('__Host-authbase_interaction', 'abc', secrets);
    expect(readKeygripCookie(header, '__Host-authbase_interaction', secrets)).toBe('abc');
    expect(
      readKeygripCookie(
        '__Host-authbase_interaction=abc; __Host-authbase_interaction.sig=forged',
        '__Host-authbase_interaction',
        secrets,
      ),
    ).toBeUndefined();
    expect(signKeygripCookie('__Host-authbase_interaction', 'abc', secrets[0] ?? '')).toHaveLength(
      27,
    );
  });
});

describe('SEC-16 forwarded header sanitization', () => {
  it('overwrites spoofed X-Forwarded-* with the resolved SEC-16 values', () => {
    const incoming = {
      headers: {
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'evil.example',
        'x-forwarded-for': '1.2.3.4',
        host: 'idp.internal',
      },
    } as unknown as IncomingMessage;
    applyTrustedForwardedHeaders(incoming, {
      proto: 'http',
      host: '127.0.0.1:4000',
      clientIp: '203.0.113.10',
    });
    expect(incoming.headers['x-forwarded-proto']).toBe('http');
    expect(incoming.headers['x-forwarded-host']).toBe('127.0.0.1:4000');
    expect(incoming.headers['x-forwarded-for']).toBe('203.0.113.10');
    expect(incoming.headers.host).toBe('127.0.0.1:4000');
  });
});
