import { readFile } from 'node:fs/promises';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { loadConformanceConfig } from '../src/config.js';
import { authorize, authorizeQuery, completeAuthorization, exchangeCode } from '../src/flow.js';
import { basicAuth, fetchManual, locationOf } from '../src/http.js';
import {
  issueCsrf,
  login,
  mutationHeaders,
  originHeaders,
  registerAndVerify,
  resetRateLimits,
} from '../src/idp.js';
import { waitForMailpitMessage } from '../src/mailpit.js';
import { createPkcePair, randomState } from '../src/pkce.js';

const config = loadConformanceConfig();
const PASSWORD = 'violet-orbit-lantern-92';

describe.skipIf(!config.enabled)('Phase 1 OIDC conformance', () => {
  beforeEach(async () => {
    await resetRateLimits(config);
  });

  afterEach(async () => {
    await resetRateLimits(config);
  });

  it('serves discovery 3.1 and public JWKS', async () => {
    const discovery = await fetch(`${config.idpOrigin}/.well-known/openid-configuration`);
    expect(discovery.status).toBe(200);
    expect(discovery.headers.get('cache-control')).toBe('public, max-age=3600');
    const document = (await discovery.json()) as Record<string, unknown>;
    expect(document.issuer).toBe(config.publicOrigin);
    expect(document.response_types_supported).toEqual(['code']);
    expect(document.response_modes_supported).toEqual(['query']);
    expect(document.grant_types_supported).toEqual(['authorization_code', 'refresh_token']);
    expect(document.code_challenge_methods_supported).toEqual(['S256']);
    expect(document.authorization_response_iss_parameter_supported).toBe(true);

    const jwks = await fetch(`${config.idpOrigin}/.well-known/jwks.json`);
    expect(jwks.status).toBe(200);
    const body = (await jwks.json()) as { keys: Array<Record<string, unknown>> };
    expect(body.keys.length).toBeGreaterThan(0);
    for (const key of body.keys) {
      expect(key).not.toHaveProperty('d');
      expect(key.use).toBe('sig');
    }
  });

  it('completes authorize, PKCE token, userinfo, refresh and RP logout', async () => {
    const issued = await completeAuthorization({
      config,
      email: config.userEmail,
      password: config.userPassword,
    });
    const tokenResponse = await exchangeCode({
      config,
      code: issued.code,
      verifier: issued.pkce.verifier,
    });
    expect(tokenResponse.status).toBe(200);
    expect(tokenResponse.headers.get('cache-control')).toBe('no-store');
    const tokens = (await tokenResponse.json()) as {
      access_token: string;
      refresh_token?: string;
      id_token: string;
      token_type: string;
    };
    expect(tokens.token_type).toBe('Bearer');
    expect(tokens.refresh_token).toEqual(expect.any(String));

    const userinfo = await fetch(`${config.idpOrigin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userinfo.status).toBe(200);
    expect(userinfo.headers.get('cache-control')).toBe('no-store');
    const claims = (await userinfo.json()) as { sub: string; email?: string };
    expect(claims.sub.length).toBeGreaterThan(0);
    expect(claims.email).toBe(config.userEmail);

    const refreshed = await fetch(`${config.idpOrigin}/oauth/token`, {
      method: 'POST',
      headers: {
        authorization: basicAuth(config.demoApp1ClientId, config.demoApp1ClientSecret),
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokens.refresh_token ?? '',
      }),
    });
    expect(refreshed.status).toBe(200);
    const rotated = (await refreshed.json()) as { refresh_token?: string; access_token: string };
    expect(rotated.refresh_token).toEqual(expect.any(String));
    expect(rotated.refresh_token).not.toBe(tokens.refresh_token);

    const logout = await fetchManual(
      `${config.idpOrigin}/oauth/logout?${new URLSearchParams({
        id_token_hint: tokens.id_token,
        post_logout_redirect_uri: 'http://localhost:3001',
        state: 'logout-state',
      }).toString()}`,
      { jar: issued.jar, headers: originHeaders(config) },
    );
    expect(logout.status).toBeGreaterThanOrEqual(300);
    expect(logout.status).toBeLessThan(400);
    const logoutLocation = locationOf(logout, config.idpOrigin);
    expect(logoutLocation.origin + logoutLocation.pathname).toBe('http://localhost:3001/');
    expect(logoutLocation.searchParams.get('state')).toBe('logout-state');
  });

  it('refuses missing PKCE and code_challenge_method=plain', async () => {
    const pkce = createPkcePair();
    const missing = await authorize({
      config,
      query: authorizeQuery({
        clientId: config.demoApp1ClientId,
        redirectUri: config.demoApp1RedirectUri,
        challenge: pkce.challenge,
        state: randomState(),
        omit: ['code_challenge'],
      }),
    });
    expect(locationOf(missing, config.idpOrigin).searchParams.get('error')).toBe('invalid_request');

    const plain = await authorize({
      config,
      query: authorizeQuery({
        clientId: config.demoApp1ClientId,
        redirectUri: config.demoApp1RedirectUri,
        challenge: 'plain-challenge-value',
        state: randomState(),
        extra: { code_challenge_method: 'plain' },
      }),
    });
    expect(locationOf(plain, config.idpOrigin).searchParams.get('error')).toBe('invalid_request');
  });

  it('refuses scope without openid as invalid_scope and fragment as unsupported_response_mode', async () => {
    const pkce = createPkcePair();
    const noOpenid = await authorize({
      config,
      query: authorizeQuery({
        clientId: config.demoApp1ClientId,
        redirectUri: config.demoApp1RedirectUri,
        challenge: pkce.challenge,
        state: randomState(),
        scope: 'profile email',
      }),
    });
    const noOpenidLocation = locationOf(noOpenid, config.idpOrigin);
    expect(noOpenidLocation.searchParams.get('error')).toBe('invalid_scope');
    expect(noOpenidLocation.searchParams.get('iss')).toBe(config.publicOrigin);
    expect(noOpenidLocation.pathname).toBe('/api/auth/callback');

    const fragment = await authorize({
      config,
      query: authorizeQuery({
        clientId: config.demoApp1ClientId,
        redirectUri: config.demoApp1RedirectUri,
        challenge: pkce.challenge,
        state: randomState(),
        extra: { response_mode: 'fragment' },
      }),
    });
    expect(locationOf(fragment, config.idpOrigin).searchParams.get('error')).toBe(
      'unsupported_response_mode',
    );
  });

  it('refuses a non-exact redirect_uri and a private URI scheme without redirecting to it', async () => {
    const pkce = createPkcePair();
    const mismatch = await authorize({
      config,
      query: authorizeQuery({
        clientId: config.demoApp1ClientId,
        redirectUri: `${config.demoApp1RedirectUri}/`,
        challenge: pkce.challenge,
        state: randomState(),
      }),
    });
    const mismatchLocation = mismatch.headers.get('location') ?? '';
    expect(mismatchLocation).toContain('/error?error=invalid_redirect_uri');
    expect(mismatchLocation).not.toContain('localhost:3001');

    const privateScheme = await authorize({
      config,
      query: authorizeQuery({
        clientId: config.demoApp1ClientId,
        redirectUri: 'com.example.app:/callback',
        challenge: pkce.challenge,
        state: randomState(),
      }),
    });
    expect(privateScheme.headers.get('location') ?? '').toContain(
      '/error?error=invalid_redirect_uri',
    );
  });

  it('refuses a private URI scheme at client registration', async () => {
    const session = await login({
      config,
      email: config.adminEmail,
      password: config.adminPassword,
    });
    expect(session.response.status).toBe(200);
    const csrf = await issueCsrf(config, session.jar);
    const created = await fetchManual(`${config.idpOrigin}/api/v1/admin/clients`, {
      method: 'POST',
      jar: csrf.jar,
      headers: mutationHeaders(config, csrf.token),
      body: JSON.stringify({
        name: 'Private Scheme Client',
        clientType: 'confidential',
        redirectUris: ['com.example.app:/callback'],
        allowedScopes: ['openid'],
        grantTypes: ['authorization_code'],
      }),
    });
    expect(created.status).toBe(400);
    expect(await created.json()).toMatchObject({ code: 'INVALID_REDIRECT_URI' });
  });

  it('rejects a replayed authorization code and a wrong PKCE verifier', async () => {
    const issued = await completeAuthorization({
      config,
      email: config.userEmail,
      password: config.userPassword,
    });
    const wrong = await exchangeCode({
      config,
      code: issued.code,
      verifier: 'w'.repeat(43),
    });
    expect(wrong.status).toBe(400);
    expect(await wrong.json()).toMatchObject({ error: 'invalid_grant' });

    const issuedAgain = await completeAuthorization({
      config,
      email: config.userEmail,
      password: config.userPassword,
    });
    const first = await exchangeCode({
      config,
      code: issuedAgain.code,
      verifier: issuedAgain.pkce.verifier,
    });
    expect(first.status).toBe(200);
    const replay = await exchangeCode({
      config,
      code: issuedAgain.code,
      verifier: issuedAgain.pkce.verifier,
    });
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });
  });

  it('rejects POST without CSRF as 403', async () => {
    const response = await fetch(`${config.idpOrigin}/api/v1/auth/login`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: config.publicOrigin,
      },
      body: JSON.stringify({
        email: config.userEmail,
        password: config.userPassword,
      }),
    });
    expect(response.status).toBe(403);
  });

  it('sets X-Frame-Options DENY and Cache-Control no-store on authorize', async () => {
    const pkce = createPkcePair();
    const response = await authorize({
      config,
      query: authorizeQuery({
        clientId: config.demoApp1ClientId,
        redirectUri: config.demoApp1RedirectUri,
        challenge: pkce.challenge,
        state: randomState(),
      }),
    });
    expect(response.headers.get('x-frame-options')).toBe('DENY');
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.get('referrer-policy')).toBe('no-referrer');
  });

  it('ignores X-Forwarded-For from an untrusted TCP peer', async () => {
    const spoofed = await login({
      config,
      email: config.userEmail,
      password: config.userPassword,
      extraHeaders: { 'x-forwarded-for': '1.2.3.4' },
    });
    expect(spoofed.response.status).toBe(200);
    const sessions = await fetchManual(`${config.idpOrigin}/api/v1/account/sessions`, {
      jar: spoofed.jar,
      headers: originHeaders(config),
    });
    expect(sessions.status).toBe(200);
    const body = (await sessions.json()) as {
      items: Array<{ isCurrent: boolean; ipAddress: string | null }>;
    };
    const current = body.items.find((item) => item.isCurrent);
    expect(current?.ipAddress).not.toBe('1.2.3.4');
    expect(current?.ipAddress === '127.0.0.1' || current?.ipAddress === '::1').toBe(true);
  });

  it('returns generic 401 on lockout and sends the A28 email', async () => {
    const email = `lockout-${String(Date.now())}@example.com`;
    await registerAndVerify({
      config,
      email,
      password: PASSWORD,
      name: 'Lockout User',
    });

    const unknown = await login({
      config,
      email: 'nobody-lockout@example.com',
      password: PASSWORD,
    });
    expect(unknown.response.status).toBe(401);
    const unknownBody = stripRequestId(unknown.body);

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const failed = await login({
        config,
        email,
        password: 'wrong-password-value',
      });
      expect(failed.response.status).toBe(401);
      expect(stripRequestId(failed.body)).toEqual(unknownBody);
    }

    const locked = await login({
      config,
      email,
      password: PASSWORD,
    });
    expect(locked.response.status).toBe(401);
    expect(locked.response.headers.get('retry-after')).toBeNull();
    expect(stripRequestId(locked.body)).toEqual(unknownBody);

    const message = await waitForMailpitMessage({
      mailpitOrigin: config.mailpitOrigin,
      to: email,
      subjectIncludes: 'Alerte de sécurité',
      timeoutMs: 15_000,
    });
    const text = `${message.Subject}\n${message.Text}\n${message.HTML}`.toLowerCase();
    expect(text).toMatch(/verrouill/);
    expect(text).toMatch(/attend|réinitialis|reinitialis/);
  });

  it('redacts secrets from IdP pino logs', async () => {
    if (config.logFile === undefined) {
      throw new Error('AUTHBASE_IDP_LOG_FILE is required for the pino redaction gate');
    }
    const secretPassword = config.userPassword;
    await login({
      config,
      email: config.userEmail,
      password: secretPassword,
    });
    const issued = await completeAuthorization({
      config,
      email: config.userEmail,
      password: secretPassword,
    });
    const tokens = await exchangeCode({
      config,
      code: issued.code,
      verifier: issued.pkce.verifier,
    });
    const body = (await tokens.json()) as { access_token: string; refresh_token?: string };
    await delay(300);
    const logs = await readFile(config.logFile, 'utf8');
    expect(logs).not.toContain(secretPassword);
    expect(logs).not.toContain(body.access_token);
    if (body.refresh_token !== undefined) {
      expect(logs).not.toContain(body.refresh_token);
    }
    expect(logs).not.toContain(config.demoApp1ClientSecret);
  });
});

function stripRequestId(body: unknown): unknown {
  if (typeof body !== 'object' || body === null) {
    return body;
  }
  const { requestId: _requestId, ...rest } = body as Record<string, unknown>;
  return rest;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
