import { serve } from '@hono/node-server';
import { CSRF_HEADER_NAME, GENERATED_CLIENT_SECRET_PATTERN } from '@authbase/contracts';
import {
  computeS256CodeChallenge,
  createMasterKeyring,
  encryptAtRest,
  generateSigningKey,
  hashClientSecret,
  signingKeyAad,
} from '@authbase/crypto';
import { newId, oauthClients, signingKeys, users } from '@authbase/db';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  TEST_ORIGIN,
  TEST_PASSWORD,
  TEST_PEPPER,
  closeTrackedAuthHarnesses,
  cookieHeader,
  createAuthHarness,
  probeAuthInfra,
  resetAuthRedis,
  type AuthHarness,
} from './helpers.js';

const infraAvailable = await probeAuthInfra();
const REDIRECT_URI = 'http://localhost:3001/api/auth/callback';
const CLIENT_ID = 'demo-app-1';
const CLIENT_SECRET_FIXTURE = 'oidc-test-client-secret-value-01';

describe.skipIf(!infraAvailable)('OIDC interactions and admin APIs', () => {
  let harness: AuthHarness;
  let origin: string;
  let closeServer: () => Promise<void>;

  beforeAll(async () => {
    harness = await createAuthHarness(
      {
        TRUST_PROXY: 'true',
        TRUSTED_PROXY_PEERS: '127.0.0.1',
      },
      { remoteAddress: '127.0.0.1' },
    );
    const started = await listen(harness);
    origin = started.origin;
    closeServer = started.close;
  });

  beforeEach(async () => {
    await resetInteractionTables(harness);
    await resetAuthRedis(harness.redis, harness.env.redisKeyPrefix);
    harness.logs.splice(0, harness.logs.length);
    await seedOidcFixtures(harness);
  });

  afterAll(async () => {
    await closeServer();
    await closeTrackedAuthHarnesses();
  });

  it('rejects an interaction cookie mismatch before password verification and lockout', async () => {
    const user = await seedUser(harness, { email: 'lockout@example.com', verified: true });
    const started = await startAuthorize(origin);
    const csrf = await issueCsrf(origin);
    const mismatched = await postJson(
      origin,
      `/api/v1/interactions/${started.uid}/login`,
      csrf,
      { email: user.email, password: 'wrong-password-value' },
      {
        cookie: replaceCookie(
          cookieHeaderFrom(started.cookies, csrf.cookie),
          '__Host-authbase_interaction',
          'otherInteractionUidValue',
        ),
      },
    );
    expect(mismatched.status).toBe(404);
    expect(await mismatched.json()).toMatchObject({ code: 'INTERACTION_NOT_FOUND' });
    const attempts = await harness.database.pool.query<{ failed_login_attempts: number }>(
      'SELECT failed_login_attempts FROM users WHERE id = $1',
      [user.id],
    );
    expect(attempts.rows[0]?.failed_login_attempts).toBe(0);
  });

  it('completes login, consent and authorize, then abort returns access_denied', async () => {
    const user = await seedUser(harness, { email: 'alice@example.com', verified: true });
    const started = await startAuthorize(origin);
    let cookies = cookieHeaderFrom(started.cookies);
    const csrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(csrf.response, cookies);

    const details = await fetch(`${origin}/api/v1/interactions/${started.uid}`, {
      headers: proxyHeaders({ cookie: cookies }),
    });
    expect(details.status).toBe(200);
    const detailsBody = (await details.json()) as {
      prompt: { name: string };
      client: { clientId: string; name: string };
      requestedScopes: Array<{ name: string }>;
    };
    expect(detailsBody.prompt.name).toBe('login');
    expect(detailsBody.client.clientId).toBe(CLIENT_ID);
    expect(detailsBody.client.name).toBe('Demo App 1');
    expect(JSON.stringify(detailsBody)).not.toContain('clientSecret');
    expect(JSON.stringify(detailsBody)).not.toContain(CLIENT_SECRET_FIXTURE);

    const login = await postJson(
      origin,
      `/api/v1/interactions/${started.uid}/login`,
      { token: csrf.token, cookie: cookies },
      { email: user.email, password: TEST_PASSWORD },
    );
    expect(login.status).toBe(200);
    expect(await login.json()).toEqual({
      status: 'redirect',
      redirectTo: `/oauth/authorize/${started.uid}`,
    });
    cookies = cookieHeader(login, cookies);
    const rebound = await issueCsrf(origin, cookies);
    cookies = cookieHeader(rebound.response, cookies);

    const afterLogin = await resumeAuthorize(origin, started.uid, cookies);
    expect(afterLogin.headers.get('location') ?? '').toMatch(/\/consent\?interaction=/);
    cookies = cookieHeader(afterLogin, cookies);
    const consentUid = new URL(afterLogin.headers.get('location') ?? '', origin).searchParams.get(
      'interaction',
    );
    expect(consentUid).toBeTruthy();

    const consentDetails = await fetch(`${origin}/api/v1/interactions/${consentUid ?? ''}`, {
      headers: proxyHeaders({ cookie: cookies }),
    });
    expect(consentDetails.status).toBe(200);
    const consentBody = (await consentDetails.json()) as { prompt: { name: string } };
    expect(consentBody.prompt.name).toBe('consent');

    const consentCsrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(consentCsrf.response, cookies);
    const consent = await postJson(
      origin,
      `/api/v1/interactions/${consentUid ?? ''}/consent`,
      { token: consentCsrf.token, cookie: cookies },
      { approvedScopes: ['openid', 'profile'] },
    );
    expect(consent.status).toBe(200);
    cookies = cookieHeader(consent, cookies);

    const granted = await resumeAuthorize(origin, consentUid ?? '', cookies);
    const grantedLocation = granted.headers.get('location') ?? '';
    expect(grantedLocation).toContain(REDIRECT_URI);
    expect(new URL(grantedLocation).searchParams.get('code')).toBeTruthy();

    const abortStart = await startAuthorize(origin);
    cookies = cookieHeaderFrom(abortStart.cookies);
    const abortCsrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(abortCsrf.response, cookies);
    const abort = await postJson(
      origin,
      `/api/v1/interactions/${abortStart.uid}/abort`,
      { token: abortCsrf.token, cookie: cookies },
      {},
    );
    expect(abort.status).toBe(200);
    cookies = cookieHeader(abort, cookies);
    const aborted = await resumeAuthorize(origin, abortStart.uid, cookies);
    const abortLocation = aborted.headers.get('location') ?? '';
    expect(new URL(abortLocation).searchParams.get('error')).toBe('access_denied');

    const audits = await harness.database.pool.query<{ event_type: string }>(
      `SELECT event_type FROM audit_logs WHERE event_type IN ('auth.login_success', 'consent.granted', 'oidc.authorize_denied')`,
    );
    const types = audits.rows.map((row) => row.event_type);
    expect(types).toContain('auth.login_success');
    expect(types).toContain('consent.granted');
    expect(types).toContain('oidc.authorize_denied');
    expect(harness.logs.join('\n')).not.toContain(TEST_PASSWORD);
  });

  it('returns 401 then 403 for admin routes and hides client secrets after create', async () => {
    const unauthenticated = await fetch(`${origin}/api/v1/admin/clients`, {
      headers: proxyHeaders(),
    });
    expect(unauthenticated.status).toBe(401);

    const user = await seedUser(harness, {
      email: 'user@example.com',
      verified: true,
      role: 'user',
    });
    const userSession = await loginPortal(origin, user.email);
    const forbidden = await fetch(`${origin}/api/v1/admin/clients`, {
      headers: proxyHeaders({ cookie: userSession.cookie }),
    });
    expect(forbidden.status).toBe(403);
    expect(await forbidden.json()).toMatchObject({ code: 'FORBIDDEN' });

    const logsForbidden = await fetch(`${origin}/api/v1/admin/audit-logs`, {
      headers: proxyHeaders({ cookie: userSession.cookie }),
    });
    expect(logsForbidden.status).toBe(403);

    const admin = await seedUser(harness, {
      email: 'admin@example.com',
      verified: true,
      role: 'admin',
    });
    const adminSession = await loginPortal(origin, admin.email);
    const created = await postJson(origin, '/api/v1/admin/clients', adminSession, {
      name: 'Console App',
      clientType: 'confidential',
      redirectUris: ['https://app.example.com/callback'],
      allowedScopes: ['openid', 'profile'],
      grantTypes: ['authorization_code'],
    });
    expect(created.status).toBe(201);
    const createdBody = (await created.json()) as {
      client: { id: string; clientId: string };
      clientSecret?: string;
    };
    expect(createdBody.clientSecret).toMatch(GENERATED_CLIENT_SECRET_PATTERN);
    expect(JSON.stringify(createdBody.client)).not.toContain('clientSecret');
    expect(JSON.stringify(createdBody.client)).not.toContain('client_secret');

    const listed = await fetch(`${origin}/api/v1/admin/clients`, {
      headers: proxyHeaders({ cookie: adminSession.cookie }),
    });
    expect(listed.status).toBe(200);
    const listedBody = (await listed.json()) as { items: Array<Record<string, unknown>> };
    expect(JSON.stringify(listedBody)).not.toContain(createdBody.clientSecret ?? 'missing');
    expect(listedBody.items.some((item) => 'clientSecretHash' in item)).toBe(false);

    const fetched = await fetch(`${origin}/api/v1/admin/clients/${createdBody.client.id}`, {
      headers: proxyHeaders({ cookie: adminSession.cookie }),
    });
    expect(fetched.status).toBe(200);
    const fetchedBody = (await fetched.json()) as { client: Record<string, unknown> };
    expect(fetchedBody.client).not.toHaveProperty('clientSecret');
    expect(fetchedBody.client).not.toHaveProperty('clientSecretHash');

    const privateScheme = await postJson(origin, '/api/v1/admin/clients', adminSession, {
      name: 'Native App',
      clientType: 'public',
      redirectUris: ['com.example.app:/callback'],
      allowedScopes: ['openid'],
      grantTypes: ['authorization_code'],
    });
    expect(privateScheme.status).toBe(400);
    expect(await privateScheme.json()).toMatchObject({ code: 'INVALID_REDIRECT_URI' });

    const rotated = await postJson(
      origin,
      `/api/v1/admin/clients/${createdBody.client.id}/rotate-secret`,
      adminSession,
      {},
    );
    expect(rotated.status).toBe(200);
    const rotatedBody = (await rotated.json()) as { clientSecret: string };
    expect(rotatedBody.clientSecret).toMatch(GENERATED_CLIENT_SECRET_PATTERN);
    expect(rotatedBody.clientSecret).not.toBe(createdBody.clientSecret);

    const disabled = await patchJson(
      origin,
      `/api/v1/admin/clients/${createdBody.client.id}`,
      adminSession,
      { status: 'disabled', revokeActiveTokens: true },
    );
    expect(disabled.status).toBe(200);

    const csrfRejected = await fetch(`${origin}/api/v1/admin/clients`, {
      method: 'POST',
      headers: proxyHeaders({
        cookie: adminSession.cookie,
        'content-type': 'application/json',
      }),
      body: JSON.stringify({
        name: 'No CSRF',
        clientType: 'public',
        redirectUris: ['https://app.example.com/callback'],
        allowedScopes: ['openid'],
        grantTypes: ['authorization_code'],
      }),
    });
    expect(csrfRejected.status).toBe(403);
    expect(await csrfRejected.json()).toMatchObject({ code: 'CSRF_INVALID' });

    const logs = await fetch(
      `${origin}/api/v1/admin/audit-logs?eventType=admin.client_created&limit=10`,
      { headers: proxyHeaders({ cookie: adminSession.cookie }) },
    );
    expect(logs.status).toBe(200);
    const logsBody = (await logs.json()) as {
      items: Array<{ eventType: string }>;
      pageInfo: { hasMore: boolean };
    };
    expect(logsBody.items.length).toBeGreaterThan(0);
    expect(logsBody.items.every((item) => item.eventType === 'admin.client_created')).toBe(true);
    expect(harness.logs.join('\n')).not.toContain(createdBody.clientSecret ?? 'missing-secret');
    expect(harness.logs.join('\n')).not.toContain(rotatedBody.clientSecret);
  });
});

interface CsrfContext {
  readonly token: string;
  readonly cookie: string;
  readonly response: Response;
}

async function seedUser(
  harness: AuthHarness,
  input: { email: string; verified: boolean; role?: 'user' | 'admin' },
): Promise<{ id: string; email: string }> {
  const passwordHash = await harness.runtime.crypto.hash(
    TEST_PASSWORD,
    harness.runtime.configuredMemoryCostKiB,
  );
  const id = newId();
  await harness.database.db.insert(users).values({
    id,
    email: input.email,
    passwordHash,
    name: 'Test User',
    role: input.role ?? 'user',
    status: 'active',
    emailVerifiedAt: input.verified ? new Date() : null,
  });
  return { id, email: input.email };
}

async function startAuthorize(origin: string): Promise<{ uid: string; cookies: string[] }> {
  const response = await fetch(`${origin}/oauth/authorize?${authorizeQuery().toString()}`, {
    redirect: 'manual',
    headers: proxyHeaders(),
  });
  const location = response.headers.get('location') ?? '';
  const uid = new URL(location, origin).searchParams.get('interaction');
  if (uid === null) {
    throw new Error(`authorize did not create an interaction: ${location}`);
  }
  return { uid, cookies: response.headers.getSetCookie() };
}

async function resumeAuthorize(origin: string, uid: string, cookie: string): Promise<Response> {
  return fetch(`${origin}/oauth/authorize/${uid}`, {
    redirect: 'manual',
    headers: proxyHeaders({ cookie }),
  });
}

function authorizeQuery(): URLSearchParams {
  const verifier = 'v'.repeat(43);
  return new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: 'openid profile',
    code_challenge: computeS256CodeChallenge(verifier),
    code_challenge_method: 'S256',
    state: 'state-1',
    nonce: 'nonce-1',
  });
}

async function issueCsrf(origin: string, cookie = ''): Promise<CsrfContext> {
  const response = await fetch(`${origin}/api/v1/auth/csrf`, {
    headers: proxyHeaders(cookie.length > 0 ? { cookie } : {}),
  });
  const body = (await response.json()) as { csrfToken: string };
  return { token: body.csrfToken, cookie: cookieHeader(response, cookie), response };
}

async function loginPortal(
  origin: string,
  email: string,
): Promise<{ token: string; cookie: string }> {
  const csrf = await issueCsrf(origin);
  const login = await postJson(origin, '/api/v1/auth/login', csrf, {
    email,
    password: TEST_PASSWORD,
  });
  expect(login.status).toBe(200);
  const cookie = cookieHeader(login, csrf.cookie);
  const rebound = await issueCsrf(origin, cookie);
  return { token: rebound.token, cookie: cookieHeader(rebound.response, cookie) };
}

async function postJson(
  origin: string,
  path: string,
  csrf: { token: string; cookie: string },
  body: unknown,
  extra: Record<string, string> = {},
): Promise<Response> {
  return fetch(`${origin}${path}`, {
    method: 'POST',
    headers: proxyHeaders({
      'content-type': 'application/json',
      origin: TEST_ORIGIN,
      cookie: extra.cookie ?? csrf.cookie,
      [CSRF_HEADER_NAME]: csrf.token,
      ...extra,
    }),
    body: JSON.stringify(body),
  });
}

async function patchJson(
  origin: string,
  path: string,
  csrf: { token: string; cookie: string },
  body: unknown,
): Promise<Response> {
  return fetch(`${origin}${path}`, {
    method: 'PATCH',
    headers: proxyHeaders({
      'content-type': 'application/json',
      origin: TEST_ORIGIN,
      cookie: csrf.cookie,
      [CSRF_HEADER_NAME]: csrf.token,
    }),
    body: JSON.stringify(body),
  });
}

function proxyHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    'x-forwarded-proto': 'https',
    'x-forwarded-host': 'auth.authbase.local',
    ...extra,
  };
}

function cookieHeaderFrom(setCookies: string[], previous = ''): string {
  const jar = new Map<string, string>();
  for (const part of previous.split(';')) {
    const trimmed = part.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const separator = trimmed.indexOf('=');
    if (separator === -1) {
      continue;
    }
    jar.set(trimmed.slice(0, separator), trimmed.slice(separator + 1));
  }
  for (const header of setCookies) {
    const [pair] = header.split(';');
    if (pair === undefined) {
      continue;
    }
    const separator = pair.indexOf('=');
    if (separator === -1) {
      continue;
    }
    jar.set(pair.slice(0, separator), pair.slice(separator + 1));
  }
  return [...jar.entries()].map(([name, value]) => `${name}=${value}`).join('; ');
}

function replaceCookie(header: string, name: string, value: string): string {
  const jar = new Map<string, string>();
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    const separator = trimmed.indexOf('=');
    if (separator === -1) {
      continue;
    }
    jar.set(trimmed.slice(0, separator), trimmed.slice(separator + 1));
  }
  jar.set(name, value);
  return [...jar.entries()]
    .map(([cookieName, cookieValue]) => `${cookieName}=${cookieValue}`)
    .join('; ');
}

async function seedOidcFixtures(harness: AuthHarness): Promise<void> {
  const generated = await generateSigningKey('RS256', { rsaModulusLength: 2048 });
  const keyring = createMasterKeyring({
    activeVersion: 1,
    keys: harness.env.masterKeys,
  });
  const encrypted = encryptAtRest(
    generated.serializedPrivateJwk,
    signingKeyAad(generated.kid),
    keyring,
  );
  await harness.database.db.insert(signingKeys).values({
    id: newId(),
    kid: generated.kid,
    algorithm: 'RS256',
    publicJwk: generated.publicJwk,
    privateKeyEncrypted: encrypted.envelope,
    encryptionKeyVersion: encrypted.keyVersion,
    status: 'active',
    activatedAt: new Date(),
  });
  await harness.database.db.insert(oauthClients).values({
    id: newId(),
    clientId: CLIENT_ID,
    clientSecretHash: hashClientSecret(
      CLIENT_SECRET_FIXTURE,
      Uint8Array.from(Buffer.from(TEST_PEPPER, 'hex')),
    ),
    name: 'Demo App 1',
    clientType: 'confidential',
    isFirstParty: false,
    redirectUris: [REDIRECT_URI],
    postLogoutRedirectUris: ['http://localhost:3001'],
    allowedScopes: ['openid', 'profile', 'email', 'offline_access'],
    grantTypes: ['authorization_code', 'refresh_token'],
    requirePkce: true,
    requireConsent: true,
    status: 'active',
  });
}

async function resetInteractionTables(harness: AuthHarness): Promise<void> {
  await harness.database.pool.query(`
    TRUNCATE TABLE
      refresh_tokens,
      authorization_codes,
      consents,
      sessions,
      verification_tokens,
      audit_logs,
      oauth_clients,
      signing_keys,
      users
    RESTART IDENTITY CASCADE
  `);
}

async function listen(
  harness: AuthHarness,
): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = serve({ fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0 });
  await new Promise<void>((resolve) => {
    server.once('listening', () => {
      resolve();
    });
  });
  const address = server.address();
  if (address === null || typeof address === 'string') {
    server.close();
    throw new Error('expected TCP address');
  }
  return {
    origin: `http://127.0.0.1:${address.port}`,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => {
          if (error !== undefined) {
            reject(error);
            return;
          }
          resolve();
        });
      }),
  };
}
