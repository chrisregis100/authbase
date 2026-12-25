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

import { createLogger } from '../src/logging/logger.js';
import { updateAdminClient } from '../src/services/admin-clients.js';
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
const FIRST_PARTY_CLIENT_ID = 'first-party-app';
const FIRST_PARTY_CONSENT_CLIENT_ID = 'first-party-consent-app';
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

  it('approves consent when the authorization request includes an unknown scope', async () => {
    const user = await seedUser(harness, { email: 'scopes@example.com', verified: true });
    const started = await startAuthorize(origin, { scope: 'openid profile unknown_scope' });
    let cookies = cookieHeaderFrom(started.cookies);
    const csrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(csrf.response, cookies);

    const login = await postJson(
      origin,
      `/api/v1/interactions/${started.uid}/login`,
      { token: csrf.token, cookie: cookies },
      { email: user.email, password: TEST_PASSWORD },
    );
    expect(login.status).toBe(200);
    cookies = cookieHeader(login, cookies);

    const afterLogin = await resumeAuthorize(origin, started.uid, cookies);
    expect(afterLogin.headers.get('location') ?? '').toMatch(/\/consent\?interaction=/);
    cookies = cookieHeader(afterLogin, cookies);
    const consentUid = new URL(afterLogin.headers.get('location') ?? '', origin).searchParams.get(
      'interaction',
    );
    expect(consentUid).toBeTruthy();

    const details = await fetch(`${origin}/api/v1/interactions/${consentUid ?? ''}`, {
      headers: proxyHeaders({ cookie: cookies }),
    });
    expect(details.status).toBe(200);
    const detailsBody = (await details.json()) as {
      requestedScopes: Array<{ name: string }>;
    };
    expect(detailsBody.requestedScopes.map((scope) => scope.name)).toEqual(['openid', 'profile']);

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
    expect(new URL(granted.headers.get('location') ?? '').searchParams.get('code')).toBeTruthy();
  });

  it('skips consent for a first-party client and still honours prompt=consent', async () => {
    const user = await seedUser(harness, { email: 'firstparty@example.com', verified: true });
    const started = await startAuthorize(origin, { clientId: FIRST_PARTY_CLIENT_ID });
    let cookies = cookieHeaderFrom(started.cookies);
    const csrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(csrf.response, cookies);
    const login = await postJson(
      origin,
      `/api/v1/interactions/${started.uid}/login`,
      { token: csrf.token, cookie: cookies },
      { email: user.email, password: TEST_PASSWORD },
    );
    expect(login.status).toBe(200);
    cookies = cookieHeader(login, cookies);

    const granted = await resumeAuthorize(origin, started.uid, cookies);
    const grantedLocation = granted.headers.get('location') ?? '';
    expect(grantedLocation).toContain(REDIRECT_URI);
    expect(new URL(grantedLocation).searchParams.get('code')).toBeTruthy();
    cookies = cookieHeader(granted, cookies);

    const stored = await harness.database.pool.query<{ scopes: string[] }>(
      'SELECT scopes FROM consents WHERE user_id = $1 AND revoked_at IS NULL',
      [user.id],
    );
    expect(stored.rows[0]?.scopes).toEqual(expect.arrayContaining(['openid', 'profile']));
    const implicit = await harness.database.pool.query<{ implicit: boolean }>(
      `SELECT (metadata->>'implicit')::boolean AS implicit
       FROM audit_logs
       WHERE event_type = 'consent.granted' AND actor_user_id = $1`,
      [user.id],
    );
    expect(implicit.rows.some((row) => row.implicit)).toBe(true);

    const forced = await startAuthorize(origin, {
      clientId: FIRST_PARTY_CLIENT_ID,
      prompt: 'consent',
      cookie: cookies,
    });
    expect(forced.location).toMatch(/\/consent\?interaction=/);
  });

  it('persists implicit first-party consent on the first visit with an existing IdP session', async () => {
    const user = await seedUser(harness, { email: 'silent-sso@example.com', verified: true });
    const started = await startAuthorize(origin);
    let cookies = cookieHeaderFrom(started.cookies);
    const csrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(csrf.response, cookies);
    const login = await postJson(
      origin,
      `/api/v1/interactions/${started.uid}/login`,
      { token: csrf.token, cookie: cookies },
      { email: user.email, password: TEST_PASSWORD },
    );
    expect(login.status).toBe(200);
    cookies = cookieHeader(login, cookies);
    const afterLogin = await resumeAuthorize(origin, started.uid, cookies);
    expect(afterLogin.headers.get('location') ?? '').toMatch(/\/consent\?interaction=/);
    cookies = cookieHeader(afterLogin, cookies);
    const consentUid = new URL(afterLogin.headers.get('location') ?? '', origin).searchParams.get(
      'interaction',
    );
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
    const thirdPartyGrant = await resumeAuthorize(origin, consentUid ?? '', cookies);
    expect(
      new URL(thirdPartyGrant.headers.get('location') ?? '').searchParams.get('code'),
    ).toBeTruthy();
    cookies = cookieHeader(thirdPartyGrant, cookies);

    const silent = await startAuthorize(origin, {
      clientId: FIRST_PARTY_CLIENT_ID,
      cookie: cookies,
    });
    expect(silent.location).toContain(REDIRECT_URI);
    expect(silent.location).not.toMatch(/\/(login|consent)\?interaction=/);
    expect(new URL(silent.location).searchParams.get('code')).toBeTruthy();
    cookies = cookieHeaderFrom(silent.cookies, cookies);

    const stored = await harness.database.pool.query<{
      client_id: string;
      scopes: string[];
      revoked_at: Date | null;
    }>(
      `SELECT oauth_clients.client_id, consents.scopes, consents.revoked_at
       FROM consents
       INNER JOIN oauth_clients ON oauth_clients.id = consents.client_id
       WHERE consents.user_id = $1 AND oauth_clients.client_id = $2`,
      [user.id, FIRST_PARTY_CLIENT_ID],
    );
    expect(stored.rows[0]?.scopes).toEqual(expect.arrayContaining(['openid', 'profile']));
    expect(stored.rows[0]?.revoked_at).toBeNull();
    const implicit = await harness.database.pool.query<{ implicit: boolean }>(
      `SELECT (metadata->>'implicit')::boolean AS implicit
       FROM audit_logs
       WHERE event_type = 'consent.granted'
         AND actor_user_id = $1
         AND client_id = $2`,
      [user.id, FIRST_PARTY_CLIENT_ID],
    );
    expect(implicit.rows.some((row) => row.implicit)).toBe(true);

    const none = await startAuthorize(origin, {
      clientId: FIRST_PARTY_CLIENT_ID,
      prompt: 'none',
      cookie: cookies,
    });
    expect(none.location).toContain(REDIRECT_URI);
    expect(new URL(none.location).searchParams.get('code')).toBeTruthy();
  });

  it('still prompts third-party consent and first-party prompt=consent or requireConsent', async () => {
    const user = await seedUser(harness, { email: 'consent-gates@example.com', verified: true });
    const session = await loginPortal(origin, user.email);

    const thirdParty = await startAuthorize(origin, { cookie: session.cookie });
    expect(thirdParty.location).toMatch(/\/consent\?interaction=/);

    const forced = await startAuthorize(origin, {
      clientId: FIRST_PARTY_CLIENT_ID,
      prompt: 'consent',
      cookie: session.cookie,
    });
    expect(forced.location).toMatch(/\/consent\?interaction=/);
    const forcedConsent = await harness.database.pool.query<{ n: string }>(
      `SELECT count(*)::text AS n
       FROM consents
       INNER JOIN oauth_clients ON oauth_clients.id = consents.client_id
       WHERE consents.user_id = $1 AND oauth_clients.client_id = $2`,
      [user.id, FIRST_PARTY_CLIENT_ID],
    );
    expect(forcedConsent.rows[0]?.n).toBe('0');

    const required = await startAuthorize(origin, {
      clientId: FIRST_PARTY_CONSENT_CLIENT_ID,
      cookie: session.cookie,
    });
    expect(required.location).toMatch(/\/consent\?interaction=/);
  });

  it('does not restore a revoked first-party consent on the next authorize', async () => {
    const user = await seedUser(harness, { email: 'revoke-grant@example.com', verified: true });
    const started = await startAuthorize(origin, { clientId: FIRST_PARTY_CLIENT_ID });
    let cookies = cookieHeaderFrom(started.cookies);
    const csrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(csrf.response, cookies);
    const login = await postJson(
      origin,
      `/api/v1/interactions/${started.uid}/login`,
      { token: csrf.token, cookie: cookies },
      { email: user.email, password: TEST_PASSWORD },
    );
    expect(login.status).toBe(200);
    cookies = cookieHeader(login, cookies);
    const granted = await resumeAuthorize(origin, started.uid, cookies);
    expect(new URL(granted.headers.get('location') ?? '').searchParams.get('code')).toBeTruthy();
    cookies = cookieHeader(granted, cookies);

    const revokeCsrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(revokeCsrf.response, cookies);
    const revoked = await fetch(`${origin}/api/v1/account/apps/${FIRST_PARTY_CLIENT_ID}`, {
      method: 'DELETE',
      headers: proxyHeaders({
        origin: TEST_ORIGIN,
        cookie: cookies,
        [CSRF_HEADER_NAME]: revokeCsrf.token,
      }),
    });
    expect(revoked.status).toBe(204);

    const again = await startAuthorize(origin, {
      clientId: FIRST_PARTY_CLIENT_ID,
      cookie: cookies,
    });
    expect(again.location).toMatch(/\/consent\?interaction=/);
    const stored = await harness.database.pool.query<{ revoked_at: Date | null }>(
      'SELECT revoked_at FROM consents WHERE user_id = $1',
      [user.id],
    );
    expect(stored.rows[0]?.revoked_at).not.toBeNull();
  });

  it('skips consent when requested scopes are already granted and prompts for extras', async () => {
    const user = await seedUser(harness, { email: 'incremental@example.com', verified: true });
    const started = await startAuthorize(origin);
    let cookies = cookieHeaderFrom(started.cookies);
    const csrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(csrf.response, cookies);
    const login = await postJson(
      origin,
      `/api/v1/interactions/${started.uid}/login`,
      { token: csrf.token, cookie: cookies },
      { email: user.email, password: TEST_PASSWORD },
    );
    cookies = cookieHeader(login, cookies);
    const afterLogin = await resumeAuthorize(origin, started.uid, cookies);
    cookies = cookieHeader(afterLogin, cookies);
    const consentUid = new URL(afterLogin.headers.get('location') ?? '', origin).searchParams.get(
      'interaction',
    );
    const consentCsrf = await issueCsrf(origin, cookies);
    cookies = cookieHeader(consentCsrf.response, cookies);
    const consent = await postJson(
      origin,
      `/api/v1/interactions/${consentUid ?? ''}/consent`,
      { token: consentCsrf.token, cookie: cookies },
      { approvedScopes: ['openid', 'profile'] },
    );
    cookies = cookieHeader(consent, cookies);
    const firstGrant = await resumeAuthorize(origin, consentUid ?? '', cookies);
    cookies = cookieHeader(firstGrant, cookies);

    const reused = await startAuthorize(origin, { cookie: cookies });
    expect(reused.location).toContain(REDIRECT_URI);
    expect(new URL(reused.location, origin).searchParams.get('code')).toBeTruthy();

    const extra = await startAuthorize(origin, { cookie: cookies, scope: 'openid profile email' });
    expect(extra.location).toMatch(/\/consent\?interaction=/);
    cookies = cookieHeaderFrom(extra.cookies, cookies);
    const extraDetails = await fetch(`${origin}/api/v1/interactions/${extra.uid}`, {
      headers: proxyHeaders({ cookie: cookies }),
    });
    const extraBody = (await extraDetails.json()) as {
      requestedScopes: Array<{ name: string; alreadyGranted: boolean }>;
    };
    expect(extraBody.requestedScopes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: 'openid', alreadyGranted: true }),
        expect.objectContaining({ name: 'profile', alreadyGranted: true }),
        expect.objectContaining({ name: 'email', alreadyGranted: false }),
      ]),
    );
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

    const staleId = newId();
    await harness.database.db.insert(oauthClients).values({
      id: staleId,
      clientId: 'stale-loopback-client',
      name: 'Stale Loopback',
      clientType: 'public',
      isFirstParty: false,
      redirectUris: ['http://localhost:3999/callback'],
      postLogoutRedirectUris: [],
      allowedScopes: ['openid'],
      grantTypes: ['authorization_code'],
      requirePkce: true,
      requireConsent: true,
      status: 'active',
    });
    const disabledStale = await updateAdminClient(
      {
        db: harness.database.db,
        redis: harness.redis,
        env: { ...harness.env, nodeEnv: 'production' },
        logger: createLogger({ level: 'error' }),
      },
      staleId,
      { status: 'disabled' },
      admin.id,
      { ipAddress: '127.0.0.1', userAgent: 'vitest', requestId: 'req-stale-disable' },
    );
    expect(disabledStale.status).toBe('disabled');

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

async function startAuthorize(
  origin: string,
  options: {
    readonly clientId?: string;
    readonly scope?: string;
    readonly prompt?: string;
    readonly cookie?: string;
  } = {},
): Promise<{ uid: string; cookies: string[]; location: string }> {
  const response = await fetch(`${origin}/oauth/authorize?${authorizeQuery(options).toString()}`, {
    redirect: 'manual',
    headers: proxyHeaders(options.cookie !== undefined ? { cookie: options.cookie } : {}),
  });
  const location = response.headers.get('location') ?? '';
  const uid = new URL(location, origin).searchParams.get('interaction') ?? '';
  return { uid, cookies: response.headers.getSetCookie(), location };
}

async function resumeAuthorize(origin: string, uid: string, cookie: string): Promise<Response> {
  return fetch(`${origin}/oauth/authorize/${uid}`, {
    redirect: 'manual',
    headers: proxyHeaders({ cookie }),
  });
}

function authorizeQuery(
  options: {
    readonly clientId?: string;
    readonly scope?: string;
    readonly prompt?: string;
  } = {},
): URLSearchParams {
  const verifier = 'v'.repeat(43);
  return new URLSearchParams({
    response_type: 'code',
    client_id: options.clientId ?? CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: options.scope ?? 'openid profile',
    code_challenge: computeS256CodeChallenge(verifier),
    code_challenge_method: 'S256',
    state: 'state-1',
    nonce: 'nonce-1',
    ...(options.prompt !== undefined ? { prompt: options.prompt } : {}),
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
  await harness.database.db.insert(oauthClients).values({
    id: newId(),
    clientId: FIRST_PARTY_CLIENT_ID,
    clientSecretHash: hashClientSecret(
      CLIENT_SECRET_FIXTURE,
      Uint8Array.from(Buffer.from(TEST_PEPPER, 'hex')),
    ),
    name: 'First Party App',
    clientType: 'confidential',
    isFirstParty: true,
    redirectUris: [REDIRECT_URI],
    postLogoutRedirectUris: ['http://localhost:3001'],
    allowedScopes: ['openid', 'profile', 'email', 'offline_access'],
    grantTypes: ['authorization_code', 'refresh_token'],
    requirePkce: true,
    requireConsent: false,
    status: 'active',
  });
  await harness.database.db.insert(oauthClients).values({
    id: newId(),
    clientId: FIRST_PARTY_CONSENT_CLIENT_ID,
    clientSecretHash: hashClientSecret(
      CLIENT_SECRET_FIXTURE,
      Uint8Array.from(Buffer.from(TEST_PEPPER, 'hex')),
    ),
    name: 'First Party Consent App',
    clientType: 'confidential',
    isFirstParty: true,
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
