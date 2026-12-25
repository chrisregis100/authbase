import { hashOpaqueToken } from '@authbase/crypto';
import { CSRF_HEADER_NAME } from '@authbase/contracts';
import { sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  TEST_ORIGIN,
  TEST_PASSWORD,
  closeTrackedAuthHarnesses,
  cookieHeader,
  cookieValue,
  createAuthHarness,
  probeAuthInfra,
  readSetCookies,
  resetAuthRedis,
  resetAuthTables,
  waitFor,
  type AuthHarness,
} from './helpers.js';

const infraAvailable = await probeAuthInfra();

describe.skipIf(!infraAvailable)('auth core HTTP API', () => {
  let harness: AuthHarness;

  beforeAll(async () => {
    harness = await createAuthHarness();
  });

  beforeEach(async () => {
    await resetAuthTables(harness.database);
    await resetAuthRedis(harness.redis, harness.env.redisKeyPrefix);
    harness.mailer.sent.splice(0, harness.mailer.sent.length);
    harness.mailer.delayLockedMs = 0;
    harness.logs.splice(0, harness.logs.length);
  });

  afterAll(async () => {
    await closeTrackedAuthHarnesses();
  });

  it('registers, verifies email, logs in, rotates the session and logs out', async () => {
    const email = 'alice@example.com';
    const csrf = await issueCsrf(harness);
    const registered = await postJson(harness, '/api/v1/auth/register', csrf, {
      email,
      password: TEST_PASSWORD,
      name: 'Alice',
    });
    expect(registered.status).toBe(202);
    expect(await registered.json()).toEqual({
      message: 'Si cette adresse peut être utilisée, un email de confirmation a été envoyé.',
    });
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'verification'));
    const verifyUrl = harness.mailer.sent.find((item) => item.kind === 'verification')?.verifyUrl;
    expect(verifyUrl).toBeDefined();
    const token = new URL(verifyUrl ?? '').searchParams.get('token');
    expect(token).toBeTruthy();

    const verified = await postJson(harness, '/api/v1/auth/verify-email', csrf, { token });
    expect(verified.status).toBe(200);
    expect(await verified.json()).toEqual({ verified: true });

    const login = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    expect(login.status).toBe(200);
    const loginBody = (await login.json()) as { status: string; user: { email: string } };
    expect(loginBody.status).toBe('authenticated');
    expect(loginBody.user.email).toBe(email);
    assertSecureSessionCookie(login);
    const firstSid = cookieValue(login, '__Host-authbase_sid');
    expect(firstSid).toBeTruthy();

    const afterLogin = cookieHeader(login, csrf.cookie);
    const rebound = await issueCsrf(harness, afterLogin);
    const session = await harness.app.request('/api/v1/auth/session', {
      headers: { cookie: cookieHeader(login, rebound.cookie) },
    });
    expect(session.status).toBe(200);
    const sessionBody = (await session.json()) as {
      authenticated: boolean;
      session: { id: string };
    };
    expect(sessionBody.authenticated).toBe(true);

    const rotated = await postJson(harness, '/api/v1/auth/login', rebound, {
      email,
      password: TEST_PASSWORD,
    });
    expect(rotated.status).toBe(200);
    const secondSid = cookieValue(rotated, '__Host-authbase_sid');
    expect(secondSid).toBeTruthy();
    expect(secondSid).not.toBe(firstSid);

    const stale = await harness.app.request('/api/v1/auth/session', {
      headers: { cookie: `__Host-authbase_sid=${firstSid}` },
    });
    expect(await stale.json()).toEqual({ authenticated: false });

    const rotatedSession = await harness.app.request('/api/v1/auth/session', {
      headers: { cookie: `__Host-authbase_sid=${secondSid}` },
    });
    const rotatedBody = (await rotatedSession.json()) as {
      authenticated: boolean;
      session: { id: string };
    };
    expect(rotatedBody.authenticated).toBe(true);
    expect(rotatedBody.session.id).not.toBe(sessionBody.session.id);

    const logoutCsrf = await issueCsrf(harness, cookieHeader(rotated, rebound.cookie));
    const logout = await harness.app.request('/api/v1/auth/logout', {
      method: 'POST',
      headers: mutatingHeaders(logoutCsrf),
    });
    expect(logout.status).toBe(204);
    const cleared = readSetCookies(logout).find((header) =>
      header.startsWith('__Host-authbase_sid='),
    );
    expect(cleared).toMatch(/Max-Age=0/i);

    const events = await harness.database.pool.query<{ event_type: string }>(
      'select event_type from audit_logs order by created_at, id',
    );
    expect(events.rows.map((row) => row.event_type)).toEqual(
      expect.arrayContaining([
        'auth.register',
        'auth.email_verified',
        'auth.login_success',
        'session.created',
        'session.rotated',
        'auth.logout',
      ]),
    );
  });

  it('returns the same register response for a duplicate email and notifies the owner', async () => {
    const csrf = await issueCsrf(harness);
    const payload = {
      email: 'dup@example.com',
      password: TEST_PASSWORD,
      name: 'Dup',
    };
    const first = await postJson(harness, '/api/v1/auth/register', csrf, payload);
    const second = await postJson(harness, '/api/v1/auth/register', csrf, payload);
    expect(first.status).toBe(202);
    expect(second.status).toBe(202);
    expect(await first.json()).toEqual(await second.json());
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'existing'));
    expect(harness.mailer.sent.filter((item) => item.kind === 'verification')).toHaveLength(1);
  });

  it('returns generic login failures for unknown, wrong password and locked accounts', async () => {
    const email = 'lockme@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);

    const unknown = await postJson(harness, '/api/v1/auth/login', csrf, {
      email: 'nobody@example.com',
      password: TEST_PASSWORD,
    });
    const wrong = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: 'wrong-password-value',
    });
    expect(unknown.status).toBe(401);
    expect(wrong.status).toBe(401);
    expect(unknown.headers.get('retry-after')).toBeNull();
    expect(wrong.headers.get('retry-after')).toBeNull();
    const unknownBody = stripRequestId(await unknown.json());
    const wrongBody = stripRequestId(await wrong.json());
    expect(unknownBody).toEqual(wrongBody);
    expect(unknownBody).toMatchObject({ code: 'INVALID_CREDENTIALS' });

    for (let attempt = 0; attempt < 4; attempt += 1) {
      const failed = await postJson(harness, '/api/v1/auth/login', csrf, {
        email,
        password: 'wrong-password-value',
      });
      expect(failed.status).toBe(401);
    }

    harness.mailer.delayLockedMs = 250;
    const started = Date.now();
    const lockedAttempt = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    const elapsed = Date.now() - started;
    expect(lockedAttempt.status).toBe(401);
    expect(lockedAttempt.headers.get('retry-after')).toBeNull();
    expect(stripRequestId(await lockedAttempt.json())).toEqual(unknownBody);
    expect(elapsed).toBeLessThan(250);
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'locked'));
    expect(harness.mailer.sent.filter((item) => item.kind === 'locked')).toEqual([
      { kind: 'locked', to: email },
    ]);

    const unknownLocked = await postJson(harness, '/api/v1/auth/login', csrf, {
      email: 'ghost@example.com',
      password: 'wrong-password-value',
    });
    expect(unknownLocked.status).toBe(401);
    expect(harness.mailer.sent.filter((item) => item.kind === 'locked')).toHaveLength(1);

    await harness.database.db.execute(sql`
      UPDATE users SET locked_until = now() - interval '1 second' WHERE email = ${email}
    `);
    const unlocked = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    expect(unlocked.status).toBe(200);
  });

  it('does not re-lock on intermediate failures after a lock expires', async () => {
    const email = 'relock@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const failed = await postJson(harness, '/api/v1/auth/login', csrf, {
        email,
        password: 'wrong-password-value',
      });
      expect(failed.status).toBe(401);
    }
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'locked'));
    await harness.database.db.execute(sql`
      UPDATE users SET locked_until = now() - interval '1 second' WHERE email = ${email}
    `);
    const intermediate = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: 'wrong-password-value',
    });
    expect(intermediate.status).toBe(401);
    const rows = await harness.database.pool.query<{
      failed_login_attempts: number;
      locked_until: Date | null;
    }>('SELECT failed_login_attempts, locked_until FROM users WHERE email = $1', [email]);
    expect(rows.rows[0]?.failed_login_attempts).toBe(6);
    expect(
      rows.rows[0]?.locked_until === null ||
        (rows.rows[0]?.locked_until?.getTime() ?? 0) <= Date.now(),
    ).toBe(true);
    expect(harness.mailer.sent.filter((item) => item.kind === 'locked')).toHaveLength(1);
    const unlocked = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    expect(unlocked.status).toBe(200);
  });

  it('returns INVALID_CREDENTIALS when a stored hash is outside SEC-03 parameters', async () => {
    const email = 'badhash@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    await harness.database.pool.query(
      `UPDATE users SET password_hash = replace(password_hash, 't=3', 't=1') WHERE email = $1`,
      [email],
    );
    const response = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ code: 'INVALID_CREDENTIALS' });
  });

  it('revokes refresh tokens bound to a session rotated at login', async () => {
    const email = 'rotate@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    const login = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    expect(login.status).toBe(200);
    const afterLogin = cookieHeader(login, csrf.cookie);
    const rebound = await issueCsrf(harness, afterLogin);
    const session = await harness.app.request('/api/v1/auth/session', {
      headers: { cookie: cookieHeader(login, rebound.cookie) },
    });
    const sessionBody = (await session.json()) as {
      authenticated: boolean;
      user: { id: string };
      session: { id: string };
    };
    expect(sessionBody.authenticated).toBe(true);
    const clientId = `ab_cli_rotate_${sessionBody.session.id.replaceAll('-', '')}`;
    const clientRows = await harness.database.pool.query<{ id: string }>(
      `INSERT INTO oauth_clients (id, client_id, name, client_type, redirect_uris)
       VALUES (gen_random_uuid(), $1, 'Rotate Test', 'public', ARRAY['https://app.example/callback'])
       RETURNING id`,
      [clientId],
    );
    const tokenHash = hashOpaqueToken('refresh-token-value-for-rotation-test');
    await harness.database.pool.query(
      `INSERT INTO refresh_tokens
         (id, token_hash, family_id, client_id, user_id, session_id, scope, expires_at)
       VALUES (gen_random_uuid(), $1, gen_random_uuid(), $2, $3, $4, 'openid', now() + interval '1 day')`,
      [tokenHash, clientRows.rows[0]?.id, sessionBody.user.id, sessionBody.session.id],
    );

    const rotated = await postJson(harness, '/api/v1/auth/login', rebound, {
      email,
      password: TEST_PASSWORD,
    });
    expect(rotated.status).toBe(200);
    const revoked = await harness.database.pool.query<{
      revoked_reason: string | null;
    }>('SELECT revoked_reason FROM refresh_tokens WHERE token_hash = $1', [tokenHash]);
    expect(revoked.rows[0]?.revoked_reason).toBe('session_revoked');
  });

  it('rejects mutating requests without a valid CSRF token or origin', async () => {
    const csrf = await issueCsrf(harness);
    const missing = await harness.app.request('/api/v1/auth/register', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: TEST_ORIGIN,
      },
      body: JSON.stringify({
        email: 'csrf@example.com',
        password: TEST_PASSWORD,
        name: 'Csrf',
      }),
    });
    expect(missing.status).toBe(403);
    expect(await missing.json()).toMatchObject({ code: 'CSRF_INVALID' });

    const badOrigin = await harness.app.request('/api/v1/auth/register', {
      method: 'POST',
      headers: {
        ...mutatingHeaders(csrf),
        origin: 'https://evil.example',
      },
      body: JSON.stringify({
        email: 'csrf@example.com',
        password: TEST_PASSWORD,
        name: 'Csrf',
      }),
    });
    expect(badOrigin.status).toBe(403);
  });

  it('rate-limits register by the SEC-16 client IP', async () => {
    const trusted = await createAuthHarness(
      { TRUST_PROXY: 'true', TRUSTED_PROXY_PEERS: '10.0.0.1' },
      { remoteAddress: '10.0.0.1' },
    );
    const csrfA = await issueCsrf(trusted);
    for (let index = 0; index < 5; index += 1) {
      const response = await postJson(
        trusted,
        '/api/v1/auth/register',
        csrfA,
        {
          email: `rl-a-${index}@example.com`,
          password: TEST_PASSWORD,
          name: 'Rate',
        },
        { 'x-forwarded-for': '198.51.100.10' },
      );
      expect(response.status).toBe(202);
    }
    const limited = await postJson(
      trusted,
      '/api/v1/auth/register',
      csrfA,
      {
        email: 'rl-a-overflow@example.com',
        password: TEST_PASSWORD,
        name: 'Rate',
      },
      { 'x-forwarded-for': '198.51.100.10' },
    );
    expect(limited.status).toBe(429);
    expect(limited.headers.get('retry-after')).toBeTruthy();
    expect(limited.headers.get('x-ratelimit-limit')).toBe('5');

    const otherIp = await postJson(
      trusted,
      '/api/v1/auth/register',
      csrfA,
      {
        email: 'rl-b-0@example.com',
        password: TEST_PASSWORD,
        name: 'Rate',
      },
      { 'x-forwarded-for': '198.51.100.20' },
    );
    expect(otherIp.status).toBe(202);

    const untrusted = await createAuthHarness(
      { TRUST_PROXY: 'true', TRUSTED_PROXY_PEERS: '10.0.0.1' },
      { remoteAddress: '10.0.0.9' },
    );
    const csrfB = await issueCsrf(untrusted);
    for (let index = 0; index < 5; index += 1) {
      const response = await postJson(
        untrusted,
        '/api/v1/auth/register',
        csrfB,
        {
          email: `rl-u-${index}@example.com`,
          password: TEST_PASSWORD,
          name: 'Rate',
        },
        { 'x-forwarded-for': `198.51.100.${30 + index}` },
      );
      expect(response.status).toBe(202);
    }
    const spoofed = await postJson(
      untrusted,
      '/api/v1/auth/register',
      csrfB,
      {
        email: 'rl-u-overflow@example.com',
        password: TEST_PASSWORD,
        name: 'Rate',
      },
      { 'x-forwarded-for': '198.51.100.99' },
    );
    expect(spoofed.status).toBe(429);
  });

  it('does not write passwords, tokens or session identifiers to logs', async () => {
    const email = 'logs@example.com';
    const csrf = await issueCsrf(harness);
    await postJson(harness, '/api/v1/auth/register', csrf, {
      email,
      password: TEST_PASSWORD,
      name: 'Logs',
    });
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'verification'));
    const verifyUrl = harness.mailer.sent.find((item) => item.kind === 'verification')?.verifyUrl;
    const token = new URL(verifyUrl ?? 'https://auth.authbase.local').searchParams.get('token');
    const login = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    const sid = cookieValue(login, '__Host-authbase_sid');
    const output = harness.logs.join('');
    expect(output).not.toContain(TEST_PASSWORD);
    expect(output).not.toContain(csrf.token);
    if (token !== null) {
      expect(output).not.toContain(token);
    }
    if (sid !== undefined) {
      expect(output).not.toContain(sid);
    }
  });

  it('stores only the SHA-256 of the session token', async () => {
    const email = 'hash@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    const login = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    const sid = cookieValue(login, '__Host-authbase_sid');
    expect(sid).toBeTruthy();
    const rows = await harness.database.pool.query<{ token_hash: string }>(
      'select token_hash from sessions',
    );
    expect(rows.rows).toHaveLength(1);
    expect(rows.rows[0]?.token_hash).toBe(hashOpaqueToken(sid ?? ''));
    expect(rows.rows[0]?.token_hash).not.toBe(sid);
  });

  it('returns the same resend-verification acknowledgement for unknown emails', async () => {
    const csrf = await issueCsrf(harness);
    const unknown = await postJson(harness, '/api/v1/auth/resend-verification', csrf, {
      email: 'missing@example.com',
    });
    await postJson(harness, '/api/v1/auth/register', csrf, {
      email: 'pending@example.com',
      password: TEST_PASSWORD,
      name: 'Pending',
    });
    const pending = await postJson(harness, '/api/v1/auth/resend-verification', csrf, {
      email: 'pending@example.com',
    });
    expect(unknown.status).toBe(202);
    expect(pending.status).toBe(202);
    expect(await unknown.json()).toEqual(await pending.json());
  });
});

interface CsrfContext {
  readonly token: string;
  readonly cookie: string;
}

async function issueCsrf(harness: AuthHarness, cookie = ''): Promise<CsrfContext> {
  const response = await harness.app.request('/api/v1/auth/csrf', {
    headers: cookie.length > 0 ? { cookie } : {},
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as { csrfToken: string };
  return { token: body.csrfToken, cookie: cookieHeader(response, cookie) };
}

function mutatingHeaders(
  csrf: CsrfContext,
  extra: Record<string, string> = {},
): Record<string, string> {
  return {
    'content-type': 'application/json',
    origin: TEST_ORIGIN,
    cookie: csrf.cookie,
    [CSRF_HEADER_NAME]: csrf.token,
    ...extra,
  };
}

async function postJson(
  harness: AuthHarness,
  path: string,
  csrf: CsrfContext,
  body: unknown,
  extra: Record<string, string> = {},
): Promise<Response> {
  return harness.app.request(path, {
    method: 'POST',
    headers: mutatingHeaders(csrf, extra),
    body: JSON.stringify(body),
  });
}

async function registerAndVerify(
  harness: AuthHarness,
  csrf: CsrfContext,
  email: string,
): Promise<void> {
  const registered = await postJson(harness, '/api/v1/auth/register', csrf, {
    email,
    password: TEST_PASSWORD,
    name: 'User',
  });
  expect(registered.status).toBe(202);
  await waitFor(() =>
    harness.mailer.sent.some((item) => item.kind === 'verification' && item.to === email),
  );
  const verifyUrl = harness.mailer.sent.find(
    (item) => item.kind === 'verification' && item.to === email,
  )?.verifyUrl;
  const token = new URL(verifyUrl ?? '').searchParams.get('token');
  const verified = await postJson(harness, '/api/v1/auth/verify-email', csrf, { token });
  expect(verified.status).toBe(200);
}

function assertSecureSessionCookie(response: Response): void {
  const header = readSetCookies(response).find((item) => item.startsWith('__Host-authbase_sid='));
  expect(header).toBeDefined();
  expect(header).toMatch(/HttpOnly/i);
  expect(header).toMatch(/Secure/i);
  expect(header).toMatch(/SameSite=Lax/i);
  expect(header).toMatch(/Path=\//i);
  expect(header).not.toMatch(/Domain=/i);

  const csrf = readSetCookies(response).find((item) => item.startsWith('__Host-authbase_csrf='));
  expect(csrf).toBeDefined();
  expect(csrf).not.toMatch(/HttpOnly/i);
  expect(csrf).toMatch(/Secure/i);
  expect(csrf).toMatch(/SameSite=Lax/i);
}

function stripRequestId(body: unknown): unknown {
  if (typeof body !== 'object' || body === null) {
    return body;
  }
  const { requestId: _requestId, ...rest } = body as { requestId?: string };
  return rest;
}
