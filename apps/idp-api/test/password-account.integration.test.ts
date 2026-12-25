import { CSRF_HEADER_NAME } from '@authbase/contracts';
import { generateOpaqueToken, hashOpaqueToken } from '@authbase/crypto';
import { newId } from '@authbase/db';
import { sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { deleteOidcGrantsForClient } from '../src/services/oidc-grant.js';
import { hashRateLimitIdentifier } from '../src/services/rate-limit.js';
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

const NEW_PASSWORD = 'violet-orbit-cedar-92';
const infraAvailable = await probeAuthInfra();

describe.skipIf(!infraAvailable)('password and account HTTP API', () => {
  let harness: AuthHarness;

  beforeAll(async () => {
    harness = await createAuthHarness();
  });

  beforeEach(async () => {
    await resetAuthTables(harness.database);
    await resetAuthRedis(harness.redis, harness.env.redisKeyPrefix);
    harness.mailer.sent.splice(0, harness.mailer.sent.length);
    harness.logs.splice(0, harness.logs.length);
  });

  afterAll(async () => {
    await closeTrackedAuthHarnesses();
  });

  it('returns the same forgot-password response whether the email exists or not', async () => {
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, 'known@example.com');

    const known = await postJson(harness, '/api/v1/auth/forgot-password', csrf, {
      email: 'known@example.com',
    });
    const unknown = await postJson(harness, '/api/v1/auth/forgot-password', csrf, {
      email: 'missing@example.com',
    });
    expect(known.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect(await known.json()).toEqual(await unknown.json());
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'reset'));
    expect(harness.mailer.sent.filter((item) => item.kind === 'reset')).toEqual([
      expect.objectContaining({ kind: 'reset', to: 'known@example.com' }),
    ]);
    const stored = await harness.database.pool.query<{ token_hash: string }>(
      `select token_hash from verification_tokens where type = 'password_reset'`,
    );
    expect(stored.rows).toHaveLength(1);
    expect(stored.rows[0]?.token_hash).toMatch(/^[0-9a-f]{64}$/);
    const resetUrl = harness.mailer.sent.find((item) => item.kind === 'reset')?.resetUrl ?? '';
    const rawToken = new URL(resetUrl).searchParams.get('token') ?? '';
    expect(rawToken.length).toBeGreaterThan(0);
    expect(stored.rows[0]?.token_hash).toBe(hashOpaqueToken(rawToken));
    expect(harness.logs.join('')).not.toContain(rawToken);
  });

  it('resets the password, revokes sessions and refresh tokens, and rejects reused tokens', async () => {
    const email = 'resetme@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    const login = await loginAs(harness, csrf, email, TEST_PASSWORD);
    const sessionCookie = cookieHeader(login.response, login.csrf.cookie);
    const userId = await userIdByEmail(harness, email);
    const sessionId = await currentSessionId(harness, sessionCookie);
    await insertRefreshToken(harness, { userId, sessionId });

    const forgot = await postJson(harness, '/api/v1/auth/forgot-password', csrf, { email });
    expect(forgot.status).toBe(202);
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'reset'));
    const token = tokenFromResetMail(harness);

    const weak = await postJson(harness, '/api/v1/auth/reset-password', csrf, {
      token,
      newPassword: 'short',
    });
    expect(weak.status).toBe(422);

    const reset = await postJson(harness, '/api/v1/auth/reset-password', csrf, {
      token,
      newPassword: NEW_PASSWORD,
    });
    expect(reset.status).toBe(200);
    expect(await reset.json()).toEqual({ reset: true });
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'reset-confirm'));

    const reused = await postJson(harness, '/api/v1/auth/reset-password', csrf, {
      token,
      newPassword: NEW_PASSWORD,
    });
    expect(reused.status).toBe(400);
    expect(await reused.json()).toMatchObject({ code: 'TOKEN_INVALID_OR_EXPIRED' });

    const stale = await harness.app.request('/api/v1/auth/session', {
      headers: { cookie: sessionCookie },
    });
    expect(await stale.json()).toEqual({ authenticated: false });

    const oldLogin = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: TEST_PASSWORD,
    });
    expect(oldLogin.status).toBe(401);

    const newLogin = await loginAs(harness, csrf, email, NEW_PASSWORD);
    expect(newLogin.response.status).toBe(200);

    const tokens = await harness.database.pool.query<{ revoked_reason: string | null }>(
      'select revoked_reason from refresh_tokens',
    );
    expect(tokens.rows.every((row) => row.revoked_reason === 'password_reset')).toBe(true);

    const lockout = await harness.database.pool.query<{
      failed_login_attempts: number;
      locked_until: Date | null;
    }>(`select failed_login_attempts, locked_until from users where email = $1`, [email]);
    expect(lockout.rows[0]?.failed_login_attempts).toBe(0);
    expect(lockout.rows[0]?.locked_until).toBeNull();
  });

  it('rejects an expired reset token', async () => {
    const email = 'expired@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    await postJson(harness, '/api/v1/auth/forgot-password', csrf, { email });
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'reset'));
    const token = tokenFromResetMail(harness);
    await harness.database.db.execute(sql`
      UPDATE verification_tokens
      SET expires_at = now() - interval '1 second'
      WHERE type = 'password_reset'
    `);
    const reset = await postJson(harness, '/api/v1/auth/reset-password', csrf, {
      token,
      newPassword: NEW_PASSWORD,
    });
    expect(reset.status).toBe(400);
    expect(await reset.json()).toMatchObject({ code: 'TOKEN_INVALID_OR_EXPIRED' });
  });

  it('returns success when CSRF reissue fails after a completed password reset', async () => {
    const email = 'reset-csrf@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    await postJson(harness, '/api/v1/auth/forgot-password', csrf, { email });
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'reset'));
    const token = tokenFromResetMail(harness);

    const originalSet = harness.redis.set.bind(harness.redis);
    const setSpy = vi.spyOn(harness.redis, 'set').mockImplementation((key, ...args) => {
      if (typeof key === 'string' && key.startsWith('csrf:')) {
        return Promise.reject(new Error('redis unavailable'));
      }
      return originalSet(key, ...args);
    });

    const reset = await postJson(harness, '/api/v1/auth/reset-password', csrf, {
      token,
      newPassword: NEW_PASSWORD,
    });
    setSpy.mockRestore();
    expect(reset.status).toBe(200);
    expect(await reset.json()).toEqual({ reset: true });

    const login = await loginAs(harness, csrf, email, NEW_PASSWORD);
    expect(login.response.status).toBe(200);
  });

  it('enforces forgot-password rate limits and CSRF', async () => {
    const csrf = await issueCsrf(harness);
    const missing = await harness.app.request('/api/v1/auth/forgot-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
      body: JSON.stringify({ email: 'rate@example.com' }),
    });
    expect(missing.status).toBe(403);

    for (let attempt = 0; attempt < 3; attempt += 1) {
      const response = await postJson(harness, '/api/v1/auth/forgot-password', csrf, {
        email: 'rate@example.com',
      });
      expect(response.status).toBe(202);
    }
    const limited = await postJson(harness, '/api/v1/auth/forgot-password', csrf, {
      email: 'rate@example.com',
    });
    expect(limited.status).toBe(429);
    expect(limited.headers.get('retry-after')).toBeTruthy();
  });

  it('does not consume the email forgot-password quota when the IP is already limited', async () => {
    const csrf = await issueCsrf(harness);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      const response = await postJson(harness, '/api/v1/auth/forgot-password', csrf, {
        email: `ip-limit-${attempt}@example.com`,
      });
      expect(response.status).toBe(202);
    }
    const victim = 'victim-quota@example.com';
    const limited = await postJson(harness, '/api/v1/auth/forgot-password', csrf, {
      email: victim,
    });
    expect(limited.status).toBe(429);
    expect(await harness.redis.zcard(`rl:forgot:email:${hashRateLimitIdentifier(victim)}`)).toBe(0);
  });

  it('keeps a single active reset token under concurrent forgot-password requests', async () => {
    const email = 'concurrent-reset@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    const responses = await Promise.all([
      postJson(harness, '/api/v1/auth/forgot-password', csrf, { email }),
      postJson(harness, '/api/v1/auth/forgot-password', csrf, { email }),
    ]);
    expect(responses.every((response) => response.status === 202)).toBe(true);
    const active = await harness.database.pool.query<{ count: string }>(
      `select count(*)::text as count from verification_tokens
       where type = 'password_reset' and consumed_at is null`,
    );
    expect(active.rows[0]?.count).toBe('1');
  });

  it('changes the password, rotates the current session and revokes the others (A27)', async () => {
    const email = 'change@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    const first = await loginAs(harness, csrf, email, TEST_PASSWORD);
    const second = await loginAsFresh(harness, email, TEST_PASSWORD);
    const otherCookie = cookieHeader(first.response, first.csrf.cookie);
    const currentCookie = cookieHeader(second.response, second.csrf.cookie);
    const userId = await userIdByEmail(harness, email);
    const otherSessionId = await currentSessionId(harness, otherCookie);
    await insertRefreshToken(harness, { userId, sessionId: otherSessionId });
    const expiredSessionId = newId();
    await harness.database.pool.query(
      `insert into sessions (
        id, user_id, token_hash, ip_address, user_agent, amr, auth_time, expires_at
      ) values ($1, $2, $3, '203.0.113.10', 'test', $4, now() - interval '2 days', now() - interval '1 hour')`,
      [expiredSessionId, userId, hashOpaqueToken(generateOpaqueToken()), JSON.stringify(['pwd'])],
    );
    await insertRefreshToken(harness, { userId, sessionId: expiredSessionId });
    await insertRefreshToken(harness, { userId, sessionId: null });

    const changed = await postJson(harness, '/api/v1/account/password', second.csrf, {
      currentPassword: TEST_PASSWORD,
      newPassword: NEW_PASSWORD,
    });
    expect(changed.status).toBe(200);
    const body = (await changed.json()) as { rotated: true; revokedOtherSessionsCount: number };
    expect(body.rotated).toBe(true);
    expect(body.revokedOtherSessionsCount).toBeGreaterThanOrEqual(1);
    const rotatedSid = cookieValue(changed, '__Host-authbase_sid');
    expect(rotatedSid).toBeTruthy();
    expect(rotatedSid).not.toBe(cookieValue(second.response, '__Host-authbase_sid'));
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'password-changed'));

    const other = await harness.app.request('/api/v1/auth/session', {
      headers: { cookie: otherCookie },
    });
    expect(await other.json()).toEqual({ authenticated: false });

    const previousCurrent = await harness.app.request('/api/v1/auth/session', {
      headers: { cookie: currentCookie },
    });
    expect(await previousCurrent.json()).toEqual({ authenticated: false });

    const leftoverTokens = await harness.database.pool.query<{
      revoked_reason: string | null;
    }>(`select revoked_reason from refresh_tokens where user_id = $1`, [userId]);
    expect(leftoverTokens.rows.length).toBeGreaterThanOrEqual(3);
    expect(leftoverTokens.rows.every((row) => row.revoked_reason !== null)).toBe(true);

    const rebound = await issueCsrf(harness, cookieHeader(changed, second.csrf.cookie));
    const live = await harness.app.request('/api/v1/auth/session', {
      headers: { cookie: rebound.cookie },
    });
    expect(((await live.json()) as { authenticated: boolean }).authenticated).toBe(true);

    const concurrent = await Promise.all([
      postJson(harness, '/api/v1/auth/login', csrf, { email, password: NEW_PASSWORD }),
      postJson(harness, '/api/v1/account/password', rebound, {
        currentPassword: NEW_PASSWORD,
        newPassword: 'violet-orbit-amber-44',
      }),
    ]);
    const changeResponse = concurrent[1];
    expect(changeResponse.status).toBe(200);
    const leftover = await harness.database.pool.query<{ n: string }>(
      `select count(*)::text as n from sessions where revoked_at is null and expires_at > now()`,
    );
    expect(Number(leftover.rows[0]?.n)).toBe(1);
    const oldPasswordLogin = await postJson(harness, '/api/v1/auth/login', csrf, {
      email,
      password: NEW_PASSWORD,
    });
    expect(oldPasswordLogin.status).toBe(401);

    const afterChangeCookie = cookieHeader(changeResponse, rebound.cookie);
    const afterChangeCsrf = await issueCsrf(harness, afterChangeCookie);
    const wrong = await postJson(harness, '/api/v1/account/password', afterChangeCsrf, {
      currentPassword: 'wrong-password-value',
      newPassword: NEW_PASSWORD,
    });
    expect(wrong.status).toBe(400);
    expect(await wrong.json()).toMatchObject({ code: 'CURRENT_PASSWORD_INVALID' });
  });

  it('reads and updates the profile, lists sessions and revokes them with ownership checks', async () => {
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, 'owner@example.com');
    await registerAndVerify(harness, csrf, 'other@example.com');
    const owner = await loginAs(harness, csrf, 'owner@example.com', TEST_PASSWORD);
    const other = await loginAs(harness, csrf, 'other@example.com', TEST_PASSWORD);

    const unauthenticated = await harness.app.request('/api/v1/account/profile');
    expect(unauthenticated.status).toBe(401);

    const profile = await harness.app.request('/api/v1/account/profile', {
      headers: { cookie: owner.csrf.cookie },
    });
    expect(profile.status).toBe(200);
    expect(await profile.json()).toMatchObject({
      email: 'owner@example.com',
      emailVerified: true,
      name: 'User',
      mfaEnabled: false,
    });

    const patched = await harness.app.request('/api/v1/account/profile', {
      method: 'PATCH',
      headers: mutatingHeaders(owner.csrf),
      body: JSON.stringify({
        name: 'Owner',
        avatarUrl: 'https://cdn.example.com/avatar.png',
      }),
    });
    expect(patched.status).toBe(200);
    expect(await patched.json()).toMatchObject({
      name: 'Owner',
      avatarUrl: 'https://cdn.example.com/avatar.png',
    });

    const badAvatar = await harness.app.request('/api/v1/account/profile', {
      method: 'PATCH',
      headers: mutatingHeaders(owner.csrf),
      body: JSON.stringify({ avatarUrl: 'javascript:alert(1)' }),
    });
    expect(badAvatar.status).toBe(400);

    const listed = await harness.app.request('/api/v1/account/sessions', {
      headers: { cookie: owner.csrf.cookie },
    });
    expect(listed.status).toBe(200);
    const sessionsBody = (await listed.json()) as {
      items: Array<{ id: string; isCurrent: boolean }>;
    };
    expect(sessionsBody.items.some((item) => item.isCurrent)).toBe(true);

    const otherSessions = await harness.app.request('/api/v1/account/sessions', {
      headers: { cookie: other.csrf.cookie },
    });
    const otherSessionId = ((await otherSessions.json()) as { items: Array<{ id: string }> })
      .items[0]?.id;
    expect(otherSessionId).toBeDefined();

    const stolen = await harness.app.request(`/api/v1/account/sessions/${otherSessionId}`, {
      method: 'DELETE',
      headers: mutatingHeaders(owner.csrf),
    });
    expect(stolen.status).toBe(404);
    expect(await stolen.json()).toMatchObject({ code: 'SESSION_NOT_FOUND' });

    const extraLogin = await loginAsFresh(harness, 'owner@example.com', TEST_PASSWORD);
    const extraSessions = await harness.app.request('/api/v1/account/sessions', {
      headers: { cookie: extraLogin.csrf.cookie },
    });
    const extraItems = (
      (await extraSessions.json()) as { items: Array<{ id: string; isCurrent: boolean }> }
    ).items;
    const foreign = extraItems.find((item) => !item.isCurrent);
    expect(foreign).toBeDefined();
    const revoked = await harness.app.request(`/api/v1/account/sessions/${foreign?.id}`, {
      method: 'DELETE',
      headers: mutatingHeaders(extraLogin.csrf),
    });
    expect(revoked.status).toBe(204);

    const revokedOthers = await harness.app.request('/api/v1/account/sessions?scope=others', {
      method: 'DELETE',
      headers: mutatingHeaders(extraLogin.csrf),
    });
    expect(revokedOthers.status).toBe(200);

    const logout = await harness.app.request('/api/v1/auth/logout', {
      method: 'POST',
      headers: mutatingHeaders(extraLogin.csrf),
    });
    expect(logout.status).toBe(204);
    const cleared = readSetCookies(logout).find((header) =>
      header.startsWith('__Host-authbase_sid='),
    );
    expect(cleared).toMatch(/Max-Age=0/i);
  });

  it('lists authorized apps and refuses to revoke another user consent', async () => {
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, 'apps-a@example.com');
    await registerAndVerify(harness, csrf, 'apps-b@example.com');
    const userA = await loginAs(harness, csrf, 'apps-a@example.com', TEST_PASSWORD);
    const userB = await loginAs(harness, csrf, 'apps-b@example.com', TEST_PASSWORD);
    const userAId = await userIdByEmail(harness, 'apps-a@example.com');
    const client = await insertPublicClient(harness, 'demo-app-portal');
    await insertConsent(harness, userAId, client.id, ['openid', 'profile']);
    const sessionA = await currentSessionId(harness, userA.csrf.cookie);
    await insertRefreshToken(harness, {
      userId: userAId,
      sessionId: sessionA,
      clientPk: client.id,
    });
    await harness.redis.set(
      'oidc:Grant:grant-a',
      JSON.stringify({ accountId: userAId, clientId: client.clientId }),
    );
    await harness.redis.set('oidc:grant:grant-a', 'grant-a');

    const listed = await harness.app.request('/api/v1/account/apps', {
      headers: { cookie: userA.csrf.cookie },
    });
    expect(listed.status).toBe(200);
    expect(await listed.json()).toMatchObject({
      items: [{ clientId: 'demo-app-portal', scopes: ['openid', 'profile'] }],
    });

    const stolen = await harness.app.request('/api/v1/account/apps/demo-app-portal', {
      method: 'DELETE',
      headers: mutatingHeaders(userB.csrf),
    });
    expect(stolen.status).toBe(404);
    expect(await stolen.json()).toMatchObject({ code: 'CONSENT_NOT_FOUND' });

    const stillThere = await harness.app.request('/api/v1/account/apps', {
      headers: { cookie: userA.csrf.cookie },
    });
    expect(((await stillThere.json()) as { items: unknown[] }).items).toHaveLength(1);

    const revoked = await harness.app.request('/api/v1/account/apps/demo-app-portal', {
      method: 'DELETE',
      headers: mutatingHeaders(userA.csrf),
    });
    expect(revoked.status).toBe(204);
    const empty = await harness.app.request('/api/v1/account/apps', {
      headers: { cookie: userA.csrf.cookie },
    });
    expect(await empty.json()).toEqual({ items: [] });
    const tokens = await harness.database.pool.query<{ revoked_reason: string | null }>(
      `select revoked_reason from refresh_tokens where user_id = $1`,
      [userAId],
    );
    expect(tokens.rows[0]?.revoked_reason).toBe('user_consent_revoked');
    expect(await harness.redis.get('oidc:Grant:grant-a')).toBeNull();

    const missing = await harness.app.request('/api/v1/account/apps/demo-app-portal', {
      method: 'DELETE',
      headers: mutatingHeaders(userA.csrf),
    });
    expect(missing.status).toBe(404);
    expect(await missing.json()).toMatchObject({ code: 'CONSENT_NOT_FOUND' });
  });

  it('keeps consent active when Redis grant cleanup fails so revocation can be retried', async () => {
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, 'apps-retry@example.com');
    const user = await loginAs(harness, csrf, 'apps-retry@example.com', TEST_PASSWORD);
    const userId = await userIdByEmail(harness, 'apps-retry@example.com');
    const client = await insertPublicClient(harness, 'retry-app-portal');
    await insertConsent(harness, userId, client.id, ['openid']);
    await harness.redis.set(
      'oidc:Grant:grant-retry',
      JSON.stringify({ accountId: userId, clientId: client.clientId }),
    );

    const originalScan = harness.redis.scan.bind(harness.redis);
    harness.redis.scan = () => Promise.reject(new Error('redis unavailable'));
    const failed = await harness.app.request('/api/v1/account/apps/retry-app-portal', {
      method: 'DELETE',
      headers: mutatingHeaders(user.csrf),
    });
    expect(failed.status).toBe(503);
    expect(await failed.json()).toMatchObject({ code: 'SERVICE_UNAVAILABLE' });
    harness.redis.scan = originalScan;

    const listed = await harness.app.request('/api/v1/account/apps', {
      headers: { cookie: user.csrf.cookie },
    });
    expect(((await listed.json()) as { items: unknown[] }).items).toHaveLength(1);
    expect(await harness.redis.get('oidc:Grant:grant-retry')).not.toBeNull();

    const retried = await harness.app.request('/api/v1/account/apps/retry-app-portal', {
      method: 'DELETE',
      headers: mutatingHeaders(user.csrf),
    });
    expect(retried.status).toBe(204);
    expect(await harness.redis.get('oidc:Grant:grant-retry')).toBeNull();
  });

  it('does not write passwords, reset tokens, session ids or CSRF tokens to logs', async () => {
    const email = 'logs@example.com';
    const csrf = await issueCsrf(harness);
    await registerAndVerify(harness, csrf, email);
    await postJson(harness, '/api/v1/auth/forgot-password', csrf, { email });
    await waitFor(() => harness.mailer.sent.some((item) => item.kind === 'reset'));
    const token = tokenFromResetMail(harness);
    await postJson(harness, '/api/v1/auth/reset-password', csrf, {
      token,
      newPassword: NEW_PASSWORD,
    });
    const login = await loginAs(harness, csrf, email, NEW_PASSWORD);
    await postJson(harness, '/api/v1/account/password', login.csrf, {
      currentPassword: NEW_PASSWORD,
      newPassword: TEST_PASSWORD,
    });
    const output = harness.logs.join('');
    expect(output).not.toContain(TEST_PASSWORD);
    expect(output).not.toContain(NEW_PASSWORD);
    expect(output).not.toContain(token);
    expect(output).not.toContain(login.csrf.token);
    const sid = cookieValue(login.response, '__Host-authbase_sid');
    if (sid !== undefined) {
      expect(output).not.toContain(sid);
    }
  });
});

describe.skipIf(!infraAvailable)('OIDC grant cleanup', () => {
  it('deletes only the matching account and client grant', async () => {
    const harness = await createAuthHarness();
    await harness.redis.set(
      'oidc:Grant:keep',
      JSON.stringify({ accountId: 'user-b', clientId: 'demo-app-portal' }),
    );
    await harness.redis.set(
      'oidc:Grant:drop',
      JSON.stringify({ accountId: 'user-a', clientId: 'demo-app-portal' }),
    );
    await deleteOidcGrantsForClient({
      redis: harness.redis,
      accountId: 'user-a',
      clientId: 'demo-app-portal',
    });
    expect(await harness.redis.get('oidc:Grant:drop')).toBeNull();
    expect(await harness.redis.get('oidc:Grant:keep')).toContain('user-b');
    await closeTrackedAuthHarnesses();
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
): Promise<Response> {
  return harness.app.request(path, {
    method: 'POST',
    headers: mutatingHeaders(csrf),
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

async function loginAs(
  harness: AuthHarness,
  csrf: CsrfContext,
  email: string,
  password: string,
): Promise<{ response: Response; csrf: CsrfContext }> {
  const response = await postJson(harness, '/api/v1/auth/login', csrf, { email, password });
  expect(response.status).toBe(200);
  const nextCookie = cookieHeader(response, csrf.cookie);
  const rebound = await issueCsrf(harness, nextCookie);
  return { response, csrf: rebound };
}

async function loginAsFresh(
  harness: AuthHarness,
  email: string,
  password: string,
): Promise<{ response: Response; csrf: CsrfContext }> {
  const csrf = await issueCsrf(harness);
  return loginAs(harness, csrf, email, password);
}

function tokenFromResetMail(harness: AuthHarness): string {
  const resetUrl = harness.mailer.sent.find((item) => item.kind === 'reset')?.resetUrl ?? '';
  return new URL(resetUrl).searchParams.get('token') ?? '';
}

async function userIdByEmail(harness: AuthHarness, email: string): Promise<string> {
  const rows = await harness.database.pool.query<{ id: string }>(
    'select id from users where email = $1',
    [email],
  );
  const id = rows.rows[0]?.id;
  if (id === undefined) {
    throw new Error('missing user');
  }
  return id;
}

async function currentSessionId(harness: AuthHarness, cookie: string): Promise<string> {
  const response = await harness.app.request('/api/v1/auth/session', { headers: { cookie } });
  const body = (await response.json()) as { authenticated: boolean; session?: { id: string } };
  if (!body.authenticated || body.session === undefined) {
    throw new Error('missing session');
  }
  return body.session.id;
}

async function insertPublicClient(
  harness: AuthHarness,
  clientId: string,
): Promise<{ id: string; clientId: string }> {
  const id = newId();
  await harness.database.pool.query(
    `insert into oauth_clients (
      id, client_id, name, client_type, redirect_uris, is_first_party, require_consent
    ) values ($1, $2, $3, 'public', $4, false, true)`,
    [id, clientId, 'Demo Portal', ['https://demo.example.com/callback']],
  );
  return { id, clientId };
}

async function insertConsent(
  harness: AuthHarness,
  userId: string,
  clientPk: string,
  scopes: string[],
): Promise<void> {
  await harness.database.pool.query(
    `insert into consents (id, user_id, client_id, scopes) values ($1, $2, $3, $4)`,
    [newId(), userId, clientPk, scopes],
  );
}

async function insertRefreshToken(
  harness: AuthHarness,
  options: { userId: string; sessionId: string | null; clientPk?: string },
): Promise<void> {
  let clientPk = options.clientPk;
  if (clientPk === undefined) {
    const client = await insertPublicClient(
      harness,
      `ab_cli_${newId().replaceAll('-', '').slice(0, 24)}`,
    );
    clientPk = client.id;
  }
  await harness.database.pool.query(
    `insert into refresh_tokens (
      id, token_hash, family_id, client_id, user_id, session_id, scope, expires_at
    ) values ($1, $2, $3, $4, $5, $6, $7, now() + interval '1 day')`,
    [
      newId(),
      hashOpaqueToken(generateOpaqueToken()),
      newId(),
      clientPk,
      options.userId,
      options.sessionId,
      'openid profile',
    ],
  );
}
