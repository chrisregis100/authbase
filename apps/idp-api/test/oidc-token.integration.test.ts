import { serve } from '@hono/node-server';
import {
  computeS256CodeChallenge,
  createMasterKeyring,
  encryptAtRest,
  generateOpaqueToken,
  generateSigningKey,
  hashClientSecret,
  hashOpaqueToken,
  hashPassword,
  signingKeyAad,
} from '@authbase/crypto';
import {
  AccessTokenClaimsSchema,
  IdTokenClaimsSchema,
  UserInfoClaimsSchema,
} from '@authbase/contracts';
import {
  auditLogs,
  authorizationCodes,
  newId,
  oauthClients,
  refreshTokens,
  sessions,
  signingKeys,
  users,
} from '@authbase/db';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { applyGrantedScopes } from '../src/oidc/grant.js';
import { OidcAdapter } from '../src/oidc/adapter.js';
import { getProviderRuntime } from '../src/oidc/provider.js';
import {
  TEST_PASSWORD,
  TEST_PEPPER,
  closeTrackedAuthHarnesses,
  createAuthHarness,
  probeAuthInfra,
  resetAuthRedis,
  type AuthHarness,
} from './helpers.js';

const infraAvailable = await probeAuthInfra();
const REDIRECT_URI = 'http://localhost:3001/api/auth/callback';
const POST_LOGOUT_URI = 'http://localhost:3001';
const CLIENT_ID = 'demo-app-1';
const CLIENT_SECRET = 'local-fixture-oidc-client-secret';
const PUBLIC_CLIENT_ID = 'demo-app-public';
const OTHER_CLIENT_ID = 'demo-app-2';
const OTHER_CLIENT_SECRET = 'local-fixture-oidc-other-secret';
const VERIFIER = 'v'.repeat(43);
const ISSUER = 'https://auth.authbase.local';
const USERINFO_AUD = `${ISSUER}/oauth/userinfo`;
const PROXY_HEADERS = {
  'x-forwarded-proto': 'https',
  'x-forwarded-host': 'auth.authbase.local',
};

describe.skipIf(!infraAvailable)('OIDC token, userinfo, revoke and logout', () => {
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
    await resetOidcTables(harness);
    await resetAuthRedis(harness.redis, harness.env.redisKeyPrefix);
    harness.logs.splice(0, harness.logs.length);
    await seedOidcFixtures(harness);
  });

  afterAll(async () => {
    await closeServer();
    await closeTrackedAuthHarnesses();
  });

  it('exchanges an authorization code with PKCE S256 and issues spec claims', async () => {
    const issued = await issueCode(harness, origin, {
      scope: 'openid profile email offline_access',
    });
    const token = await exchangeCode(origin, issued);
    expect(token.status).toBe(200);
    expect(token.headers.get('cache-control')).toBe('no-store');
    expect(token.headers.get('pragma')).toBe('no-cache');
    const body = (await token.json()) as TokenResponse;
    expect(body.token_type).toBe('Bearer');
    expect(body.expires_in).toBe(900);
    expect(body.refresh_token).toEqual(expect.any(String));
    expect(body.scope.split(' ').sort()).toEqual(
      ['email', 'offline_access', 'openid', 'profile'].sort(),
    );

    const access = decodeJwt(body.access_token);
    expect(access.header.typ).toBe('at+jwt');
    expect(access.header.alg).toBe('RS256');
    const accessClaims = AccessTokenClaimsSchema.parse(access.payload);
    expect(accessClaims.iss).toBe(ISSUER);
    expect(accessClaims.aud).toBe(USERINFO_AUD);
    expect(accessClaims.client_id).toBe(CLIENT_ID);
    expect(accessClaims.sub).toBe(issued.userId);
    expect(accessClaims.sid).toBe(issued.sessionId);
    expect(accessClaims.amr).toEqual(['pwd']);
    expect(accessClaims.nbf).toBe(accessClaims.iat);

    const idToken = decodeJwt(body.id_token);
    expect(idToken.header.typ).toBe('JWT');
    const idClaims = IdTokenClaimsSchema.parse(idToken.payload);
    expect(idClaims.aud).toBe(CLIENT_ID);
    expect(idClaims.nonce).toBe('nonce-1');
    expect(idClaims.sid).toBe(issued.sessionId);
    expect(idClaims.email).toBe(issued.email);
    expect(idClaims.name).toBe('OIDC Token User');

    const events = await auditEvents(harness);
    expect(events).toContain('oidc.code_exchanged');
    expect(harness.logs.join('\n')).not.toContain(body.access_token);
    expect(harness.logs.join('\n')).not.toContain(issued.code);
    if (body.refresh_token !== undefined) {
      expect(harness.logs.join('\n')).not.toContain(body.refresh_token);
    }
  });

  it('rejects a wrong code_verifier and a public client without PKCE material', async () => {
    const issued = await issueCode(harness, origin, { scope: 'openid profile' });
    const wrong = await exchangeCode(origin, issued, { verifier: 'w'.repeat(43) });
    expect(wrong.status).toBe(400);
    expect(await wrong.json()).toMatchObject({ error: 'invalid_grant' });

    const publicIssued = await issueCode(harness, origin, {
      clientId: PUBLIC_CLIENT_ID,
      secret: undefined,
      scope: 'openid',
    });
    const missingVerifier = await fetch(`${origin}/oauth/token`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...PROXY_HEADERS,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: publicIssued.code,
        redirect_uri: REDIRECT_URI,
        client_id: PUBLIC_CLIENT_ID,
      }),
    });
    expect(missingVerifier.status).toBe(400);
  });

  it('rejects authorization code replay and revokes tokens issued from that code', async () => {
    const issued = await issueCode(harness, origin, {
      scope: 'openid profile offline_access',
    });
    const first = await exchangeCode(origin, issued);
    expect(first.status).toBe(200);
    const tokens = (await first.json()) as TokenResponse;

    const replay = await exchangeCode(origin, issued);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });

    const userinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(userinfo.status).toBe(401);
    expect(userinfo.headers.get('www-authenticate')).toBe('Bearer error="invalid_token"');

    if (tokens.refresh_token !== undefined) {
      const refreshed = await refresh(origin, tokens.refresh_token);
      expect(refreshed.status).toBe(400);
    }
    const sessionRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, issued.sessionId));
    expect(sessionRows[0]?.revokedAt).toBeNull();
    expect(await auditEvents(harness)).toContain('oidc.code_reuse_blocked');
    expect(await auditEvents(harness)).not.toContain('oidc.refresh_reuse_detected');
  });

  it('does not restore a tombstoned grant after code replay', async () => {
    const issued = await issueCode(harness, origin, {
      scope: 'openid profile offline_access',
    });
    const first = await exchangeCode(origin, issued);
    expect(first.status).toBe(200);
    const codeRows = await harness.database.db
      .select({ grantId: authorizationCodes.grantId })
      .from(authorizationCodes)
      .where(eq(authorizationCodes.codeHash, hashOpaqueToken(issued.code)));
    const grantId = codeRows[0]?.grantId;
    expect(grantId).toEqual(expect.any(String));

    const replay = await exchangeCode(origin, issued);
    expect(replay.status).toBe(400);

    const adapter = new OidcAdapter('Grant', {
      db: harness.database.db,
      redis: harness.redis,
      clientSecretPepper: harness.env.clientSecretPepper,
    });
    await adapter.upsert(grantId ?? '', {
      kind: 'Grant',
      jti: grantId ?? '',
      accountId: issued.userId,
      clientId: issued.clientId,
      openid: { scope: 'openid profile offline_access' },
    });
    expect(await adapter.find(grantId ?? '')).toBeUndefined();
    expect(await harness.redis.get(`oidc:Grant:${grantId}`)).toBeNull();

    const later = await authorizeExistingSession(origin, issued);
    const laterExchange = await exchangeCode(origin, later);
    expect(laterExchange.status).toBe(200);
    const laterTokens = (await laterExchange.json()) as TokenResponse;
    const laterUserinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${laterTokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(laterUserinfo.status).toBe(200);
  });

  it('revokes issued tokens when a consumed code is replayed after Redis expiry', async () => {
    const issued = await issueCode(harness, origin, {
      scope: 'openid profile offline_access',
    });
    const first = await exchangeCode(origin, issued);
    expect(first.status).toBe(200);
    const tokens = (await first.json()) as TokenResponse;
    const later = await issueCode(harness, origin, {
      scope: 'openid profile offline_access',
      session: issued,
    });
    const laterExchange = await exchangeCode(origin, later);
    expect(laterExchange.status).toBe(200);
    const laterTokens = (await laterExchange.json()) as TokenResponse;
    const digest = hashOpaqueToken(issued.code);
    await harness.redis.del(`oidc:AuthorizationCode:${digest}`);
    await harness.redis.del(`oidc:consumed-code:${digest}`);

    const replay = await exchangeCode(origin, issued);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });

    const userinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(userinfo.status).toBe(401);
    if (tokens.refresh_token !== undefined) {
      const refreshed = await refresh(origin, tokens.refresh_token);
      expect(refreshed.status).toBe(400);
    }
    const laterUserinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${laterTokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(laterUserinfo.status).toBe(200);
    if (laterTokens.refresh_token !== undefined) {
      const laterRefresh = await refresh(origin, laterTokens.refresh_token);
      expect(laterRefresh.status).toBe(200);
    }
    const sessionRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, issued.sessionId));
    expect(sessionRows[0]?.revokedAt).toBeNull();
    expect(await auditEvents(harness)).toContain('oidc.code_reuse_blocked');
  });

  it('revokes an access-only grant when a consumed code is replayed after Redis expiry', async () => {
    const issued = await issueCode(harness, origin, {
      scope: 'openid profile',
    });
    const first = await exchangeCode(origin, issued);
    expect(first.status).toBe(200);
    const tokens = (await first.json()) as TokenResponse;
    expect(tokens.refresh_token).toBeUndefined();
    const later = await issueCode(harness, origin, {
      scope: 'openid profile',
      session: issued,
    });
    const laterExchange = await exchangeCode(origin, later);
    expect(laterExchange.status).toBe(200);
    const laterTokens = (await laterExchange.json()) as TokenResponse;
    const digest = hashOpaqueToken(issued.code);
    await harness.redis.del(`oidc:AuthorizationCode:${digest}`);
    await harness.redis.del(`oidc:consumed-code:${digest}`);

    const replay = await exchangeCode(origin, issued);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });

    const userinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(userinfo.status).toBe(401);
    const laterUserinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${laterTokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(laterUserinfo.status).toBe(200);
    const sessionRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, issued.sessionId));
    expect(sessionRows[0]?.revokedAt).toBeNull();
    expect(await auditEvents(harness)).toContain('oidc.code_reuse_blocked');
  });

  it('does not treat a code-reuse revoked refresh as SEC-10 after rotation', async () => {
    const issued = await issueCode(harness, origin, {
      scope: 'openid offline_access',
    });
    const first = (await (await exchangeCode(origin, issued)).json()) as TokenResponse;
    expect(first.refresh_token).toEqual(expect.any(String));
    const rotated = await refresh(origin, first.refresh_token ?? '');
    expect(rotated.status).toBe(200);

    const replay = await exchangeCode(origin, issued);
    expect(replay.status).toBe(400);

    const reusedRotated = await refresh(origin, first.refresh_token ?? '');
    expect(reusedRotated.status).toBe(400);
    const sessionRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, issued.sessionId));
    expect(sessionRows[0]?.revokedAt).toBeNull();
    expect(await auditEvents(harness)).not.toContain('oidc.refresh_reuse_detected');
  });

  it('serializes concurrent code exchanges so reuse revocation covers issued tokens', async () => {
    const issued = await issueCode(harness, origin, {
      scope: 'openid profile offline_access',
    });
    const [left, right] = await Promise.all([
      exchangeCode(origin, issued),
      exchangeCode(origin, issued),
    ]);
    const statuses = [left.status, right.status].sort();
    expect(statuses).toEqual([200, 400]);
    const winner = left.status === 200 ? left : right;
    const tokens = (await winner.json()) as TokenResponse;
    const userinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(userinfo.status).toBe(401);
    if (tokens.refresh_token !== undefined) {
      const refreshed = await refresh(origin, tokens.refresh_token);
      expect(refreshed.status).toBe(400);
    }
  });

  it('rotates refresh tokens and revokes the family on reuse (SEC-10)', async () => {
    const issued = await issueCode(harness, origin, {
      scope: 'openid offline_access',
    });
    const first = (await (await exchangeCode(origin, issued)).json()) as TokenResponse;
    expect(first.refresh_token).toEqual(expect.any(String));
    const rotated = await refresh(origin, first.refresh_token ?? '');
    expect(rotated.status).toBe(200);
    const second = (await rotated.json()) as TokenResponse;
    expect(second.refresh_token).toEqual(expect.any(String));
    expect(second.refresh_token).not.toBe(first.refresh_token);

    const reuse = await refresh(origin, first.refresh_token ?? '');
    expect(reuse.status).toBe(400);
    expect(await reuse.json()).toMatchObject({ error: 'invalid_grant' });

    const afterReuse = await refresh(origin, second.refresh_token ?? '');
    expect(afterReuse.status).toBe(400);

    const family = await harness.database.db.select().from(refreshTokens);
    expect(family.length).toBeGreaterThan(1);
    expect(family.every((row) => row.revokedAt !== null)).toBe(true);
    expect(family.every((row) => row.revokedReason === 'reuse_detected')).toBe(true);
    expect(await auditEvents(harness)).toContain('oidc.refresh_reuse_detected');
    expect(await auditEvents(harness)).toContain('oidc.token_refreshed');
  });

  it('does not treat a client-revoked refresh token as SEC-10 reuse', async () => {
    const issued = await issueCode(harness, origin, { scope: 'openid offline_access' });
    const tokens = (await (await exchangeCode(origin, issued)).json()) as TokenResponse;
    expect(tokens.refresh_token).toEqual(expect.any(String));

    const revoked = await revoke(
      origin,
      tokens.refresh_token ?? '',
      CLIENT_ID,
      CLIENT_SECRET,
      'refresh_token',
    );
    expect(revoked.status).toBe(200);

    const afterRevoke = await refresh(origin, tokens.refresh_token ?? '');
    expect(afterRevoke.status).toBe(400);
    expect(await afterRevoke.json()).toMatchObject({ error: 'invalid_grant' });

    const sessionRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, issued.sessionId));
    expect(sessionRows[0]?.revokedAt).toBeNull();
    expect(await auditEvents(harness)).not.toContain('oidc.refresh_reuse_detected');
  });

  it('returns scoped userinfo claims and RFC 6750 errors', async () => {
    const issued = await issueCode(harness, origin, { scope: 'openid profile' });
    const tokens = (await (await exchangeCode(origin, issued)).json()) as TokenResponse;

    const missing = await fetch(`${origin}/oauth/userinfo`, { headers: PROXY_HEADERS });
    expect(missing.status).toBe(401);
    expect(missing.headers.get('www-authenticate')).toBe('Bearer error="invalid_token"');
    expect(missing.headers.get('cache-control')).toBe('no-store');

    const invalid = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: 'Bearer not-a-jwt', ...PROXY_HEADERS },
    });
    expect(invalid.status).toBe(401);

    const ok = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(ok.status).toBe(200);
    expect(ok.headers.get('cache-control')).toBe('no-store');
    const claims = UserInfoClaimsSchema.parse(await ok.json());
    expect(claims.sub).toBe(issued.userId);
    expect(claims.name).toBe('OIDC Token User');
    expect(claims.email).toBeUndefined();

    const posted = await fetch(`${origin}/oauth/userinfo`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(posted.status).toBe(200);
  });

  it('revokes tokens with RFC 7009 anti-oracle 200 responses', async () => {
    const issued = await issueCode(harness, origin, { scope: 'openid offline_access' });
    const tokens = (await (await exchangeCode(origin, issued)).json()) as TokenResponse;

    const unknown = await revoke(origin, 'unknown-refresh-token-value', CLIENT_ID, CLIENT_SECRET);
    expect(unknown.status).toBe(200);
    expect(await unknown.text()).toBe('');

    const otherClient = await revoke(
      origin,
      tokens.refresh_token ?? '',
      OTHER_CLIENT_ID,
      OTHER_CLIENT_SECRET,
    );
    expect(otherClient.status).toBe(200);
    expect(await otherClient.text()).toBe('');

    const stillValid = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(stillValid.status).toBe(200);

    const revoked = await revoke(
      origin,
      tokens.refresh_token ?? '',
      CLIENT_ID,
      CLIENT_SECRET,
      'refresh_token',
    );
    expect(revoked.status).toBe(200);
    const after = await refresh(origin, tokens.refresh_token ?? '');
    expect(after.status).toBe(400);

    const revokedAccess = await revoke(
      origin,
      tokens.access_token,
      CLIENT_ID,
      CLIENT_SECRET,
      'access_token',
    );
    expect(revokedAccess.status).toBe(200);
    const userinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(userinfo.status).toBe(401);
    expect(userinfo.headers.get('www-authenticate')).toBe('Bearer error="invalid_token"');
    expect(await auditEvents(harness)).toContain('oidc.token_revoked');
  });

  it('performs RP-initiated logout and rejects an unregistered post_logout_redirect_uri', async () => {
    const issued = await issueCode(harness, origin, { scope: 'openid profile' });
    const tokens = (await (await exchangeCode(origin, issued)).json()) as TokenResponse;

    const unregistered = await fetch(
      `${origin}/oauth/logout?${new URLSearchParams({
        id_token_hint: tokens.id_token,
        post_logout_redirect_uri: 'http://localhost:3001/not-registered',
        state: 'logout-state',
      }).toString()}`,
      { redirect: 'manual', headers: { cookie: issued.cookie, ...PROXY_HEADERS } },
    );
    expect(unregistered.status).toBe(400);

    const logout = await fetch(
      `${origin}/oauth/logout?${new URLSearchParams({
        id_token_hint: tokens.id_token,
        post_logout_redirect_uri: POST_LOGOUT_URI,
        state: 'logout-state',
      }).toString()}`,
      { redirect: 'manual', headers: { cookie: issued.cookie, ...PROXY_HEADERS } },
    );
    expect(logout.status).toBe(302);
    const location = new URL(logout.headers.get('location') ?? '');
    expect(location.origin).toBe(POST_LOGOUT_URI);
    expect(location.pathname === '/' || location.pathname === '').toBe(true);
    expect(location.searchParams.get('state')).toBe('logout-state');

    const sessionRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, issued.sessionId));
    expect(sessionRows[0]?.revokedAt).not.toBeNull();
    expect(await auditEvents(harness)).toContain('auth.logout');

    const userinfo = await fetch(`${origin}/oauth/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}`, ...PROXY_HEADERS },
    });
    expect(userinfo.status).toBe(401);
  });

  it('does not end an unrelated session when id_token_hint names another sid', async () => {
    const hinted = await issueCode(harness, origin, { scope: 'openid profile' });
    const hintedTokens = (await (await exchangeCode(origin, hinted)).json()) as TokenResponse;
    const current = await issueCode(harness, origin, { scope: 'openid profile' });
    await exchangeCode(origin, current);

    const logout = await fetch(
      `${origin}/oauth/logout?${new URLSearchParams({
        id_token_hint: hintedTokens.id_token,
        post_logout_redirect_uri: POST_LOGOUT_URI,
        state: 'logout-state',
      }).toString()}`,
      { redirect: 'manual', headers: { cookie: current.cookie, ...PROXY_HEADERS } },
    );
    expect(logout.status).toBe(302);

    const hintedSession = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, hinted.sessionId));
    const currentSession = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, current.sessionId));
    expect(hintedSession[0]?.revokedAt).not.toBeNull();
    expect(currentSession[0]?.revokedAt).toBeNull();
    const setCookie = logout.headers.getSetCookie().join('\n');
    expect(setCookie).not.toContain('__Host-authbase_sid=;');
  });

  it('ends the current session when no-hint logout is confirmed after the cookie changes', async () => {
    const startedSession = await issueCode(harness, origin, { scope: 'openid' });
    await exchangeCode(origin, startedSession);
    const current = await issueCode(harness, origin, { scope: 'openid' });
    await exchangeCode(origin, current);

    const started = await fetch(`${origin}/oauth/logout`, {
      redirect: 'manual',
      headers: { cookie: startedSession.cookie, ...PROXY_HEADERS },
    });
    expect(started.status).toBe(303);
    const pendingId = new URL(started.headers.get('location') ?? '').searchParams.get('logout');
    const confirm = await fetch(`${origin}/logout/confirm?logout=${pendingId ?? ''}`, {
      headers: { cookie: current.cookie, ...PROXY_HEADERS },
    });
    const html = await confirm.text();
    const csrf = html.match(/name="csrf" value="([^"]+)"/)?.[1];
    const csrfCookie = cookiePair(confirm.headers.getSetCookie(), '__Host-authbase_csrf');
    const posted = await fetch(`${origin}/logout/confirm`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        origin: ISSUER,
        cookie: `${current.cookie}; ${csrfCookie ?? ''}`,
        ...PROXY_HEADERS,
      },
      body: new URLSearchParams({ logout: pendingId ?? '', csrf: csrf ?? '' }),
    });
    expect(posted.status).toBe(303);

    const startedRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, startedSession.sessionId));
    const currentRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, current.sessionId));
    expect(startedRows[0]?.revokedAt).toBeNull();
    expect(currentRows[0]?.revokedAt).not.toBeNull();
  });

  it('requires confirmation when logout has no valid id_token_hint', async () => {
    const issued = await issueCode(harness, origin, { scope: 'openid' });
    await exchangeCode(origin, issued);

    const started = await fetch(`${origin}/oauth/logout`, {
      redirect: 'manual',
      headers: { cookie: issued.cookie, ...PROXY_HEADERS },
    });
    expect(started.status).toBe(303);
    const confirmUrl = new URL(started.headers.get('location') ?? '');
    expect(confirmUrl.pathname).toBe('/logout/confirm');
    const pendingId = confirmUrl.searchParams.get('logout');
    expect(pendingId).toBeTruthy();

    const confirm = await fetch(`${origin}/logout/confirm?logout=${pendingId ?? ''}`, {
      headers: { cookie: issued.cookie, ...PROXY_HEADERS },
    });
    expect(confirm.status).toBe(200);
    const html = await confirm.text();
    expect(html).toContain('Confirmer la déconnexion');
    const csrf = html.match(/name="csrf" value="([^"]+)"/)?.[1];
    expect(csrf).toBeTruthy();
    const csrfCookie = cookiePair(confirm.headers.getSetCookie(), '__Host-authbase_csrf');

    const denied = await fetch(`${origin}/logout/confirm`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: `${issued.cookie}; ${csrfCookie ?? ''}`,
        ...PROXY_HEADERS,
      },
      body: new URLSearchParams({ logout: pendingId ?? '', csrf: csrf ?? '' }),
    });
    expect(denied.status).toBe(400);

    const posted = await fetch(`${origin}/logout/confirm`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        origin: ISSUER,
        cookie: `${issued.cookie}; ${csrfCookie ?? ''}`,
        ...PROXY_HEADERS,
      },
      body: new URLSearchParams({ logout: pendingId ?? '', csrf: csrf ?? '' }),
    });
    expect(posted.status).toBe(303);
    const sessionRows = await harness.database.db
      .select()
      .from(sessions)
      .where(eq(sessions.id, issued.sessionId));
    expect(sessionRows[0]?.revokedAt).not.toBeNull();
  });

  it('accepts client_secret_post for a confidential client', async () => {
    const issued = await issueCode(harness, origin, { scope: 'openid' });
    const response = await fetch(`${origin}/oauth/token`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...PROXY_HEADERS,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: issued.code,
        redirect_uri: REDIRECT_URI,
        code_verifier: VERIFIER,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
      }),
    });
    expect(response.status).toBe(200);
  });
});

interface TokenResponse {
  readonly access_token: string;
  readonly id_token: string;
  readonly refresh_token?: string;
  readonly token_type: string;
  readonly expires_in: number;
  readonly scope: string;
}

interface IssuedCode {
  readonly code: string;
  readonly cookie: string;
  readonly userId: string;
  readonly sessionId: string;
  readonly email: string;
  readonly clientId: string;
  readonly secret: string | undefined;
}

async function issueCode(
  harness: AuthHarness,
  origin: string,
  input: {
    readonly scope: string;
    readonly clientId?: string;
    readonly secret?: string;
    readonly session?: IssuedCode;
  },
): Promise<IssuedCode> {
  const clientId = input.clientId ?? CLIENT_ID;
  const secret =
    input.secret === undefined && input.clientId === undefined ? CLIENT_SECRET : input.secret;
  const email = input.session?.email ?? `oidc-token-${newId()}@example.com`;
  const userId = input.session?.userId ?? newId();
  const sessionId = input.session?.sessionId ?? newId();
  const sessionToken = input.session?.cookie.split('=')[1] ?? generateOpaqueToken();
  if (input.session === undefined) {
    const passwordHash = await hashPassword(TEST_PASSWORD, { memoryCostKiB: 19456 });
    await harness.database.db.insert(users).values({
      id: userId,
      email,
      emailVerifiedAt: new Date(),
      passwordHash,
      name: 'OIDC Token User',
      status: 'active',
    });
    await harness.database.db.insert(sessions).values({
      id: sessionId,
      userId,
      tokenHash: hashOpaqueToken(sessionToken),
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
      amr: ['pwd'],
    });
  }

  const runtime = await getProviderRuntime({
    env: harness.env,
    db: harness.database.db,
    redis: harness.redis,
    logger: (await import('../src/logging/logger.js')).createLogger({ level: 'error' }),
  });
  if (runtime === undefined) {
    throw new Error('provider runtime missing');
  }
  const grant = new runtime.provider.Grant({ accountId: userId, clientId });
  applyGrantedScopes(grant, harness.env.issuer, input.scope);
  const grantId = await grant.save();

  const adapter = new OidcAdapter('Session', {
    db: harness.database.db,
    redis: harness.redis,
    clientSecretPepper: harness.env.clientSecretPepper,
  });
  const now = Math.floor(Date.now() / 1000);
  await adapter.upsert(
    sessionToken,
    {
      kind: 'Session',
      jti: sessionToken,
      uid: sessionId,
      accountId: userId,
      authorizations: {
        [clientId]: { grantId, sid: sessionId },
      },
      iat: now,
      exp: now + 3600,
      loginTs: now,
      amr: ['pwd'],
    },
    3600,
  );

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    scope: input.scope,
    code_challenge: computeS256CodeChallenge(VERIFIER),
    code_challenge_method: 'S256',
    state: 'state-1',
    nonce: 'nonce-1',
  });
  const cookie = `__Host-authbase_sid=${sessionToken}`;
  const authorized = await fetch(`${origin}/oauth/authorize?${params.toString()}`, {
    redirect: 'manual',
    headers: { cookie, ...PROXY_HEADERS },
  });
  const location = authorized.headers.get('location') ?? '';
  const redirected = new URL(location, REDIRECT_URI);
  const code = redirected.searchParams.get('code');
  if (code === null) {
    throw new Error(`authorize did not return a code: ${authorized.status} ${location}`);
  }
  return { code, cookie, userId, sessionId, email, clientId, secret };
}

async function authorizeExistingSession(origin: string, session: IssuedCode): Promise<IssuedCode> {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: session.clientId,
    redirect_uri: REDIRECT_URI,
    scope: 'openid profile offline_access',
    code_challenge: computeS256CodeChallenge(VERIFIER),
    code_challenge_method: 'S256',
    state: 'state-2',
    nonce: 'nonce-2',
  });
  const authorized = await fetch(`${origin}/oauth/authorize?${params.toString()}`, {
    redirect: 'manual',
    headers: { cookie: session.cookie, ...PROXY_HEADERS },
  });
  const location = authorized.headers.get('location') ?? '';
  const redirected = new URL(location, REDIRECT_URI);
  const code = redirected.searchParams.get('code');
  if (code === null) {
    throw new Error(`authorize did not return a code: ${authorized.status} ${location}`);
  }
  return { ...session, code };
}

async function exchangeCode(
  origin: string,
  issued: IssuedCode,
  overrides: { readonly verifier?: string } = {},
): Promise<Response> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: issued.code,
    redirect_uri: REDIRECT_URI,
    code_verifier: overrides.verifier ?? VERIFIER,
  });
  const headers: Record<string, string> = {
    'content-type': 'application/x-www-form-urlencoded',
    ...PROXY_HEADERS,
  };
  if (issued.secret === undefined) {
    body.set('client_id', issued.clientId);
  } else {
    headers.authorization = basic(issued.clientId, issued.secret);
  }
  return fetch(`${origin}/oauth/token`, { method: 'POST', headers, body });
}

async function refresh(origin: string, refreshToken: string): Promise<Response> {
  return fetch(`${origin}/oauth/token`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basic(CLIENT_ID, CLIENT_SECRET),
      ...PROXY_HEADERS,
    },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    }),
  });
}

async function revoke(
  origin: string,
  token: string,
  clientId: string,
  secret: string,
  hint?: string,
): Promise<Response> {
  const body = new URLSearchParams({ token });
  if (hint !== undefined) {
    body.set('token_type_hint', hint);
  }
  return fetch(`${origin}/oauth/revoke`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basic(clientId, secret),
      ...PROXY_HEADERS,
    },
    body,
  });
}

function basic(clientId: string, secret: string): string {
  return `Basic ${Buffer.from(`${clientId}:${secret}`, 'utf8').toString('base64')}`;
}

function decodeJwt(token: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
} {
  const [header, payload] = token.split('.');
  return {
    header: JSON.parse(Buffer.from(header ?? '', 'base64url').toString('utf8')) as Record<
      string,
      unknown
    >,
    payload: JSON.parse(Buffer.from(payload ?? '', 'base64url').toString('utf8')) as Record<
      string,
      unknown
    >,
  };
}

async function auditEvents(harness: AuthHarness): Promise<string[]> {
  const rows = await harness.database.db.select({ eventType: auditLogs.eventType }).from(auditLogs);
  return rows.map((row) => row.eventType);
}

function cookiePair(cookies: string[], name: string): string | undefined {
  for (const header of cookies) {
    const [pair] = header.split(';');
    if (pair?.startsWith(`${name}=`)) {
      return pair;
    }
  }
  return undefined;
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
  const pepper = Uint8Array.from(Buffer.from(TEST_PEPPER, 'hex'));
  await harness.database.db.insert(oauthClients).values([
    {
      id: newId(),
      clientId: CLIENT_ID,
      clientSecretHash: hashClientSecret(CLIENT_SECRET, pepper),
      name: 'Demo App 1',
      clientType: 'confidential',
      isFirstParty: false,
      redirectUris: [REDIRECT_URI],
      postLogoutRedirectUris: [POST_LOGOUT_URI],
      allowedScopes: ['openid', 'profile', 'email', 'offline_access'],
      grantTypes: ['authorization_code', 'refresh_token'],
      requirePkce: true,
      requireConsent: true,
      status: 'active',
    },
    {
      id: newId(),
      clientId: OTHER_CLIENT_ID,
      clientSecretHash: hashClientSecret(OTHER_CLIENT_SECRET, pepper),
      name: 'Demo App 2',
      clientType: 'confidential',
      isFirstParty: false,
      redirectUris: [REDIRECT_URI],
      postLogoutRedirectUris: [POST_LOGOUT_URI],
      allowedScopes: ['openid', 'profile', 'email', 'offline_access'],
      grantTypes: ['authorization_code', 'refresh_token'],
      requirePkce: true,
      requireConsent: true,
      status: 'active',
    },
    {
      id: newId(),
      clientId: PUBLIC_CLIENT_ID,
      clientSecretHash: null,
      name: 'Demo Public',
      clientType: 'public',
      isFirstParty: false,
      redirectUris: [REDIRECT_URI],
      postLogoutRedirectUris: [POST_LOGOUT_URI],
      allowedScopes: ['openid', 'profile', 'email', 'offline_access'],
      grantTypes: ['authorization_code', 'refresh_token'],
      requirePkce: true,
      requireConsent: true,
      status: 'active',
    },
  ]);
}

async function resetOidcTables(harness: AuthHarness): Promise<void> {
  await harness.database.pool.query(`
    TRUNCATE TABLE
      audit_logs,
      authorization_codes,
      refresh_tokens,
      consents,
      oauth_clients,
      signing_keys,
      sessions,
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
