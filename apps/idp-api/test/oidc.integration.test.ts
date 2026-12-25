import { serve } from '@hono/node-server';
import {
  computeS256CodeChallenge,
  createMasterKeyring,
  encryptAtRest,
  generateSigningKey,
  hashClientSecret,
  hashOpaqueToken,
  signingKeyAad,
} from '@authbase/crypto';
import { consents, newId, oauthClients, sessions, signingKeys, users } from '@authbase/db';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { OidcAdapter } from '../src/oidc/adapter.js';
import {
  TEST_PEPPER,
  closeTrackedAuthHarnesses,
  createAuthHarness,
  probeAuthInfra,
  resetAuthRedis,
  type AuthHarness,
} from './helpers.js';

const infraAvailable = await probeAuthInfra();
const REDIRECT_URI = 'http://localhost:3001/api/auth/callback';
const CLIENT_ID = 'demo-app-1';
const CLIENT_SECRET = 'ab_sec_oidc_test_client_secret_value_01';

describe.skipIf(!infraAvailable)('OIDC authorize engine', () => {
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

  it('serves discovery 3.1 and public-only JWKS', async () => {
    const discovery = await fetch(`${origin}/.well-known/openid-configuration`, {
      headers: {
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'auth.authbase.local',
      },
    });
    expect(discovery.status).toBe(200);
    expect(discovery.headers.get('cache-control')).toBe('public, max-age=3600');
    const document = (await discovery.json()) as Record<string, unknown>;
    expect(document.response_modes_supported).toEqual(['query']);
    expect(document.grant_types_supported).toEqual(['authorization_code', 'refresh_token']);
    expect(document.code_challenge_methods_supported).toEqual(['S256']);
    expect(document.authorization_endpoint).toBe('https://auth.authbase.local/oauth/authorize');

    const jwks = await fetch(`${origin}/.well-known/jwks.json`, {
      headers: {
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'auth.authbase.local',
      },
    });
    expect(jwks.status).toBe(200);
    expect(jwks.headers.get('cache-control')).toBe(
      'public, max-age=300, stale-while-revalidate=60',
    );
    const body = (await jwks.json()) as { keys: Array<Record<string, unknown>> };
    expect(body.keys.length).toBeGreaterThan(0);
    for (const key of body.keys) {
      expect(key).not.toHaveProperty('d');
      expect(key).not.toHaveProperty('p');
      expect(key).not.toHaveProperty('q');
      expect(key.use).toBe('sig');
    }
  });

  it('rejects missing PKCE and code_challenge_method=plain', async () => {
    const missing = await authorize(origin, authorizeQuery({ omit: ['code_challenge'] }));
    expect(missing.status).toBeGreaterThanOrEqual(300);
    expect(missing.status).toBeLessThan(400);
    expect(locationError(missing)).toBe('invalid_request');

    const plain = await authorize(
      origin,
      authorizeQuery({ code_challenge_method: 'plain', code_challenge: 'plain-challenge-value' }),
    );
    expect(locationError(plain)).toBe('invalid_request');
  });

  it('rejects scope without openid and response_mode=fragment without creating an interaction', async () => {
    const noOpenid = await authorize(origin, authorizeQuery({ scope: 'profile' }));
    expect(locationError(noOpenid)).toBe('invalid_scope');
    const missingScope = authorizeQuery();
    missingScope.delete('scope');
    expect(locationError(await authorize(origin, missingScope))).toBe('invalid_scope');
    expect(new URL(noOpenid.headers.get('location') ?? '').searchParams.get('iss')).toBe(
      harness.env.issuer,
    );

    const fragment = await authorize(origin, authorizeQuery({ response_mode: 'fragment' }));
    expect(locationError(fragment)).toBe('unsupported_response_mode');
    expect(await interactionKeys(harness)).toEqual([]);
  });

  it('rejects a non-exact or private-scheme redirect_uri without redirecting to it', async () => {
    const mismatch = await authorize(
      origin,
      authorizeQuery({ redirect_uri: 'http://localhost:3001/api/auth/callback/' }),
    );
    expect(mismatch.headers.get('location') ?? '').toContain('/error?error=invalid_redirect_uri');
    expect(mismatch.headers.get('location') ?? '').not.toContain('localhost:3001');

    const privateScheme = await authorize(
      origin,
      authorizeQuery({ redirect_uri: 'com.example.app:/callback' }),
    );
    expect(privateScheme.headers.get('location') ?? '').toContain(
      '/error?error=invalid_redirect_uri',
    );
  });

  it('creates an interaction for a valid authorize request and sets Path=/ on the interaction cookie', async () => {
    const response = await authorize(origin, authorizeQuery());
    expect(response.status).toBeGreaterThanOrEqual(300);
    expect(response.status).toBeLessThan(400);
    const location = response.headers.get('location') ?? '';
    expect(location).toMatch(/\/login\?interaction=/);
    const cookies = response.headers.getSetCookie();
    const interaction = cookies.find((cookie) => cookie.startsWith('__Host-authbase_interaction='));
    expect(interaction).toBeDefined();
    expect(interaction).toMatch(/Path=\//i);
    expect(cookies.some((cookie) => cookie.startsWith('__Host-authbase_sid='))).toBe(false);
    expect(response.headers.get('x-frame-options')).toBe('DENY');
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect(response.headers.get('referrer-policy')).toBe('no-referrer');
    expect(response.headers.get('content-security-policy')).toBe(
      "default-src 'none'; frame-ancestors 'none'",
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await interactionKeys(harness)).not.toEqual([]);
  });

  it('rejects a duplicated scope parameter without creating an interaction', async () => {
    const params = authorizeQuery();
    params.append('scope', 'profile');
    const response = await authorize(origin, params);
    expect(locationError(response)).toBe('invalid_request');
    expect(await interactionKeys(harness)).toEqual([]);
  });

  it('creates an interaction for a valid POST authorize request', async () => {
    const response = await fetch(`${origin}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'auth.authbase.local',
      },
      body: authorizeQuery().toString(),
    });
    expect(response.status).toBeGreaterThanOrEqual(300);
    expect(response.status).toBeLessThan(400);
    expect(response.headers.get('location') ?? '').toMatch(/\/login\?interaction=/);
    expect(await interactionKeys(harness)).not.toEqual([]);
  });

  it('enforces the E10 resume guard before the engine', async () => {
    const started = await authorize(origin, authorizeQuery());
    const location = started.headers.get('location') ?? '';
    const uid = new URL(location, origin).searchParams.get('interaction');
    expect(uid).toBeTruthy();
    const cookies = started.headers.getSetCookie();
    const interaction = cookiePair(cookies, '__Host-authbase_interaction');
    const denied = await fetch(`${origin}/oauth/authorize/${uid ?? ''}`, {
      redirect: 'manual',
      headers: {
        cookie: interaction ?? '',
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'auth.authbase.local',
      },
    });
    expect(denied.headers.get('location') ?? '').toContain('/error?error=invalid_request');
  });

  it('stores SHA-256 digests of opaque codes and never logs the plaintext', async () => {
    const adapter = new OidcAdapter('AuthorizationCode', {
      db: harness.database.db,
      redis: harness.redis,
      clientSecretPepper: harness.env.clientSecretPepper,
    });
    const code = 'plaintext-authorization-code-value-0123456789';
    await adapter.upsert(
      code,
      {
        kind: 'AuthorizationCode',
        jti: code,
        clientId: CLIENT_ID,
        accountId: newId(),
        grantId: 'grant-1',
        redirectUri: REDIRECT_URI,
        codeChallenge: 'a'.repeat(43),
        codeChallengeMethod: 'S256',
        scope: 'openid',
        sessionUid: newId(),
      },
      60,
    );
    const digest = hashOpaqueToken(code);
    const stored = await harness.redis.get(`oidc:AuthorizationCode:${digest}`);
    expect(stored).toBeTruthy();
    expect(stored).not.toContain(code);
    const keys = await harness.redis.keys('*');
    expect(keys.some((key) => key.includes(code))).toBe(false);
    const found = await adapter.find(code);
    expect(found?.jti).toBe(code);
    expect(harness.logs.join('\n')).not.toContain(code);
  });

  it('lets only one concurrent consume succeed for an authorization code', async () => {
    const adapter = new OidcAdapter('AuthorizationCode', {
      db: harness.database.db,
      redis: harness.redis,
      clientSecretPepper: harness.env.clientSecretPepper,
    });
    const code = 'concurrent-authorization-code-value-0123456789';
    await adapter.upsert(code, { kind: 'AuthorizationCode', jti: code, scope: 'openid' }, 60);
    const results = await Promise.allSettled([adapter.consume(code), adapter.consume(code)]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((result) => result.status === 'rejected')).toHaveLength(1);
    const found = await adapter.find(code);
    expect(found?.consumed).toEqual(expect.any(Number));
  });

  it('does not restore a revoked or expired session by uid', async () => {
    const userId = newId();
    const sessionId = newId();
    await harness.database.db.insert(users).values({
      id: userId,
      email: `oidc-session-${userId}@example.com`,
      passwordHash: '$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$c29tZWhhc2g',
      name: 'OIDC Session',
      status: 'active',
    });
    await harness.database.db.insert(sessions).values({
      id: sessionId,
      userId,
      tokenHash: hashOpaqueToken(`session-token-${sessionId}`),
      expiresAt: new Date(Date.now() + 60_000),
    });
    const adapter = new OidcAdapter('Session', {
      db: harness.database.db,
      redis: harness.redis,
      clientSecretPepper: harness.env.clientSecretPepper,
    });
    await adapter.upsert(
      `session-token-${sessionId}`,
      { kind: 'Session', uid: sessionId, accountId: userId },
      60,
    );
    expect(await adapter.findByUid(sessionId)).toMatchObject({ uid: sessionId, accountId: userId });

    await harness.database.db
      .update(sessions)
      .set({ revokedAt: new Date() })
      .where(eq(sessions.id, sessionId));
    expect(await adapter.findByUid(sessionId)).toBeUndefined();

    await harness.database.db
      .update(sessions)
      .set({ revokedAt: null, expiresAt: new Date(Date.now() - 1000) })
      .where(eq(sessions.id, sessionId));
    expect(await adapter.findByUid(sessionId)).toBeUndefined();
  });

  it('does not un-revoke a consent when a grant is saved', async () => {
    const userId = newId();
    await harness.database.db.insert(users).values({
      id: userId,
      email: `oidc-grant-${userId}@example.com`,
      passwordHash: '$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$c29tZWhhc2g',
      name: 'OIDC Grant',
      status: 'active',
    });
    const clients = await harness.database.db
      .select({ id: oauthClients.id })
      .from(oauthClients)
      .where(eq(oauthClients.clientId, CLIENT_ID))
      .limit(1);
    const clientPk = clients[0]?.id;
    expect(clientPk).toBeTruthy();
    await harness.database.db.insert(consents).values({
      id: newId(),
      userId,
      clientId: clientPk ?? '',
      scopes: ['openid'],
      revokedAt: new Date(),
    });

    const adapter = new OidcAdapter('Grant', {
      db: harness.database.db,
      redis: harness.redis,
      clientSecretPepper: harness.env.clientSecretPepper,
    });
    await adapter.upsert('grant-after-revoke', {
      kind: 'Grant',
      jti: 'grant-after-revoke',
      accountId: userId,
      clientId: CLIENT_ID,
      openid: { scope: 'openid profile' },
    });

    const stored = await harness.database.pool.query<{
      revoked_at: Date | null;
      scopes: string[];
    }>('SELECT revoked_at, scopes FROM consents WHERE user_id = $1', [userId]);
    expect(stored.rows[0]?.revoked_at).not.toBeNull();
    expect(stored.rows[0]?.scopes).toEqual(['openid']);
  });

  it('drops the account grant index only for the grant being destroyed', async () => {
    const userId = newId();
    await harness.database.db.insert(users).values({
      id: userId,
      email: `oidc-grant-index-${userId}@example.com`,
      passwordHash: '$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$c29tZWhhc2g',
      name: 'OIDC Grant Index',
      status: 'active',
    });
    const adapter = new OidcAdapter('Grant', {
      db: harness.database.db,
      redis: harness.redis,
      clientSecretPepper: harness.env.clientSecretPepper,
    });
    await adapter.upsert('grant-old', {
      kind: 'Grant',
      jti: 'grant-old',
      accountId: userId,
      clientId: CLIENT_ID,
      openid: { scope: 'openid' },
    });
    await harness.redis.set(`oidc:grant-account:${userId}:${CLIENT_ID}`, 'grant-new');
    await adapter.destroy('grant-old');
    expect(await harness.redis.get(`oidc:grant-account:${userId}:${CLIENT_ID}`)).toBe('grant-new');
  });

  it('returns an anonymous provider session stored under its uid', async () => {
    const adapter = new OidcAdapter('Session', {
      db: harness.database.db,
      redis: harness.redis,
      clientSecretPepper: harness.env.clientSecretPepper,
    });
    const uid = 'nOidProviderSessionUid1';
    await adapter.upsert(
      'anonymous-session-cookie-token',
      { kind: 'Session', uid, iat: 1, exp: 2 },
      60,
    );
    expect(await adapter.findByUid(uid)).toMatchObject({ uid, kind: 'Session' });
  });

  it('does not let an untrusted peer forge forwarded issuer headers', async () => {
    const response = await fetch(`${origin}/.well-known/openid-configuration`, {
      headers: {
        'x-forwarded-host': 'evil.example',
        'x-forwarded-proto': 'https',
      },
    });
    const document = (await response.json()) as { issuer: string };
    expect(document.issuer).toBe(harness.env.issuer);
  });
});

interface AuthorizeQueryOverrides {
  readonly omit?: readonly string[];
  readonly [key: string]: string | readonly string[] | undefined;
}

function authorizeQuery(overrides: AuthorizeQueryOverrides = {}): URLSearchParams {
  const verifier = 'v'.repeat(43);
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: 'openid profile',
    code_challenge: computeS256CodeChallenge(verifier),
    code_challenge_method: 'S256',
    state: 'state-1',
    nonce: 'nonce-1',
  });
  for (const [key, value] of Object.entries(overrides)) {
    if (key === 'omit' || typeof value !== 'string') {
      continue;
    }
    params.set(key, value);
  }
  for (const key of overrides.omit ?? []) {
    params.delete(key);
  }
  return params;
}

async function authorize(origin: string, params: URLSearchParams): Promise<Response> {
  return fetch(`${origin}/oauth/authorize?${params.toString()}`, {
    redirect: 'manual',
    headers: {
      'x-forwarded-proto': 'https',
      'x-forwarded-host': 'auth.authbase.local',
    },
  });
}

function locationError(response: Response): string | null {
  const location = response.headers.get('location');
  if (location === null) {
    return null;
  }
  return new URL(location, 'https://auth.authbase.local').searchParams.get('error');
}

async function interactionKeys(harness: AuthHarness): Promise<string[]> {
  const prefix = `${harness.env.redisKeyPrefix}:`;
  const keys = await harness.redis.keys('*');
  return keys.filter((key) => key.startsWith(prefix) && key.includes('oidc:Interaction:'));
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
  await harness.database.db.insert(oauthClients).values({
    id: newId(),
    clientId: CLIENT_ID,
    clientSecretHash: hashClientSecret(
      CLIENT_SECRET,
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

async function resetOidcTables(harness: AuthHarness): Promise<void> {
  await harness.database.pool.query(`
    TRUNCATE TABLE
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
