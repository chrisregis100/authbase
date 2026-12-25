import {
  claimsForScopes,
  parseScopeParameter,
  UserInfoClaimsSchema,
  type Scope,
  SCOPES,
} from '@authbase/contracts';
import { hashOpaqueToken } from '@authbase/crypto';
import { oauthClients, sessions, users, type Database } from '@authbase/db';
import { and, eq, gt, isNull } from 'drizzle-orm';
import type { Context } from 'hono';
import type { Redis } from 'ioredis';

import type { AppEnv } from '../context.js';
import {
  readBearerToken,
  wwwAuthenticateInsufficientScope,
  wwwAuthenticateInvalidToken,
} from './bearer.js';
import { userinfoEndpoint } from './discovery.js';
import { activeConsentExists } from './grant-revoke.js';
import { loadPublishedSigningKeys } from './jwks.js';
import { verifyAccessTokenJwt } from './jwt-verify.js';

export async function handleUserInfo(c: Context<AppEnv>): Promise<Response> {
  c.header('Cache-Control', 'no-store');
  c.header('Pragma', 'no-cache');

  const token = readBearerToken(c.req.header('authorization'));
  if (token === undefined) {
    return unauthorized(c);
  }

  const keys = await loadPublishedSigningKeys({
    db: c.get('db'),
    masterKeys: c.get('env').masterKeys,
    activeEncryptionKeyVersion: c.get('env').activeEncryptionKeyVersion,
    logger: c.get('logger'),
  });
  const verified = verifyAccessTokenJwt({
    token,
    keys,
    issuer: c.get('env').issuer,
    audience: userinfoEndpoint(c.get('env').issuer),
  });
  if (!verified.ok) {
    return unauthorized(c);
  }

  const scopes = parseScopeParameter(verified.value.claims.scope);
  if (!scopes.includes('openid')) {
    return insufficientScope(c);
  }

  const allowed = await accessTokenStillActive({
    db: c.get('db'),
    redis: c.get('redis'),
    claims: verified.value.claims,
  });
  if (!allowed) {
    return unauthorized(c);
  }

  const userRows = await c
    .get('db')
    .select()
    .from(users)
    .where(eq(users.id, verified.value.claims.sub))
    .limit(1);
  const user = userRows[0];
  if (user === undefined || user.status !== 'active') {
    return unauthorized(c);
  }

  const granted = scopes.filter((scope): scope is Scope =>
    (SCOPES as readonly string[]).includes(scope),
  );
  const claimNames = new Set(claimsForScopes(granted));
  const body = UserInfoClaimsSchema.parse({
    sub: user.id,
    ...(claimNames.has('name') ? { name: user.name } : {}),
    ...(claimNames.has('picture') && user.avatarUrl !== null ? { picture: user.avatarUrl } : {}),
    ...(claimNames.has('updated_at')
      ? { updated_at: Math.floor(user.updatedAt.getTime() / 1000) }
      : {}),
    ...(claimNames.has('email') ? { email: user.email } : {}),
    ...(claimNames.has('email_verified') ? { email_verified: user.emailVerifiedAt !== null } : {}),
  });
  return c.json(body, 200);
}

async function accessTokenStillActive(input: {
  readonly db: Database;
  readonly redis: Redis;
  readonly claims: {
    readonly jti: string;
    readonly sub: string;
    readonly client_id: string;
    readonly sid: string;
  };
}): Promise<boolean> {
  const stored = await input.redis.get(`oidc:AccessToken:${hashOpaqueToken(input.claims.jti)}`);
  if (stored === null) {
    return false;
  }
  const clientRows = await input.db
    .select({ status: oauthClients.status })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, input.claims.client_id))
    .limit(1);
  if (clientRows[0]?.status !== 'active') {
    return false;
  }
  const sessionRows = await input.db
    .select({ user: users, session: sessions })
    .from(sessions)
    .innerJoin(users, eq(sessions.userId, users.id))
    .where(
      and(
        eq(sessions.id, input.claims.sid),
        isNull(sessions.revokedAt),
        gt(sessions.expiresAt, new Date()),
      ),
    )
    .limit(1);
  const session = sessionRows[0];
  if (session === undefined || session.user.status !== 'active') {
    return false;
  }
  if (session.user.id !== input.claims.sub) {
    return false;
  }
  return activeConsentExists({
    db: input.db,
    userId: input.claims.sub,
    clientPublicId: input.claims.client_id,
  });
}

function unauthorized(c: Context<AppEnv>): Response {
  c.header('WWW-Authenticate', wwwAuthenticateInvalidToken());
  return c.body(null, 401);
}

function insufficientScope(c: Context<AppEnv>): Response {
  c.header('WWW-Authenticate', wwwAuthenticateInsufficientScope());
  return c.body(null, 403);
}
