import { consents, oauthClients, type Database } from '@authbase/db';
import { and, eq, isNull } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import type { Grant, KoaContextWithOIDC } from 'oidc-provider';

import type { IdpEnv } from '../config/env.js';
import { applyGrantedScopes } from './grant.js';

const GRANT_KEY_PREFIX = 'oidc:Grant:';

export interface ExistingGrantDeps {
  readonly db: Database;
  readonly redis: Redis;
  readonly env: IdpEnv;
}

/**
 * Reloads the OIDC grant that matches an active `consents` row (`FR-OIDC-03`,
 * `FR-OIDC-04`). Session `grantIdFor` alone cannot skip consent after a new
 * login, and first-party implicit consent never went through `/consent`.
 */
export async function loadExistingGrant(
  ctx: KoaContextWithOIDC,
  deps: ExistingGrantDeps,
): Promise<Grant | undefined> {
  const accountId = ctx.oidc.account?.accountId ?? ctx.oidc.session?.accountId;
  const clientId = ctx.oidc.client?.clientId;
  if (accountId === undefined || clientId === undefined) {
    return undefined;
  }

  const consentScopes = await activeConsentScopes(deps.db, accountId, clientId);
  if (consentScopes === undefined) {
    return grantFromSession(ctx);
  }

  const existingId = await findGrantId(deps.redis, accountId, clientId);
  const existing =
    existingId === undefined ? undefined : await ctx.oidc.provider.Grant.find(existingId);
  const grant =
    existing ??
    new ctx.oidc.provider.Grant({
      accountId,
      clientId,
    });
  applyGrantedScopes(grant, deps.env.issuer, consentScopes.join(' '));
  await grant.save();
  return grant;
}

async function grantFromSession(ctx: KoaContextWithOIDC): Promise<Grant | undefined> {
  const clientId = ctx.oidc.client?.clientId;
  if (clientId === undefined) {
    return undefined;
  }
  const grantId = ctx.oidc.result?.consent?.grantId ?? ctx.oidc.session?.grantIdFor(clientId);
  if (typeof grantId !== 'string' || grantId.length === 0) {
    return undefined;
  }
  return ctx.oidc.provider.Grant.find(grantId);
}

async function activeConsentScopes(
  db: Database,
  userId: string,
  clientPublicId: string,
): Promise<string[] | undefined> {
  const clients = await db
    .select({ id: oauthClients.id })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientPublicId))
    .limit(1);
  const clientPk = clients[0]?.id;
  if (clientPk === undefined) {
    return undefined;
  }
  const rows = await db
    .select({ scopes: consents.scopes })
    .from(consents)
    .where(
      and(eq(consents.userId, userId), eq(consents.clientId, clientPk), isNull(consents.revokedAt)),
    )
    .limit(1);
  const scopes = rows[0]?.scopes;
  if (scopes === undefined || scopes.length === 0) {
    return undefined;
  }
  return scopes;
}

async function findGrantId(
  redis: Redis,
  accountId: string,
  clientId: string,
): Promise<string | undefined> {
  let cursor = '0';
  do {
    const prefix = redis.options.keyPrefix ?? '';
    const [next, keys] = await redis.scan(
      cursor,
      'MATCH',
      `${prefix}${GRANT_KEY_PREFIX}*`,
      'COUNT',
      100,
    );
    cursor = next;
    for (const reported of keys) {
      const logicalKey = stripRedisPrefix(redis, reported);
      const raw = await redis.get(logicalKey);
      if (raw === null) {
        continue;
      }
      const payload = parseGrantPayload(raw);
      if (payload?.accountId === accountId && payload.clientId === clientId) {
        return logicalKey.slice(GRANT_KEY_PREFIX.length);
      }
    }
  } while (cursor !== '0');
  return undefined;
}

function stripRedisPrefix(redis: Redis, key: string): string {
  const prefix = redis.options.keyPrefix ?? '';
  if (prefix.length > 0 && key.startsWith(prefix)) {
    return key.slice(prefix.length);
  }
  return key;
}

function parseGrantPayload(
  raw: string,
): { readonly accountId?: unknown; readonly clientId?: unknown } | undefined {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) {
      return undefined;
    }
    return {
      accountId: 'accountId' in parsed ? parsed.accountId : undefined,
      clientId: 'clientId' in parsed ? parsed.clientId : undefined,
    };
  } catch {
    return undefined;
  }
}
