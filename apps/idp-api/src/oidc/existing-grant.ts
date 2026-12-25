import { consents, oauthClients, type Database } from '@authbase/db';
import { and, eq, isNull } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import type { Grant, KoaContextWithOIDC } from 'oidc-provider';

import type { IdpEnv } from '../config/env.js';
import { applyGrantedScopes } from './grant.js';

export interface ExistingGrantDeps {
  readonly db: Database;
  readonly redis: Redis;
  readonly env: IdpEnv;
}

export function accountGrantIndexKey(accountId: string, clientId: string): string {
  return `oidc:grant-account:${accountId}:${clientId}`;
}

/**
 * Reloads the OIDC grant that matches an active `consents` row (`FR-OIDC-03`,
 * `FR-OIDC-04`). Session `grantIdFor` alone cannot skip consent after a new
 * login, and first-party implicit consent never went through `/consent`.
 *
 * Existing grants are returned without rewriting `consents`. A reconstructed
 * grant is saved only when Redis no longer holds one. Grant saves do not clear
 * `revokedAt`, so a concurrent revocation stays revoked; cleanup then drops
 * only the grant this loader wrote.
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
    return undefined;
  }

  const existing = await findIndexedGrant(ctx, deps.redis, accountId, clientId);
  const grant =
    existing === undefined
      ? await reconstructGrant(ctx, deps, accountId, clientId)
      : await reconcileExistingGrant(ctx, deps, existing, accountId, clientId);
  if (grant === undefined) {
    return undefined;
  }
  if ((await activeConsentScopes(deps.db, accountId, clientId)) === undefined) {
    await discardRestoredGrant(grant);
    return undefined;
  }
  return grant;
}

async function reconcileExistingGrant(
  ctx: KoaContextWithOIDC,
  deps: ExistingGrantDeps,
  grant: Grant,
  accountId: string,
  clientId: string,
): Promise<Grant | undefined> {
  const latest = await activeConsentScopes(deps.db, accountId, clientId);
  if (latest === undefined) {
    return undefined;
  }
  if (grantCovers(grant, latest)) {
    return grant;
  }
  applyGrantedScopes(grant, deps.env.issuer, latest.join(' '));
  await grant.save();
  return confirmConsentStillActive(deps, grant, accountId, clientId);
}

async function reconstructGrant(
  ctx: KoaContextWithOIDC,
  deps: ExistingGrantDeps,
  accountId: string,
  clientId: string,
): Promise<Grant | undefined> {
  const latest = await activeConsentScopes(deps.db, accountId, clientId);
  if (latest === undefined) {
    return undefined;
  }
  const grant = new ctx.oidc.provider.Grant({ accountId, clientId });
  applyGrantedScopes(grant, deps.env.issuer, latest.join(' '));
  await grant.save();
  return confirmConsentStillActive(deps, grant, accountId, clientId);
}

async function confirmConsentStillActive(
  deps: ExistingGrantDeps,
  grant: Grant,
  accountId: string,
  clientId: string,
): Promise<Grant | undefined> {
  const latest = await activeConsentScopes(deps.db, accountId, clientId);
  if (latest !== undefined) {
    if (!grantCovers(grant, latest)) {
      applyGrantedScopes(grant, deps.env.issuer, latest.join(' '));
      await grant.save();
      const confirmed = await activeConsentScopes(deps.db, accountId, clientId);
      if (confirmed === undefined) {
        await discardRestoredGrant(grant);
        return undefined;
      }
    }
    return grant;
  }
  await discardRestoredGrant(grant);
  return undefined;
}

async function discardRestoredGrant(grant: Grant): Promise<void> {
  // Adapter destroy drops the account index only when it still points at this
  // grant, so a newer consent grant is left in place.
  await grant.destroy();
}

async function findIndexedGrant(
  ctx: KoaContextWithOIDC,
  redis: Redis,
  accountId: string,
  clientId: string,
): Promise<Grant | undefined> {
  const grantId = await redis.get(accountGrantIndexKey(accountId, clientId));
  if (grantId === null || grantId.length === 0) {
    return undefined;
  }
  return ctx.oidc.provider.Grant.find(grantId);
}

function grantCovers(grant: Grant, scopes: readonly string[]): boolean {
  const encountered = new Set(
    grant
      .getOIDCScopeEncountered()
      .split(' ')
      .filter((scope) => scope.length > 0),
  );
  return scopes.every((scope) => encountered.has(scope));
}

async function activeConsentScopes(
  db: Database,
  userId: string,
  clientPublicId: string,
): Promise<string[] | undefined> {
  const clientPk = await clientPkFor(db, clientPublicId);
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

async function clientPkFor(db: Database, clientPublicId: string): Promise<string | undefined> {
  const clients = await db
    .select({ id: oauthClients.id })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientPublicId))
    .limit(1);
  return clients[0]?.id;
}
