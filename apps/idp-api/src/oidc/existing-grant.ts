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
 * grant is saved only when Redis no longer holds one, then consent is re-read
 * so a concurrent revocation cannot be undone by `#mirrorGrant`.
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
  if (existing !== undefined) {
    return reconcileExistingGrant(ctx, deps, existing, accountId, clientId);
  }
  return reconstructGrant(ctx, deps, accountId, clientId);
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
        await discardRestoredGrant(deps, grant, accountId, clientId);
        return undefined;
      }
    }
    return grant;
  }
  await discardRestoredGrant(deps, grant, accountId, clientId);
  return undefined;
}

async function discardRestoredGrant(
  deps: ExistingGrantDeps,
  grant: Grant,
  accountId: string,
  clientId: string,
): Promise<void> {
  await grant.destroy();
  await deps.redis.del(accountGrantIndexKey(accountId, clientId));
  const clientPk = await clientPkFor(deps.db, clientId);
  if (clientPk === undefined) {
    return;
  }
  const now = new Date();
  await deps.db
    .update(consents)
    .set({ revokedAt: now, updatedAt: now })
    .where(
      and(
        eq(consents.userId, accountId),
        eq(consents.clientId, clientPk),
        isNull(consents.revokedAt),
      ),
    );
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
