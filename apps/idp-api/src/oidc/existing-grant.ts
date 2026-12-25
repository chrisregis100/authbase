import {
  parseScopeParameter,
  REQUEST_ID_HEADER_NAME,
  SCOPES,
  type Scope,
} from '@authbase/contracts';
import { consents, newId, oauthClients, users, type Database } from '@authbase/db';
import { and, eq, isNull } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import type { Grant, KoaContextWithOIDC } from 'oidc-provider';
import type { Logger } from 'pino';
import { v7 as uuidv7 } from 'uuid';

import type { IdpEnv } from '../config/env.js';
import { isValidRequestId } from '../middleware/request-id.js';
import { writeAuditLog } from '../services/audit.js';
import { applyGrantedScopes } from './grant.js';

export interface ExistingGrantDeps {
  readonly db: Database;
  readonly redis: Redis;
  readonly env: IdpEnv;
  readonly logger: Logger;
}

interface AuthorizeClient {
  readonly id: string;
  readonly clientId: string;
  readonly isFirstParty: boolean;
  readonly requireConsent: boolean;
  readonly allowedScopes: readonly string[];
  readonly status: 'active' | 'disabled';
}

export function accountGrantIndexKey(accountId: string, clientId: string): string {
  return `oidc:grant-account:${accountId}:${clientId}`;
}

/**
 * Reloads the OIDC grant that matches an active `consents` row (`FR-OIDC-03`,
 * `FR-OIDC-04`). Session `grantIdFor` alone cannot skip consent after a new
 * login, and first-party implicit consent never went through `/consent`.
 *
 * When the IdP session already exists, a first-party client with
 * `requireConsent=false` and no `prompt=consent` persists implicit consent and
 * a grant here so the first visit skips `/consent`. Revoked consent stays
 * revoked.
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

  const client = await loadAuthorizeClient(deps.db, clientId);
  if (client === undefined || client.status !== 'active') {
    return undefined;
  }

  await persistFirstPartyImplicitConsentIfNeeded(ctx, deps, accountId, client);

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

async function persistFirstPartyImplicitConsentIfNeeded(
  ctx: KoaContextWithOIDC,
  deps: ExistingGrantDeps,
  accountId: string,
  client: AuthorizeClient,
): Promise<void> {
  if (!allowsSilentFirstPartyConsent(client, promptParam(ctx))) {
    return;
  }
  if (await consentIsRevoked(deps.db, accountId, client.id)) {
    return;
  }
  if (!(await accountCanReceiveImplicitConsent(deps.db, accountId))) {
    return;
  }

  const requested = requestedScopes(ctx, client);
  if (requested.length === 0) {
    return;
  }

  const previous = await activeConsentScopes(deps.db, accountId, client.clientId);
  if (previous !== undefined && requested.every((scope) => previous.includes(scope))) {
    return;
  }

  const persisted = await upsertActiveConsent({
    db: deps.db,
    userId: accountId,
    clientPk: client.id,
    scopes: requested,
  });
  if (persisted === undefined) {
    return;
  }
  const addedScopes = persisted.filter((scope) => !(previous ?? []).includes(scope));

  try {
    await writeAuditLog(
      deps.db,
      auditContextFromOidc(ctx),
      {
        eventType: previous === undefined ? 'consent.granted' : 'consent.updated',
        outcome: 'success',
        metadata: {
          scopes: persisted,
          ...(addedScopes.length > 0 ? { addedScopes } : {}),
          implicit: true,
        },
        actorUserId: accountId,
        targetUserId: accountId,
        sessionId: ctx.oidc.session?.uid ?? null,
        clientId: client.clientId,
      },
      deps.logger,
    );
  } catch (error) {
    deps.logger.warn({ err: error }, 'implicit first-party consent audit failed');
  }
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

async function consentIsRevoked(db: Database, userId: string, clientPk: string): Promise<boolean> {
  const rows = await db
    .select({ revokedAt: consents.revokedAt })
    .from(consents)
    .where(and(eq(consents.userId, userId), eq(consents.clientId, clientPk)))
    .limit(1);
  const revokedAt = rows[0]?.revokedAt;
  return revokedAt !== undefined && revokedAt !== null;
}

async function upsertActiveConsent(input: {
  readonly db: Database;
  readonly userId: string;
  readonly clientPk: string;
  readonly scopes: readonly string[];
}): Promise<string[] | undefined> {
  const now = new Date();
  return input.db.transaction(async (tx) => {
    await tx
      .insert(consents)
      .values({
        id: newId(),
        userId: input.userId,
        clientId: input.clientPk,
        scopes: [...input.scopes],
        grantedAt: now,
        updatedAt: now,
        revokedAt: null,
      })
      .onConflictDoNothing({
        target: [consents.userId, consents.clientId],
      });

    const locked = await tx
      .select({
        id: consents.id,
        scopes: consents.scopes,
        revokedAt: consents.revokedAt,
      })
      .from(consents)
      .where(and(eq(consents.userId, input.userId), eq(consents.clientId, input.clientPk)))
      .for('update')
      .limit(1);
    const row = locked[0];
    if (row === undefined || row.revokedAt !== null) {
      return undefined;
    }

    const union = uniqueScopes([...row.scopes, ...input.scopes]);
    if (union.length !== row.scopes.length || union.some((scope) => !row.scopes.includes(scope))) {
      await tx
        .update(consents)
        .set({ scopes: union, updatedAt: now })
        .where(and(eq(consents.id, row.id), isNull(consents.revokedAt)));
    }

    const confirmed = await tx
      .select({ scopes: consents.scopes })
      .from(consents)
      .where(and(eq(consents.id, row.id), isNull(consents.revokedAt)))
      .limit(1);
    const scopes = confirmed[0]?.scopes;
    if (scopes === undefined || scopes.length === 0) {
      return undefined;
    }
    return scopes;
  });
}

async function clientPkFor(db: Database, clientPublicId: string): Promise<string | undefined> {
  const clients = await db
    .select({ id: oauthClients.id })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientPublicId))
    .limit(1);
  return clients[0]?.id;
}

async function loadAuthorizeClient(
  db: Database,
  clientPublicId: string,
): Promise<AuthorizeClient | undefined> {
  const rows = await db
    .select({
      id: oauthClients.id,
      clientId: oauthClients.clientId,
      isFirstParty: oauthClients.isFirstParty,
      requireConsent: oauthClients.requireConsent,
      allowedScopes: oauthClients.allowedScopes,
      status: oauthClients.status,
    })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientPublicId))
    .limit(1);
  return rows[0];
}

async function accountCanReceiveImplicitConsent(db: Database, accountId: string): Promise<boolean> {
  const rows = await db
    .select({
      status: users.status,
      emailVerifiedAt: users.emailVerifiedAt,
    })
    .from(users)
    .where(eq(users.id, accountId))
    .limit(1);
  const user = rows[0];
  return user !== undefined && user.status === 'active' && user.emailVerifiedAt !== null;
}

function allowsSilentFirstPartyConsent(
  client: AuthorizeClient,
  prompt: string | undefined,
): boolean {
  return client.isFirstParty && !client.requireConsent && !promptIncludesConsent(prompt);
}

function requestedScopes(ctx: KoaContextWithOIDC, client: AuthorizeClient): string[] {
  const raw =
    typeof ctx.oidc.params?.scope === 'string' && ctx.oidc.params.scope.length > 0
      ? ctx.oidc.params.scope
      : client.allowedScopes.join(' ');
  const allowed = new Set(client.allowedScopes);
  return uniqueScopes(parseScopeParameter(raw)).filter(
    (scope) => isScope(scope) && allowed.has(scope),
  );
}

function promptParam(ctx: KoaContextWithOIDC): string | undefined {
  const prompt = ctx.oidc.params?.prompt;
  return typeof prompt === 'string' && prompt.length > 0 ? prompt : undefined;
}

function promptIncludesConsent(prompt: string | undefined): boolean {
  if (prompt === undefined) {
    return false;
  }
  return prompt.split(/\s+/).includes('consent');
}

function isScope(value: string): value is Scope {
  return (SCOPES as readonly string[]).includes(value);
}

function uniqueScopes(scopes: readonly string[]): string[] {
  return [...new Set(scopes.filter((scope) => scope.length > 0))];
}

function auditContextFromOidc(ctx: KoaContextWithOIDC): {
  readonly ipAddress: string;
  readonly userAgent: string | undefined;
  readonly requestId: string;
} {
  const requestId = ctx.get(REQUEST_ID_HEADER_NAME);
  const userAgent = ctx.get('user-agent');
  return {
    ipAddress: ctx.ip.length > 0 ? ctx.ip : '0.0.0.0',
    userAgent: userAgent.length > 0 ? userAgent : undefined,
    requestId: isValidRequestId(requestId.trim()) ? requestId.trim().toLowerCase() : uuidv7(),
  };
}
