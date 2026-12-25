import {
  decodeCursor,
  encodeCursor,
  findRedirectUriViolation,
  type CreateClientRequest,
  type ListClientsQuery,
  type OAuthClient as OAuthClientDto,
  type RotateClientSecretRequest,
  type UpdateClientRequest,
} from '@authbase/contracts';
import { generateClientId, generateClientSecret, hashClientSecret } from '@authbase/crypto';
import {
  consents,
  newId,
  oauthClients,
  refreshTokens,
  type Database,
  type OAuthClient,
} from '@authbase/db';
import { and, desc, eq, ilike, isNull, lt, or } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import type { Logger } from 'pino';

import type { IdpEnv } from '../config/env.js';
import { ApiRequestError } from '../http/api-error.js';
import { writeAuditLog, type AuditContext } from './audit.js';
import { deleteOidcArtifactsForClient } from './oidc-grant.js';

const CLIENT_ID_ATTEMPTS = 5;

export interface AdminClientDeps {
  readonly db: Database;
  readonly redis: Redis;
  readonly env: IdpEnv;
  readonly logger: Logger;
}

export async function listAdminClients(
  deps: AdminClientDeps,
  query: ListClientsQuery,
): Promise<{ items: OAuthClientDto[]; pageInfo: { nextCursor: string | null; hasMore: boolean } }> {
  const cursor = parseCursor(query.cursor);
  const filters = [];
  if (query.status !== undefined) {
    filters.push(eq(oauthClients.status, query.status));
  }
  if (query.search !== undefined) {
    const pattern = `%${escapeLike(query.search)}%`;
    filters.push(or(ilike(oauthClients.name, pattern), ilike(oauthClients.clientId, pattern)));
  }
  if (cursor !== undefined) {
    filters.push(
      or(
        lt(oauthClients.createdAt, cursor.createdAt),
        and(eq(oauthClients.createdAt, cursor.createdAt), lt(oauthClients.id, cursor.id)),
      ),
    );
  }

  const rows = await deps.db
    .select()
    .from(oauthClients)
    .where(filters.length > 0 ? and(...filters) : undefined)
    .orderBy(desc(oauthClients.createdAt), desc(oauthClients.id))
    .limit(query.limit + 1);

  const hasMore = rows.length > query.limit;
  const page = hasMore ? rows.slice(0, query.limit) : rows;
  const last = page[page.length - 1];
  return {
    items: page.map(toClientDto),
    pageInfo: {
      hasMore,
      nextCursor:
        hasMore && last !== undefined
          ? encodeCursor({ id: last.id, sortKey: last.createdAt.toISOString() })
          : null,
    },
  };
}

export async function getAdminClient(deps: AdminClientDeps, id: string): Promise<OAuthClientDto> {
  return toClientDto(await requireClient(deps.db, id));
}

export async function createAdminClient(
  deps: AdminClientDeps,
  input: CreateClientRequest,
  actorUserId: string,
  audit: AuditContext,
): Promise<{ client: OAuthClientDto; clientSecret?: string }> {
  assertRedirectUris(deps.env, {
    redirectUris: input.redirectUris,
    postLogoutRedirectUris: input.postLogoutRedirectUris,
    backchannelLogoutUri: input.backchannelLogoutUri ?? null,
  });

  const clientSecret = input.clientType === 'confidential' ? generateClientSecret() : undefined;
  const clientSecretHash =
    clientSecret === undefined ? null : hashClientSecret(clientSecret, deps.env.clientSecretPepper);

  let created: OAuthClient | undefined;
  for (let attempt = 0; attempt < CLIENT_ID_ATTEMPTS; attempt += 1) {
    try {
      const [row] = await deps.db
        .insert(oauthClients)
        .values({
          id: newId(),
          clientId: generateClientId(),
          clientSecretHash,
          name: input.name,
          description: input.description ?? null,
          logoUrl: input.logoUrl ?? null,
          clientType: input.clientType,
          isFirstParty: input.isFirstParty,
          redirectUris: input.redirectUris,
          postLogoutRedirectUris: input.postLogoutRedirectUris,
          backchannelLogoutUri: input.backchannelLogoutUri ?? null,
          allowedScopes: input.allowedScopes,
          grantTypes: input.grantTypes,
          requirePkce: true,
          requireConsent: input.requireConsent,
          status: 'active',
          createdBy: actorUserId,
        })
        .returning();
      created = row;
      break;
    } catch (error) {
      if (!isUniqueViolation(error) || attempt === CLIENT_ID_ATTEMPTS - 1) {
        if (isUniqueViolation(error)) {
          throw new ApiRequestError('CLIENT_ID_CONFLICT');
        }
        throw error;
      }
    }
  }
  if (created === undefined) {
    throw new ApiRequestError('CLIENT_ID_CONFLICT');
  }

  await writeAuditLog(
    deps.db,
    audit,
    {
      eventType: 'admin.client_created',
      outcome: 'success',
      metadata: { clientType: created.clientType },
      actorUserId,
      clientId: created.clientId,
    },
    deps.logger,
  );

  return {
    client: toClientDto(created),
    ...(clientSecret !== undefined ? { clientSecret } : {}),
  };
}

export async function updateAdminClient(
  deps: AdminClientDeps,
  id: string,
  input: UpdateClientRequest,
  actorUserId: string,
  audit: AuditContext,
): Promise<OAuthClientDto> {
  const current = await requireClient(deps.db, id);
  const nextFirstParty = input.isFirstParty ?? current.isFirstParty;
  const nextRequireConsent = input.requireConsent ?? current.requireConsent;
  if (!nextFirstParty && !nextRequireConsent) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: {
        fieldErrors: {
          requireConsent: [
            'Un client tiers (isFirstParty = false) doit conserver requireConsent = true.',
          ],
        },
      },
    });
  }

  if (
    input.redirectUris !== undefined ||
    input.postLogoutRedirectUris !== undefined ||
    input.backchannelLogoutUri !== undefined
  ) {
    assertRedirectUris(deps.env, {
      redirectUris: input.redirectUris ?? [],
      postLogoutRedirectUris: input.postLogoutRedirectUris ?? [],
      backchannelLogoutUri:
        input.backchannelLogoutUri === undefined ? null : input.backchannelLogoutUri,
    });
  }

  const changedFields = (
    [
      'name',
      'description',
      'logoUrl',
      'isFirstParty',
      'requireConsent',
      'redirectUris',
      'postLogoutRedirectUris',
      'backchannelLogoutUri',
      'allowedScopes',
      'grantTypes',
      'status',
    ] as const
  ).filter((field) => input[field] !== undefined);

  const disabling = input.status === 'disabled' && current.status !== 'disabled';

  if (input.revokeActiveTokens === true || disabling) {
    await revokeClientTokens(deps, current, input.revokeActiveTokens === true || disabling);
  }

  const [updated] = await deps.db
    .update(oauthClients)
    .set({
      ...(input.name !== undefined ? { name: input.name } : {}),
      ...(input.description !== undefined ? { description: input.description } : {}),
      ...(input.logoUrl !== undefined ? { logoUrl: input.logoUrl } : {}),
      ...(input.isFirstParty !== undefined ? { isFirstParty: input.isFirstParty } : {}),
      ...(input.requireConsent !== undefined ? { requireConsent: input.requireConsent } : {}),
      ...(input.redirectUris !== undefined ? { redirectUris: input.redirectUris } : {}),
      ...(input.postLogoutRedirectUris !== undefined
        ? { postLogoutRedirectUris: input.postLogoutRedirectUris }
        : {}),
      ...(input.backchannelLogoutUri !== undefined
        ? { backchannelLogoutUri: input.backchannelLogoutUri }
        : {}),
      ...(input.allowedScopes !== undefined ? { allowedScopes: input.allowedScopes } : {}),
      ...(input.grantTypes !== undefined ? { grantTypes: input.grantTypes } : {}),
      ...(input.status !== undefined ? { status: input.status } : {}),
      updatedAt: new Date(),
    })
    .where(eq(oauthClients.id, id))
    .returning();
  if (updated === undefined) {
    throw new ApiRequestError('CLIENT_NOT_FOUND');
  }

  await writeAuditLog(
    deps.db,
    audit,
    {
      eventType: disabling ? 'admin.client_disabled' : 'admin.client_updated',
      outcome: 'success',
      metadata: {
        clientType: updated.clientType,
        ...(changedFields.length > 0 ? { changedFields: [...changedFields] } : {}),
        ...(input.revokeActiveTokens !== undefined
          ? { revokeActiveTokens: input.revokeActiveTokens }
          : {}),
      },
      actorUserId,
      clientId: updated.clientId,
    },
    deps.logger,
  );

  return toClientDto(updated);
}

export async function deleteAdminClient(
  deps: AdminClientDeps,
  id: string,
  actorUserId: string,
  audit: AuditContext,
): Promise<void> {
  const current = await requireClient(deps.db, id);
  await revokeClientTokens(deps, current, true);
  await deps.db.transaction(async (tx) => {
    await tx.delete(consents).where(eq(consents.clientId, current.id));
    await tx.delete(oauthClients).where(eq(oauthClients.id, current.id));
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'admin.client_deleted',
        outcome: 'success',
        metadata: { clientType: current.clientType },
        actorUserId,
        clientId: current.clientId,
      },
      deps.logger,
    );
  });
}

export async function rotateAdminClientSecret(
  deps: AdminClientDeps,
  id: string,
  input: RotateClientSecretRequest,
  actorUserId: string,
  audit: AuditContext,
): Promise<{ clientId: string; clientSecret: string }> {
  const current = await requireClient(deps.db, id);
  if (current.clientType !== 'confidential') {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: {
        fieldErrors: {
          clientType: ['La rotation du secret est réservée aux clients confidentiels.'],
        },
      },
    });
  }
  const gracePeriodHours = input.gracePeriodHours ?? 0;
  if (gracePeriodHours !== 0) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: {
        fieldErrors: { gracePeriodHours: ['La période de grâce n’est pas disponible en Phase 1.'] },
      },
    });
  }

  const clientSecret = generateClientSecret();
  const clientSecretHash = hashClientSecret(clientSecret, deps.env.clientSecretPepper);
  await deps.db
    .update(oauthClients)
    .set({
      clientSecretHash,
      previousClientSecretHash: null,
      previousSecretExpiresAt: null,
      updatedAt: new Date(),
    })
    .where(eq(oauthClients.id, current.id));

  await writeAuditLog(
    deps.db,
    audit,
    {
      eventType: 'admin.client_secret_rotated',
      outcome: 'success',
      metadata: { gracePeriodHours },
      actorUserId,
      clientId: current.clientId,
    },
    deps.logger,
  );

  return { clientId: current.clientId, clientSecret };
}

export function assertRedirectUris(
  env: IdpEnv,
  input: {
    readonly redirectUris: readonly string[];
    readonly postLogoutRedirectUris: readonly string[];
    readonly backchannelLogoutUri: string | null;
  },
): void {
  const allowInsecureLoopback = env.nodeEnv !== 'production';
  const fieldErrors: Record<string, string[]> = {};
  input.redirectUris.forEach((uri, index) => {
    const violation = findRedirectUriViolation(uri, { allowInsecureLoopback });
    if (violation !== null) {
      fieldErrors[`redirectUris.${index}`] = [redirectUriMessage(violation)];
    }
  });
  input.postLogoutRedirectUris.forEach((uri, index) => {
    const violation = findRedirectUriViolation(uri, { allowInsecureLoopback });
    if (violation !== null) {
      fieldErrors[`postLogoutRedirectUris.${index}`] = [redirectUriMessage(violation)];
    }
  });
  if (input.backchannelLogoutUri !== null) {
    const violation = findRedirectUriViolation(input.backchannelLogoutUri, {
      allowInsecureLoopback,
    });
    if (violation !== null) {
      fieldErrors.backchannelLogoutUri = [redirectUriMessage(violation)];
    }
  }
  if (Object.keys(fieldErrors).length > 0) {
    throw new ApiRequestError('INVALID_REDIRECT_URI', { details: { fieldErrors } });
  }
}

function toClientDto(row: OAuthClient): OAuthClientDto {
  return {
    id: row.id,
    clientId: row.clientId,
    name: row.name,
    description: row.description,
    logoUrl: row.logoUrl,
    clientType: row.clientType,
    isFirstParty: row.isFirstParty,
    redirectUris: row.redirectUris,
    postLogoutRedirectUris: row.postLogoutRedirectUris,
    backchannelLogoutUri: row.backchannelLogoutUri,
    allowedScopes: row.allowedScopes,
    grantTypes: row.grantTypes,
    requirePkce: true,
    requireConsent: row.requireConsent,
    status: row.status,
    createdBy: row.createdBy,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

async function requireClient(db: Database, id: string): Promise<OAuthClient> {
  const rows = await db.select().from(oauthClients).where(eq(oauthClients.id, id)).limit(1);
  const row = rows[0];
  if (row === undefined) {
    throw new ApiRequestError('CLIENT_NOT_FOUND');
  }
  return row;
}

async function revokeClientTokens(
  deps: AdminClientDeps,
  client: OAuthClient,
  revokeTokens: boolean,
): Promise<void> {
  try {
    await deleteOidcArtifactsForClient({ redis: deps.redis, clientId: client.clientId });
  } catch {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }
  if (!revokeTokens) {
    return;
  }
  await deps.db
    .update(refreshTokens)
    .set({ revokedAt: new Date(), revokedReason: 'admin_revoked' })
    .where(and(eq(refreshTokens.clientId, client.id), isNull(refreshTokens.revokedAt)));
}

function parseCursor(cursor: string | undefined): { id: string; createdAt: Date } | undefined {
  if (cursor === undefined) {
    return undefined;
  }
  const payload = decodeCursor(cursor);
  if (payload === null) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: { fieldErrors: { cursor: ['Le curseur de pagination est invalide.'] } },
    });
  }
  const createdAt = new Date(payload.sortKey);
  if (Number.isNaN(createdAt.getTime())) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: { fieldErrors: { cursor: ['Le curseur de pagination est invalide.'] } },
    });
  }
  return { id: payload.id, createdAt };
}

function escapeLike(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('%', '\\%').replaceAll('_', '\\_');
}

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error as { code?: string }).code === '23505'
  );
}

function redirectUriMessage(violation: string): string {
  if (violation === 'forbidden_scheme') {
    return 'Seul le schéma https:// est autorisé.';
  }
  if (violation === 'insecure_scheme') {
    return 'Le schéma http:// est réservé à localhost et 127.0.0.1 hors production.';
  }
  return "L'URI de redirection est invalide.";
}
