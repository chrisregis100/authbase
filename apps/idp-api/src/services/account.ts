import {
  AmrSchema,
  type AccountSession,
  type AuthorizedApp,
  type GetProfileResponse,
  type UpdateProfileRequest,
  type UpdateProfileResponse,
} from '@authbase/contracts';
import {
  consents,
  oauthClients,
  refreshTokens,
  users,
  type Session,
  type User,
} from '@authbase/db';
import { and, eq, isNull } from 'drizzle-orm';

import { ApiRequestError } from '../http/api-error.js';
import { writeAuditLog, type AuditContext } from './audit.js';
import type { AuthServiceDeps } from './auth.js';
import { deleteOidcGrantsForClient } from './oidc-grant.js';
import {
  findActiveSessionForUser,
  listActiveSessionsForUser,
  revokeSession,
  revokeUserSessions,
} from './session.js';

export function toProfile(user: User): GetProfileResponse {
  return {
    id: user.id,
    email: user.email,
    emailVerified: user.emailVerifiedAt !== null,
    name: user.name,
    avatarUrl: user.avatarUrl,
    role: user.role,
    mfaEnabled: false,
    createdAt: user.createdAt.toISOString(),
    updatedAt: user.updatedAt.toISOString(),
  };
}

export async function updateProfile(
  deps: AuthServiceDeps,
  user: User,
  input: UpdateProfileRequest,
  audit: AuditContext,
): Promise<UpdateProfileResponse> {
  const changedFields: Array<'name' | 'avatarUrl'> = [];
  if (input.name !== undefined && input.name !== user.name) {
    changedFields.push('name');
  }
  if (input.avatarUrl !== undefined && input.avatarUrl !== user.avatarUrl) {
    changedFields.push('avatarUrl');
  }

  if (changedFields.length === 0) {
    return {
      id: user.id,
      email: user.email,
      name: user.name,
      avatarUrl: user.avatarUrl,
      updatedAt: user.updatedAt.toISOString(),
    };
  }

  const now = new Date();
  const [updated] = await deps.db.transaction(async (tx) => {
    const rows = await tx
      .update(users)
      .set({
        ...(input.name !== undefined ? { name: input.name } : {}),
        ...(input.avatarUrl !== undefined ? { avatarUrl: input.avatarUrl } : {}),
        updatedAt: now,
      })
      .where(eq(users.id, user.id))
      .returning();
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'account.profile_updated',
        outcome: 'success',
        metadata: { changedFields },
        actorUserId: user.id,
        targetUserId: user.id,
      },
      deps.logger,
    );
    return rows;
  });
  if (updated === undefined) {
    throw new ApiRequestError('UNAUTHORIZED');
  }
  return {
    id: updated.id,
    email: updated.email,
    name: updated.name,
    avatarUrl: updated.avatarUrl,
    updatedAt: updated.updatedAt.toISOString(),
  };
}

export async function listAccountSessions(
  deps: AuthServiceDeps,
  userId: string,
  currentSessionId: string,
): Promise<AccountSession[]> {
  const rows = await listActiveSessionsForUser(deps.db, userId);
  return rows
    .toSorted((left, right) => right.lastActiveAt.getTime() - left.lastActiveAt.getTime())
    .map((session) => toAccountSession(session, currentSessionId));
}

export async function revokeAccountSession(
  deps: AuthServiceDeps,
  user: User,
  currentSession: Session,
  sessionId: string,
  audit: AuditContext,
): Promise<{ revokedCurrent: boolean }> {
  const target = await findActiveSessionForUser(deps.db, user.id, sessionId);
  if (target === undefined) {
    throw new ApiRequestError('SESSION_NOT_FOUND');
  }
  await deps.db.transaction(async (tx) => {
    await revokeSession({
      db: tx,
      redis: deps.redis,
      session: target,
      refreshRevokedReason: 'session_revoked',
    });
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'session.revoked',
        outcome: 'success',
        metadata: { revokedCount: 1 },
        actorUserId: user.id,
        targetUserId: user.id,
        sessionId: target.id,
      },
      deps.logger,
    );
  });
  return { revokedCurrent: target.id === currentSession.id };
}

export async function revokeAccountSessions(
  deps: AuthServiceDeps,
  user: User,
  currentSession: Session,
  scope: 'others' | 'all',
  audit: AuditContext,
): Promise<{ revokedCount: number; revokedCurrent: boolean }> {
  const revoked = await deps.db.transaction(async (tx) => {
    const result = await revokeUserSessions({
      db: tx,
      redis: deps.redis,
      userId: user.id,
      exceptSessionId: scope === 'others' ? currentSession.id : undefined,
      refreshRevokedReason: 'session_revoked',
    });
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: scope === 'all' ? 'session.revoked_all' : 'session.revoked',
        outcome: 'success',
        metadata: { scope, revokedCount: result.revokedSessions.length },
        actorUserId: user.id,
        targetUserId: user.id,
        sessionId: currentSession.id,
      },
      deps.logger,
    );
    return result.revokedSessions.length;
  });
  return { revokedCount: revoked, revokedCurrent: scope === 'all' };
}

export async function listAuthorizedApps(
  deps: AuthServiceDeps,
  userId: string,
): Promise<AuthorizedApp[]> {
  const rows = await deps.db
    .select({ consent: consents, client: oauthClients })
    .from(consents)
    .innerJoin(oauthClients, eq(consents.clientId, oauthClients.id))
    .where(and(eq(consents.userId, userId), isNull(consents.revokedAt)));
  return rows.map((row) => ({
    clientId: row.client.clientId,
    name: row.client.name,
    description: row.client.description,
    logoUrl: row.client.logoUrl,
    isFirstParty: row.client.isFirstParty,
    scopes: row.consent.scopes,
    grantedAt: row.consent.grantedAt.toISOString(),
    updatedAt: row.consent.updatedAt.toISOString(),
  }));
}

export async function revokeAuthorizedApp(
  deps: AuthServiceDeps,
  user: User,
  publicClientId: string,
  audit: AuditContext,
): Promise<void> {
  const rows = await deps.db
    .select({ consent: consents, client: oauthClients })
    .from(consents)
    .innerJoin(oauthClients, eq(consents.clientId, oauthClients.id))
    .where(
      and(
        eq(consents.userId, user.id),
        eq(oauthClients.clientId, publicClientId),
        isNull(consents.revokedAt),
      ),
    )
    .limit(1);
  const row = rows[0];
  if (row === undefined) {
    throw new ApiRequestError('CONSENT_NOT_FOUND');
  }

  try {
    await deleteOidcGrantsForClient({
      redis: deps.redis,
      accountId: user.id,
      clientId: row.client.clientId,
    });
  } catch {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }

  const now = new Date();
  await deps.db.transaction(async (tx) => {
    await tx
      .update(consents)
      .set({ revokedAt: now, updatedAt: now })
      .where(and(eq(consents.id, row.consent.id), isNull(consents.revokedAt)));
    const revokedTokens = await tx
      .update(refreshTokens)
      .set({ revokedAt: now, revokedReason: 'user_consent_revoked' })
      .where(
        and(
          eq(refreshTokens.userId, user.id),
          eq(refreshTokens.clientId, row.client.id),
          isNull(refreshTokens.revokedAt),
        ),
      )
      .returning({ id: refreshTokens.id });
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'consent.revoked',
        outcome: 'success',
        metadata: { revokedRefreshTokensCount: revokedTokens.length },
        actorUserId: user.id,
        targetUserId: user.id,
        clientId: row.client.clientId,
      },
      deps.logger,
    );
  });
}

function toAccountSession(session: Session, currentSessionId: string): AccountSession {
  return {
    id: session.id,
    isCurrent: session.id === currentSessionId,
    deviceLabel: session.deviceLabel,
    ipAddress: session.ipAddress,
    amr: AmrSchema.parse(session.amr),
    authTime: session.authTime.toISOString(),
    lastActiveAt: session.lastActiveAt.toISOString(),
    expiresAt: session.expiresAt.toISOString(),
    createdAt: session.createdAt.toISOString(),
  };
}
