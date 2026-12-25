import { hashOpaqueToken } from '@authbase/crypto';
import {
  consents,
  oauthClients,
  refreshTokens,
  sessions,
  type Database,
  type RefreshTokenRevokedReason,
} from '@authbase/db';
import { and, eq, isNull } from 'drizzle-orm';
import type { Redis } from 'ioredis';

import { revokeSession } from '../services/session.js';

const REVOKE_REASON_TTL_SEC = 120;
const GRANT_TOMBSTONE_TTL_SEC = 30 * 24 * 60 * 60;
const CONSUMED_CODE_TTL_SEC = 30 * 24 * 60 * 60;

export async function markGrantRevokeReason(
  redis: Redis,
  grantId: string,
  reason: RefreshTokenRevokedReason,
): Promise<void> {
  await redis.set(revokeReasonKey(grantId), reason, 'EX', REVOKE_REASON_TTL_SEC);
  if (reason === 'reuse_detected' || reason === 'code_reuse_detected') {
    await redis.set(grantTombstoneKey(grantId), reason, 'EX', GRANT_TOMBSTONE_TTL_SEC);
  }
}

export async function isGrantRevoked(redis: Redis, grantId: string): Promise<boolean> {
  return (await redis.get(grantTombstoneKey(grantId))) !== null;
}

export async function rememberConsumedCodeGrant(
  redis: Redis,
  codeHash: string,
  grantId: string,
): Promise<void> {
  await redis.set(consumedCodeKey(codeHash), grantId, 'EX', CONSUMED_CODE_TTL_SEC);
}

export async function readConsumedCodeGrant(
  redis: Redis,
  codeHash: string,
): Promise<string | undefined> {
  const grantId = await redis.get(consumedCodeKey(codeHash));
  if (grantId === null || grantId.length === 0) {
    return undefined;
  }
  return grantId;
}

export async function readGrantRevokeReason(
  redis: Redis,
  grantId: string,
): Promise<RefreshTokenRevokedReason | undefined> {
  const value = await redis.get(revokeReasonKey(grantId));
  if (
    value === 'logout' ||
    value === 'session_revoked' ||
    value === 'reuse_detected' ||
    value === 'code_reuse_detected' ||
    value === 'user_consent_revoked' ||
    value === 'password_reset' ||
    value === 'password_changed' ||
    value === 'admin_revoked' ||
    value === 'client_revoked'
  ) {
    return value;
  }
  return undefined;
}

export async function revokeRefreshFamily(input: {
  readonly db: Database;
  readonly familyId: string;
  readonly reason: RefreshTokenRevokedReason;
  readonly now?: Date;
}): Promise<number> {
  const now = input.now ?? new Date();
  const revoked = await input.db
    .update(refreshTokens)
    .set({ revokedAt: now, revokedReason: input.reason })
    .where(and(eq(refreshTokens.familyId, input.familyId), isNull(refreshTokens.revokedAt)))
    .returning({ id: refreshTokens.id });
  if (input.reason === 'reuse_detected' || input.reason === 'code_reuse_detected') {
    await input.db
      .update(refreshTokens)
      .set({ revokedReason: input.reason })
      .where(eq(refreshTokens.familyId, input.familyId));
  }
  return revoked.length;
}

export async function revokeGrantArtifacts(input: {
  readonly db: Database;
  readonly redis: Redis;
  readonly grantId: string;
  readonly reason: RefreshTokenRevokedReason;
}): Promise<void> {
  await markGrantRevokeReason(input.redis, input.grantId, input.reason);
  const familyId = await input.redis.get(`oidc:grant-family:${input.grantId}`);
  if (familyId !== null) {
    await revokeRefreshFamily({ db: input.db, familyId, reason: input.reason });
  }
  const members = await input.redis.smembers(`oidc:grant:${input.grantId}`);
  if (members.length > 0) {
    const keys = members.flatMap((member) => [
      `oidc:AuthorizationCode:${member}`,
      `oidc:AccessToken:${member}`,
      `oidc:RefreshToken:${member}`,
    ]);
    await input.redis.del(...keys);
  }
  await input.redis.del(`oidc:grant:${input.grantId}`);
  await input.redis.del(`oidc:Grant:${input.grantId}`);
}

export async function findRefreshTokenByPlaintext(input: {
  readonly db: Database;
  readonly token: string;
}): Promise<typeof refreshTokens.$inferSelect | undefined> {
  const rows = await input.db
    .select()
    .from(refreshTokens)
    .where(eq(refreshTokens.tokenHash, hashOpaqueToken(input.token)))
    .limit(1);
  return rows[0];
}

export async function revokeSessionForReuse(input: {
  readonly db: Database;
  readonly redis: Redis;
  readonly sessionId: string | null;
}): Promise<boolean> {
  if (input.sessionId === null) {
    return false;
  }
  const rows = await input.db
    .select()
    .from(sessions)
    .where(and(eq(sessions.id, input.sessionId), isNull(sessions.revokedAt)))
    .limit(1);
  const session = rows[0];
  if (session === undefined) {
    return false;
  }
  await revokeSession({
    db: input.db,
    redis: input.redis,
    session,
    refreshRevokedReason: 'reuse_detected',
  });
  return true;
}

export async function activeConsentExists(input: {
  readonly db: Database;
  readonly userId: string;
  readonly clientPublicId: string;
}): Promise<boolean> {
  const clients = await input.db
    .select({ id: oauthClients.id, status: oauthClients.status })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, input.clientPublicId))
    .limit(1);
  const client = clients[0];
  if (client === undefined || client.status !== 'active') {
    return false;
  }
  const rows = await input.db
    .select({ id: consents.id })
    .from(consents)
    .where(
      and(
        eq(consents.userId, input.userId),
        eq(consents.clientId, client.id),
        isNull(consents.revokedAt),
      ),
    )
    .limit(1);
  return rows[0] !== undefined;
}

function revokeReasonKey(grantId: string): string {
  return `oidc:revoke-reason:${grantId}`;
}

function grantTombstoneKey(grantId: string): string {
  return `oidc:grant-revoked:${grantId}`;
}

function consumedCodeKey(codeHash: string): string {
  return `oidc:consumed-code:${codeHash}`;
}
