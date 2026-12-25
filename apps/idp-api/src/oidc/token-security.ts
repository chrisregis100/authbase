import { hashOpaqueToken } from '@authbase/crypto';
import { authorizationCodes, refreshTokens, type Database } from '@authbase/db';
import { and, eq, isNull } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import type { Logger } from 'pino';

import { writeAuditLog, type AuditContext } from '../services/audit.js';
import {
  findRefreshTokenByPlaintext,
  markGrantRevokeReason,
  revokeRefreshFamily,
  revokeSessionForReuse,
} from './grant-revoke.js';

export async function detectAuthorizationCodeReuse(input: {
  readonly db: Database;
  readonly redis: Redis;
  readonly code: string;
}): Promise<{ readonly reused: boolean; readonly grantId: string | undefined }> {
  const digest = hashOpaqueToken(input.code);
  const raw = await input.redis.get(`oidc:AuthorizationCode:${digest}`);
  if (raw !== null) {
    const payload = parsePayload(raw);
    if (typeof payload.consumed === 'number') {
      return {
        reused: true,
        grantId: typeof payload.grantId === 'string' ? payload.grantId : undefined,
      };
    }
  }
  const rows = await input.db
    .select({ consumedAt: authorizationCodes.consumedAt })
    .from(authorizationCodes)
    .where(eq(authorizationCodes.codeHash, digest))
    .limit(1);
  return {
    reused: rows[0]?.consumedAt !== null && rows[0]?.consumedAt !== undefined,
    grantId: undefined,
  };
}

export async function detectRefreshReuse(input: {
  readonly db: Database;
  readonly token: string;
}): Promise<typeof refreshTokens.$inferSelect | undefined> {
  const row = await findRefreshTokenByPlaintext({ db: input.db, token: input.token });
  if (row === undefined) {
    return undefined;
  }
  if (row.rotatedAt !== null || row.revokedAt !== null) {
    return row;
  }
  return undefined;
}

export async function applyRefreshReuse(input: {
  readonly db: Database;
  readonly redis: Redis;
  readonly logger: Logger;
  readonly audit: AuditContext;
  readonly row: typeof refreshTokens.$inferSelect;
  readonly clientPublicId: string | undefined;
}): Promise<void> {
  const familyId = input.row.familyId;
  const familyGrant = await findGrantIdForFamily(input.redis, familyId);
  if (familyGrant !== undefined) {
    await markGrantRevokeReason(input.redis, familyGrant, 'reuse_detected');
    await revokeGrantMembers(input.redis, familyGrant);
  }
  const revokedFamilyCount = await revokeRefreshFamily({
    db: input.db,
    familyId,
    reason: 'reuse_detected',
  });
  const sessionRevoked = await revokeSessionForReuse({
    db: input.db,
    redis: input.redis,
    sessionId: input.row.sessionId,
  });
  await writeAuditLog(
    input.db,
    input.audit,
    {
      eventType: 'oidc.refresh_reuse_detected',
      outcome: 'denied',
      metadata: { familyId, revokedFamilyCount, sessionRevoked },
      actorUserId: input.row.userId,
      targetUserId: input.row.userId,
      sessionId: input.row.sessionId,
      clientId: input.clientPublicId ?? null,
    },
    input.logger,
  );
}

export async function markRefreshRotated(input: {
  readonly db: Database;
  readonly previousToken: string;
  readonly nextToken: string | undefined;
}): Promise<{ familyId: string; scopes: string[] } | undefined> {
  const previous = await findRefreshTokenByPlaintext({
    db: input.db,
    token: input.previousToken,
  });
  if (previous === undefined) {
    return undefined;
  }
  const now = new Date();
  if (previous.rotatedAt === null) {
    await input.db
      .update(refreshTokens)
      .set({ rotatedAt: now })
      .where(and(eq(refreshTokens.id, previous.id), isNull(refreshTokens.rotatedAt)));
  }
  if (input.nextToken !== undefined) {
    const next = await findRefreshTokenByPlaintext({ db: input.db, token: input.nextToken });
    if (next !== undefined && next.parentTokenId === null) {
      await input.db
        .update(refreshTokens)
        .set({ parentTokenId: previous.id, familyId: previous.familyId })
        .where(eq(refreshTokens.id, next.id));
    }
  }
  return {
    familyId: previous.familyId,
    scopes: previous.scope.split(' ').filter((scope) => scope.length > 0),
  };
}

async function findGrantIdForFamily(redis: Redis, familyId: string): Promise<string | undefined> {
  let cursor = '0';
  do {
    const prefix = redis.options.keyPrefix ?? '';
    const [next, keys] = await redis.scan(
      cursor,
      'MATCH',
      `${prefix}oidc:grant-family:*`,
      'COUNT',
      100,
    );
    cursor = next;
    for (const reported of keys) {
      const logical = stripPrefix(redis, reported);
      const value = await redis.get(logical);
      if (value === familyId) {
        return logical.slice('oidc:grant-family:'.length);
      }
    }
  } while (cursor !== '0');
  return undefined;
}

async function revokeGrantMembers(redis: Redis, grantId: string): Promise<void> {
  const members = await redis.smembers(`oidc:grant:${grantId}`);
  if (members.length > 0) {
    const keys = members.flatMap((member) => [
      `oidc:AuthorizationCode:${member}`,
      `oidc:AccessToken:${member}`,
      `oidc:RefreshToken:${member}`,
    ]);
    await redis.del(...keys);
  }
  await redis.del(`oidc:grant:${grantId}`);
  await redis.del(`oidc:Grant:${grantId}`);
}

function parsePayload(raw: string): { consumed?: unknown; grantId?: unknown } {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) {
      return {};
    }
    return parsed;
  } catch {
    return {};
  }
}

function stripPrefix(redis: Redis, key: string): string {
  const prefix = redis.options.keyPrefix ?? '';
  if (prefix.length > 0 && key.startsWith(prefix)) {
    return key.slice(prefix.length);
  }
  return key;
}
