import { generateOpaqueToken, hashOpaqueToken } from '@authbase/crypto';
import {
  newId,
  refreshTokens,
  sessions,
  users,
  type Database,
  type DatabaseExecutor,
  type RefreshTokenRevokedReason,
  type Session,
  type User,
} from '@authbase/db';
import { and, eq, gt, inArray, isNull, ne } from 'drizzle-orm';
import type { Redis } from 'ioredis';

import {
  SESSION_ABSOLUTE_TTL_SEC,
  SESSION_REMEMBER_TTL_SEC,
  SESSION_TTL_SEC,
} from '../http/cookies.js';

const LAST_ACTIVE_THROTTLE_MS = 5 * 60 * 1000;
const SESSION_CACHE_TTL_SEC = 300;

export interface SessionCacheEntry {
  readonly sessionId: string;
  readonly userId: string;
  readonly role: User['role'];
  readonly status: User['status'];
  readonly emailVerified: boolean;
  readonly amr: string[];
  readonly authTime: string;
  readonly expiresAt: string;
}

export interface CreatedSession {
  readonly session: Session;
  readonly token: string;
  readonly maxAgeSec: number;
}

export function sessionTtlSec(rememberMe: boolean): number {
  return rememberMe ? SESSION_REMEMBER_TTL_SEC : SESSION_TTL_SEC;
}

export function sessionUsesRememberMe(session: Session): boolean {
  const lifetimeSec = Math.round(
    (session.expiresAt.getTime() - session.createdAt.getTime()) / 1000,
  );
  return lifetimeSec > SESSION_TTL_SEC;
}

export function deviceLabelFromUserAgent(userAgent: string | undefined): string {
  if (userAgent === undefined || userAgent.length === 0) {
    return 'Appareil inconnu';
  }
  const browser = detectBrowser(userAgent);
  const os = detectOs(userAgent);
  if (browser === undefined && os === undefined) {
    return 'Appareil inconnu';
  }
  if (browser !== undefined && os !== undefined) {
    return `${browser} sur ${os}`;
  }
  return browser ?? os ?? 'Appareil inconnu';
}

export async function createSession(options: {
  readonly db: DatabaseExecutor;
  readonly redis: Redis;
  readonly user: User;
  readonly rememberMe: boolean;
  readonly ipAddress: string;
  readonly userAgent: string | undefined;
  readonly now?: Date;
}): Promise<CreatedSession> {
  const now = options.now ?? new Date();
  const maxAgeSec = Math.min(sessionTtlSec(options.rememberMe), SESSION_ABSOLUTE_TTL_SEC);
  const token = generateOpaqueToken();
  const sessionId = newId();
  const expiresAt = new Date(now.getTime() + maxAgeSec * 1000);
  const [session] = await options.db
    .insert(sessions)
    .values({
      id: sessionId,
      userId: options.user.id,
      tokenHash: hashOpaqueToken(token),
      ipAddress: options.ipAddress,
      userAgent: truncate(options.userAgent, 512),
      deviceLabel: deviceLabelFromUserAgent(options.userAgent),
      amr: ['pwd'],
      authTime: now,
      lastActiveAt: now,
      expiresAt,
      createdAt: now,
    })
    .returning();
  if (session === undefined) {
    throw new Error('session insert failed');
  }
  await cacheSession(options.redis, hashOpaqueToken(token), options.user, session);
  return { session, token, maxAgeSec };
}

export async function rotateSession(options: {
  readonly db: DatabaseExecutor;
  readonly redis: Redis;
  readonly current: Session;
  readonly user: User;
  readonly rememberMe: boolean;
  readonly ipAddress: string;
  readonly userAgent: string | undefined;
  readonly now?: Date;
}): Promise<CreatedSession> {
  const now = options.now ?? new Date();
  await options.db
    .update(sessions)
    .set({ revokedAt: now })
    .where(and(eq(sessions.id, options.current.id), isNull(sessions.revokedAt)));
  await options.db
    .update(refreshTokens)
    .set({ revokedAt: now, revokedReason: 'session_revoked' })
    .where(and(eq(refreshTokens.sessionId, options.current.id), isNull(refreshTokens.revokedAt)));
  await options.redis.del(`session:${options.current.tokenHash}`);
  return createSession({
    db: options.db,
    redis: options.redis,
    user: options.user,
    rememberMe: options.rememberMe,
    ipAddress: options.ipAddress,
    userAgent: options.userAgent,
    now,
  });
}

export async function loadSessionByToken(options: {
  readonly db: Database;
  readonly redis: Redis;
  readonly token: string;
  readonly now?: Date;
}): Promise<{ session: Session; user: User } | undefined> {
  if (options.token.length === 0) {
    return undefined;
  }
  const now = options.now ?? new Date();
  const tokenHash = hashOpaqueToken(options.token);
  const cached = await readCachedSession(options.redis, tokenHash);
  const rows = await options.db
    .select({ session: sessions, user: users })
    .from(sessions)
    .innerJoin(users, eq(sessions.userId, users.id))
    .where(
      and(
        eq(sessions.tokenHash, tokenHash),
        isNull(sessions.revokedAt),
        gt(sessions.expiresAt, now),
      ),
    )
    .limit(1);
  const row = rows[0];
  if (row === undefined) {
    if (cached !== undefined) {
      await options.redis.del(`session:${tokenHash}`);
    }
    return undefined;
  }
  if (row.user.status !== 'active') {
    return undefined;
  }
  await touchSession(options.db, row.session, now);
  await cacheSession(options.redis, tokenHash, row.user, row.session);
  return row;
}

export async function revokeSession(options: {
  readonly db: DatabaseExecutor;
  readonly redis: Redis;
  readonly session: Session;
  readonly refreshRevokedReason?: RefreshTokenRevokedReason;
  readonly now?: Date;
}): Promise<void> {
  const now = options.now ?? new Date();
  await options.db
    .update(sessions)
    .set({ revokedAt: now })
    .where(and(eq(sessions.id, options.session.id), isNull(sessions.revokedAt)));
  await options.db
    .update(refreshTokens)
    .set({ revokedAt: now, revokedReason: options.refreshRevokedReason ?? 'logout' })
    .where(and(eq(refreshTokens.sessionId, options.session.id), isNull(refreshTokens.revokedAt)));
  await options.redis.del(`session:${options.session.tokenHash}`);
}

export async function listActiveSessionsForUser(
  db: DatabaseExecutor,
  userId: string,
  now: Date = new Date(),
): Promise<Session[]> {
  return db
    .select()
    .from(sessions)
    .where(
      and(eq(sessions.userId, userId), isNull(sessions.revokedAt), gt(sessions.expiresAt, now)),
    );
}

export async function findActiveSessionForUser(
  db: DatabaseExecutor,
  userId: string,
  sessionId: string,
  now: Date = new Date(),
): Promise<Session | undefined> {
  const rows = await db
    .select()
    .from(sessions)
    .where(
      and(
        eq(sessions.id, sessionId),
        eq(sessions.userId, userId),
        isNull(sessions.revokedAt),
        gt(sessions.expiresAt, now),
      ),
    )
    .limit(1);
  return rows[0];
}

export async function revokeUserSessions(options: {
  readonly db: DatabaseExecutor;
  readonly redis: Redis;
  readonly userId: string;
  readonly exceptSessionId?: string;
  readonly refreshRevokedReason: RefreshTokenRevokedReason;
  readonly now?: Date;
}): Promise<{ revokedSessions: Session[]; revokedRefreshTokensCount: number }> {
  const now = options.now ?? new Date();
  const conditions = [
    eq(sessions.userId, options.userId),
    isNull(sessions.revokedAt),
    gt(sessions.expiresAt, now),
  ];
  if (options.exceptSessionId !== undefined) {
    conditions.push(ne(sessions.id, options.exceptSessionId));
  }
  const revokedSessions = await options.db
    .update(sessions)
    .set({ revokedAt: now })
    .where(and(...conditions))
    .returning();
  if (revokedSessions.length === 0) {
    return { revokedSessions, revokedRefreshTokensCount: 0 };
  }
  const revokedTokens = await options.db
    .update(refreshTokens)
    .set({ revokedAt: now, revokedReason: options.refreshRevokedReason })
    .where(
      and(
        inArray(
          refreshTokens.sessionId,
          revokedSessions.map((session) => session.id),
        ),
        isNull(refreshTokens.revokedAt),
      ),
    )
    .returning({ id: refreshTokens.id });
  await Promise.all(
    revokedSessions.map((session) => options.redis.del(`session:${session.tokenHash}`)),
  );
  return { revokedSessions, revokedRefreshTokensCount: revokedTokens.length };
}

export async function revokeAllUserRefreshTokens(options: {
  readonly db: DatabaseExecutor;
  readonly userId: string;
  readonly reason: RefreshTokenRevokedReason;
  readonly now?: Date;
}): Promise<number> {
  const now = options.now ?? new Date();
  const revoked = await options.db
    .update(refreshTokens)
    .set({ revokedAt: now, revokedReason: options.reason })
    .where(and(eq(refreshTokens.userId, options.userId), isNull(refreshTokens.revokedAt)))
    .returning({ id: refreshTokens.id });
  return revoked.length;
}

async function cacheSession(
  redis: Redis,
  tokenHash: string,
  user: User,
  session: Session,
): Promise<void> {
  const remainingSec = Math.max(
    1,
    Math.min(SESSION_CACHE_TTL_SEC, Math.ceil((session.expiresAt.getTime() - Date.now()) / 1000)),
  );
  const entry: SessionCacheEntry = {
    sessionId: session.id,
    userId: user.id,
    role: user.role,
    status: user.status,
    emailVerified: user.emailVerifiedAt !== null,
    amr: session.amr,
    authTime: session.authTime.toISOString(),
    expiresAt: session.expiresAt.toISOString(),
  };
  try {
    await redis.set(`session:${tokenHash}`, JSON.stringify(entry), 'EX', remainingSec);
  } catch {
    // PostgreSQL remains the source of truth if Redis is unavailable.
  }
}

async function readCachedSession(
  redis: Redis,
  tokenHash: string,
): Promise<SessionCacheEntry | undefined> {
  try {
    const raw = await redis.get(`session:${tokenHash}`);
    if (raw === null) {
      return undefined;
    }
    return JSON.parse(raw) as SessionCacheEntry;
  } catch {
    return undefined;
  }
}

async function touchSession(db: Database, session: Session, now: Date): Promise<void> {
  if (now.getTime() - session.lastActiveAt.getTime() < LAST_ACTIVE_THROTTLE_MS) {
    return;
  }
  await db.update(sessions).set({ lastActiveAt: now }).where(eq(sessions.id, session.id));
}

function truncate(value: string | undefined, max: number): string | null {
  if (value === undefined || value.length === 0) {
    return null;
  }
  return value.length <= max ? value : value.slice(0, max);
}

function detectBrowser(userAgent: string): string | undefined {
  if (userAgent.includes('Edg/')) return 'Edge';
  if (userAgent.includes('Chrome/')) return 'Chrome';
  if (userAgent.includes('Firefox/')) return 'Firefox';
  if (userAgent.includes('Safari/') && !userAgent.includes('Chrome/')) return 'Safari';
  return undefined;
}

function detectOs(userAgent: string): string | undefined {
  if (userAgent.includes('Mac OS X')) return 'macOS';
  if (userAgent.includes('Windows')) return 'Windows';
  if (userAgent.includes('Android')) return 'Android';
  if (userAgent.includes('iPhone') || userAgent.includes('iPad')) return 'iOS';
  if (userAgent.includes('Linux')) return 'Linux';
  return undefined;
}
