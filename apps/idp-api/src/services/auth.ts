import {
  checkPasswordPolicy,
  normalizeEmail,
  type LoginRequest,
  type RegisterRequest,
  type SessionUser,
} from '@authbase/contracts';
import { generateOpaqueToken, hashOpaqueToken } from '@authbase/crypto';
import { newId, users, verificationTokens, type Database, type User } from '@authbase/db';
import type { Mailer } from '@authbase/email';
import { sendOutOfBand } from '@authbase/email';
import { and, eq, isNull, sql } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import type { Logger } from 'pino';

import type { IdpEnv } from '../config/env.js';
import { ApiRequestError } from '../http/api-error.js';
import { writeAuditLog, type AuditContext } from './audit.js';
import { isCompromisedPassword } from './compromised-passwords.js';
import { runLoginVerificationSuite, type AuthRuntime } from './password-suite.js';
import {
  createSession,
  loadSessionByToken,
  revokeSession,
  rotateSession,
  type CreatedSession,
} from './session.js';

const EMAIL_VERIFICATION_TTL_MS = 24 * 60 * 60 * 1000;
const LOCK_THRESHOLD_SHORT = 5;
const LOCK_THRESHOLD_MEDIUM = 10;
const LOCK_THRESHOLD_LONG = 15;
const LOCK_DURATION_SHORT_SEC = 5 * 60;
const LOCK_DURATION_MEDIUM_SEC = 15 * 60;
const LOCK_DURATION_LONG_SEC = 60 * 60;

export const REGISTER_ACCEPTED_MESSAGE =
  'Si cette adresse peut être utilisée, un email de confirmation a été envoyé.';
export const RESEND_ACCEPTED_MESSAGE =
  'Si un compte non vérifié correspond à cette adresse, un email a été envoyé.';

export interface AuthServiceDeps {
  readonly db: Database;
  readonly redis: Redis;
  readonly env: IdpEnv;
  readonly logger: Logger;
  readonly mailer: Mailer;
  readonly runtime: AuthRuntime;
}

export function toSessionUser(user: User): SessionUser {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    avatarUrl: user.avatarUrl,
    role: user.role,
    emailVerified: user.emailVerifiedAt !== null,
    mfaEnabled: false,
  };
}

export async function registerAccount(
  deps: AuthServiceDeps,
  input: RegisterRequest,
  audit: AuditContext,
): Promise<void> {
  const email = normalizeEmail(input.email);
  const violations = checkPasswordPolicy(input.password, {
    email,
    isCompromised: isCompromisedPassword,
  });
  if (violations.length > 0) {
    throw new ApiRequestError('PASSWORD_POLICY_VIOLATION', { details: { violations } });
  }

  const existing = await findUserByEmail(deps.db, email);
  const passwordHash = await deps.runtime.crypto.hash(
    input.password,
    deps.runtime.configuredMemoryCostKiB,
  );

  if (existing !== undefined) {
    await deps.db.transaction(async (tx) => {
      await writeAuditLog(
        tx,
        audit,
        {
          eventType: 'auth.register',
          outcome: 'success',
          metadata: { duplicateAttempt: true },
          targetUserId: existing.id,
        },
        deps.logger,
      );
    });
    sendOutOfBand(
      () =>
        deps.mailer.sendExistingAccountNotice({
          to: existing.email,
          name: existing.name,
          loginUrl: `${deps.env.publicOrigin}/login`,
          resetUrl: `${deps.env.publicOrigin}/forgot-password`,
        }),
      emailLogger(deps.logger),
    );
    return;
  }

  const userId = newId();
  const token = generateOpaqueToken();
  const now = new Date();
  try {
    await deps.db.transaction(async (tx) => {
      await tx.insert(users).values({
        id: userId,
        email,
        passwordHash,
        name: input.name,
        role: 'user',
        status: 'active',
      });
      await tx.insert(verificationTokens).values({
        id: newId(),
        userId,
        type: 'email_verification',
        tokenHash: hashOpaqueToken(token),
        expiresAt: new Date(now.getTime() + EMAIL_VERIFICATION_TTL_MS),
      });
      await writeAuditLog(
        tx,
        audit,
        {
          eventType: 'auth.register',
          outcome: 'success',
          metadata: {},
          actorUserId: userId,
          targetUserId: userId,
        },
        deps.logger,
      );
    });
  } catch (error) {
    if (isUniqueViolation(error)) {
      await deps.runtime.crypto.hash(input.password, deps.runtime.configuredMemoryCostKiB);
      return;
    }
    throw error;
  }

  sendOutOfBand(
    () =>
      deps.mailer.sendEmailVerification({
        to: email,
        name: input.name,
        verifyUrl: `${deps.env.publicOrigin}/verify-email?token=${encodeURIComponent(token)}`,
      }),
    emailLogger(deps.logger),
  );
}

export async function loginWithPassword(
  deps: AuthServiceDeps,
  input: LoginRequest,
  audit: AuditContext,
  currentSessionToken: string | undefined,
  options: { readonly viaInteraction?: boolean } = {},
): Promise<{ user: SessionUser; created: CreatedSession }> {
  const email = normalizeEmail(input.email);
  const user = await findUserByEmail(deps.db, email);
  const verification = await runLoginVerificationSuite({
    runtime: deps.runtime,
    password: input.password,
    storedHash: user?.passwordHash,
  });

  if (!verification.storedHashUsable && user !== undefined) {
    deps.logger.error({ userId: user.id }, 'stored password hash is outside SEC-03 parameters');
  }

  if (user === undefined || !verification.matched || user.status !== 'active') {
    if (user === undefined) {
      await writeAuditLog(
        deps.db,
        audit,
        {
          eventType: 'auth.login_failed',
          outcome: 'failure',
          metadata: { reason: 'invalid_credentials' },
        },
        deps.logger,
      );
    } else if (verification.matched && user.status !== 'active') {
      await writeAuditLog(
        deps.db,
        audit,
        {
          eventType: 'auth.login_failed',
          outcome: 'failure',
          metadata: { reason: 'inactive_status' },
          targetUserId: user.id,
        },
        deps.logger,
      );
    } else {
      await recordFailedLogin(deps, user, audit);
    }
    throw new ApiRequestError('INVALID_CREDENTIALS');
  }

  const nextHash = deps.runtime.crypto.needsRehash(
    user.passwordHash,
    deps.runtime.configuredMemoryCostKiB,
  )
    ? await deps.runtime.crypto.hash(input.password, deps.runtime.configuredMemoryCostKiB)
    : user.passwordHash;

  const rememberMe = input.rememberMe === true;
  const created = await deps.db.transaction(async (tx) => {
    const updated = await tx.execute(sql`
      UPDATE users
      SET failed_login_attempts = 0,
          locked_until = NULL,
          password_hash = ${nextHash},
          updated_at = now()
      WHERE id = ${user.id}
        AND status = 'active'
        AND (locked_until IS NULL OR locked_until <= now())
        AND password_hash = ${user.passwordHash}
      RETURNING id
    `);
    if (updated.rows.length === 0) {
      return undefined;
    }

    const current =
      currentSessionToken === undefined
        ? undefined
        : await loadSessionByToken({
            db: deps.db,
            redis: deps.redis,
            token: currentSessionToken,
          });

    const sessionCreated =
      current === undefined
        ? await createSession({
            db: tx,
            redis: deps.redis,
            user,
            rememberMe,
            ipAddress: audit.ipAddress,
            userAgent: audit.userAgent,
          })
        : await rotateSession({
            db: tx,
            redis: deps.redis,
            current: current.session,
            user,
            rememberMe,
            ipAddress: audit.ipAddress,
            userAgent: audit.userAgent,
          });

    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'auth.login_success',
        outcome: 'success',
        metadata: { amr: ['pwd'], rememberMe, viaInteraction: options.viaInteraction === true },
        actorUserId: user.id,
        targetUserId: user.id,
        sessionId: sessionCreated.session.id,
      },
      deps.logger,
    );
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: current === undefined ? 'session.created' : 'session.rotated',
        outcome: 'success',
        metadata: { reason: 'login' },
        actorUserId: user.id,
        targetUserId: user.id,
        sessionId: sessionCreated.session.id,
      },
      deps.logger,
    );
    return sessionCreated;
  });

  if (created === undefined) {
    const lockedNow = await findUserByEmail(deps.db, email);
    const locked =
      lockedNow?.lockedUntil !== null &&
      lockedNow?.lockedUntil !== undefined &&
      lockedNow.lockedUntil.getTime() > Date.now();
    await writeAuditLog(
      deps.db,
      audit,
      {
        eventType: 'auth.login_failed',
        outcome: 'failure',
        metadata: { reason: locked ? 'account_locked' : 'invalid_credentials' },
        targetUserId: user.id,
      },
      deps.logger,
    );
    throw new ApiRequestError('INVALID_CREDENTIALS');
  }

  return { user: toSessionUser(user), created };
}

export async function logoutSession(
  deps: AuthServiceDeps,
  sessionToken: string | undefined,
  audit: AuditContext,
): Promise<void> {
  if (sessionToken === undefined) {
    return;
  }
  const loaded = await loadSessionByToken({
    db: deps.db,
    redis: deps.redis,
    token: sessionToken,
  });
  if (loaded === undefined) {
    return;
  }
  await deps.db.transaction(async (tx) => {
    await revokeSession({ db: tx, redis: deps.redis, session: loaded.session });
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'auth.logout',
        outcome: 'success',
        metadata: { initiatedBy: 'portal' },
        actorUserId: loaded.user.id,
        targetUserId: loaded.user.id,
        sessionId: loaded.session.id,
      },
      deps.logger,
    );
  });
}

export async function verifyEmailToken(
  deps: AuthServiceDeps,
  token: string,
  audit: AuditContext,
): Promise<void> {
  if (token.length === 0) {
    throw new ApiRequestError('TOKEN_INVALID_OR_EXPIRED');
  }
  const tokenHash = hashOpaqueToken(token);
  const now = new Date();
  const consumed = await deps.db.transaction(async (tx) => {
    const rows = await tx
      .update(verificationTokens)
      .set({ consumedAt: now })
      .where(
        and(
          eq(verificationTokens.tokenHash, tokenHash),
          eq(verificationTokens.type, 'email_verification'),
          isNull(verificationTokens.consumedAt),
          sql`${verificationTokens.expiresAt} > now()`,
        ),
      )
      .returning();
    const row = rows[0];
    if (row === undefined) {
      return undefined;
    }
    await tx
      .update(users)
      .set({ emailVerifiedAt: now, updatedAt: now })
      .where(eq(users.id, row.userId));
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'auth.email_verified',
        outcome: 'success',
        metadata: {},
        actorUserId: row.userId,
        targetUserId: row.userId,
      },
      deps.logger,
    );
    return row;
  });
  if (consumed === undefined) {
    throw new ApiRequestError('TOKEN_INVALID_OR_EXPIRED');
  }
}

export async function resendVerificationEmail(
  deps: AuthServiceDeps,
  emailInput: string | undefined,
  sessionToken: string | undefined,
): Promise<void> {
  let email = emailInput === undefined ? undefined : normalizeEmail(emailInput);
  if (email === undefined && sessionToken !== undefined) {
    const loaded = await loadSessionByToken({
      db: deps.db,
      redis: deps.redis,
      token: sessionToken,
    });
    email = loaded?.user.email;
  }
  if (email === undefined) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: { fieldErrors: { email: ["L'adresse email est requise."] } },
    });
  }

  const user = await findUserByEmail(deps.db, email);
  if (user === undefined || user.emailVerifiedAt !== null || user.status !== 'active') {
    return;
  }

  const token = generateOpaqueToken();
  const now = new Date();
  await deps.db.transaction(async (tx) => {
    await tx
      .update(verificationTokens)
      .set({ consumedAt: now })
      .where(
        and(
          eq(verificationTokens.userId, user.id),
          eq(verificationTokens.type, 'email_verification'),
          isNull(verificationTokens.consumedAt),
        ),
      );
    await tx.insert(verificationTokens).values({
      id: newId(),
      userId: user.id,
      type: 'email_verification',
      tokenHash: hashOpaqueToken(token),
      expiresAt: new Date(now.getTime() + EMAIL_VERIFICATION_TTL_MS),
    });
  });

  sendOutOfBand(
    () =>
      deps.mailer.sendEmailVerification({
        to: user.email,
        name: user.name,
        verifyUrl: `${deps.env.publicOrigin}/verify-email?token=${encodeURIComponent(token)}`,
      }),
    emailLogger(deps.logger),
  );
}

export async function findUserByEmail(db: Database, email: string): Promise<User | undefined> {
  const rows = await db
    .select()
    .from(users)
    .where(sql`lower(${users.email}) = ${normalizeEmail(email)}`)
    .limit(1);
  return rows[0];
}

async function recordFailedLogin(
  deps: AuthServiceDeps,
  user: User,
  audit: AuditContext,
): Promise<void> {
  const updated = await deps.db.execute(sql`
    UPDATE users
    SET failed_login_attempts = failed_login_attempts + 1,
        locked_until = CASE
          WHEN failed_login_attempts + 1 >= ${LOCK_THRESHOLD_LONG}
            THEN now() + (${LOCK_DURATION_LONG_SEC} || ' seconds')::interval
          WHEN failed_login_attempts + 1 = ${LOCK_THRESHOLD_MEDIUM}
            THEN now() + (${LOCK_DURATION_MEDIUM_SEC} || ' seconds')::interval
          WHEN failed_login_attempts + 1 = ${LOCK_THRESHOLD_SHORT}
            THEN now() + (${LOCK_DURATION_SHORT_SEC} || ' seconds')::interval
          ELSE locked_until
        END,
        updated_at = now()
    WHERE id = ${user.id}
      AND (locked_until IS NULL OR locked_until <= now())
    RETURNING failed_login_attempts, locked_until
  `);

  const row = updated.rows[0] as
    { failed_login_attempts: number | string; locked_until: Date | string | null } | undefined;
  if (row === undefined) {
    await writeAuditLog(
      deps.db,
      audit,
      {
        eventType: 'auth.login_failed',
        outcome: 'failure',
        metadata: { reason: 'account_locked' },
        targetUserId: user.id,
      },
      deps.logger,
    );
    return;
  }

  const failedAttempts = Number(row.failed_login_attempts);
  await writeAuditLog(
    deps.db,
    audit,
    {
      eventType: 'auth.login_failed',
      outcome: 'failure',
      metadata: { reason: 'invalid_credentials', failedAttempts },
      targetUserId: user.id,
    },
    deps.logger,
  );

  const lockDurationSec = lockDurationForAttempts(failedAttempts);
  if (lockDurationSec === undefined) {
    return;
  }

  await writeAuditLog(
    deps.db,
    audit,
    {
      eventType: 'auth.account_locked',
      outcome: 'denied',
      metadata: { failedAttempts, lockDurationSec },
      targetUserId: user.id,
    },
    deps.logger,
  );

  deps.mailer.sendAccountLockedAlertOutOfBand({
    to: user.email,
    name: user.name,
    resetUrl: `${deps.env.publicOrigin}/forgot-password`,
  });
}

function lockDurationForAttempts(failedAttempts: number): number | undefined {
  if (failedAttempts === LOCK_THRESHOLD_SHORT) {
    return LOCK_DURATION_SHORT_SEC;
  }
  if (failedAttempts === LOCK_THRESHOLD_MEDIUM) {
    return LOCK_DURATION_MEDIUM_SEC;
  }
  if (failedAttempts >= LOCK_THRESHOLD_LONG) {
    return LOCK_DURATION_LONG_SEC;
  }
  return undefined;
}

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error as { code?: string }).code === '23505'
  );
}

function emailLogger(logger: Logger) {
  return {
    info(fields: { template?: string; provider?: string; messageId?: string }, message: string) {
      logger.info(fields, message);
    },
    error(fields: { err?: { name: string } }, message: string) {
      logger.error(fields, message);
    },
  };
}

export async function warnUnknownPasswordHashCosts(
  db: Database,
  runtime: AuthRuntime,
  logger: Logger,
): Promise<void> {
  const rows = await db.execute(sql`
    SELECT substring(password_hash from '\\$m=([0-9]+),') AS memory_cost, count(*)::int AS n
    FROM users
    GROUP BY 1
  `);
  for (const row of rows.rows as Array<{ memory_cost: string | null; n: number }>) {
    const cost = row.memory_cost === null ? undefined : Number(row.memory_cost);
    if (cost === undefined || runtime.costsInUse.includes(cost)) {
      continue;
    }
    logger.warn(
      { memoryCostKiB: cost, hashCount: row.n },
      'stored password hashes use an undeclared Argon2 cost',
    );
  }
}
