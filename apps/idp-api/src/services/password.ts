import { checkPasswordPolicy, normalizeEmail } from '@authbase/contracts';
import { generateOpaqueToken, hashOpaqueToken } from '@authbase/crypto';
import { newId, users, verificationTokens, type User } from '@authbase/db';
import { sendOutOfBand } from '@authbase/email';
import { and, eq, isNull, sql } from 'drizzle-orm';
import type { Logger } from 'pino';

import { ApiRequestError } from '../http/api-error.js';
import { writeAuditLog, type AuditContext } from './audit.js';
import { findUserByEmail, type AuthServiceDeps } from './auth.js';
import { isCompromisedPassword } from './compromised-passwords.js';
import { runLoginVerificationSuite } from './password-suite.js';
import {
  revokeAllUserRefreshTokens,
  revokeUserSessions,
  rotateSession,
  sessionUsesRememberMe,
  type CreatedSession,
} from './session.js';

const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000;

export const FORGOT_PASSWORD_ACCEPTED_MESSAGE =
  'Si un compte correspond à cette adresse, un email de réinitialisation a été envoyé.';

export async function requestPasswordReset(
  deps: AuthServiceDeps,
  emailInput: string,
  audit: AuditContext,
): Promise<void> {
  const email = normalizeEmail(emailInput);
  const user = await findUserByEmail(deps.db, email);
  const token = generateOpaqueToken();
  const tokenHash = hashOpaqueToken(token);

  if (user === undefined || user.status !== 'active') {
    return;
  }

  const now = new Date();
  await deps.db.transaction(async (tx) => {
    const lockedUsers = await tx
      .select({ id: users.id, status: users.status })
      .from(users)
      .where(eq(users.id, user.id))
      .for('update')
      .limit(1);
    const locked = lockedUsers[0];
    if (locked === undefined || locked.status !== 'active') {
      return;
    }
    await tx
      .update(verificationTokens)
      .set({ consumedAt: now })
      .where(
        and(
          eq(verificationTokens.userId, user.id),
          eq(verificationTokens.type, 'password_reset'),
          isNull(verificationTokens.consumedAt),
        ),
      );
    await tx.insert(verificationTokens).values({
      id: newId(),
      userId: user.id,
      type: 'password_reset',
      tokenHash,
      expiresAt: new Date(now.getTime() + PASSWORD_RESET_TTL_MS),
    });
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'auth.password_reset_requested',
        outcome: 'success',
        metadata: {},
        actorUserId: user.id,
        targetUserId: user.id,
      },
      deps.logger,
    );
  });

  sendOutOfBand(
    () =>
      deps.mailer.sendPasswordReset({
        to: user.email,
        name: user.name,
        resetUrl: `${deps.env.publicOrigin}/reset-password?token=${encodeURIComponent(token)}`,
      }),
    emailLogger(deps.logger),
  );
}

export async function resetPasswordWithToken(
  deps: AuthServiceDeps,
  input: { readonly token: string; readonly newPassword: string },
  audit: AuditContext,
): Promise<void> {
  if (input.token.length === 0) {
    throw new ApiRequestError('TOKEN_INVALID_OR_EXPIRED');
  }

  const tokenHash = hashOpaqueToken(input.token);
  const preview = await findUsableResetToken(deps, tokenHash);
  if (preview === undefined) {
    throw new ApiRequestError('TOKEN_INVALID_OR_EXPIRED');
  }

  const violations = checkPasswordPolicy(input.newPassword, {
    email: preview.user.email,
    isCompromised: isCompromisedPassword,
  });
  if (violations.length > 0) {
    throw new ApiRequestError('PASSWORD_POLICY_VIOLATION', { details: { violations } });
  }

  const passwordHash = await deps.runtime.crypto.hash(
    input.newPassword,
    deps.runtime.configuredMemoryCostKiB,
  );

  const completed = await deps.db.transaction(async (tx) => {
    const now = new Date();
    const consumed = await tx
      .update(verificationTokens)
      .set({ consumedAt: now })
      .where(
        and(
          eq(verificationTokens.tokenHash, tokenHash),
          eq(verificationTokens.type, 'password_reset'),
          isNull(verificationTokens.consumedAt),
          sql`${verificationTokens.expiresAt} > now()`,
        ),
      )
      .returning();
    const row = consumed[0];
    if (row === undefined) {
      return undefined;
    }

    const updated = await tx
      .update(users)
      .set({
        passwordHash,
        failedLoginAttempts: 0,
        lockedUntil: null,
        updatedAt: now,
      })
      .where(and(eq(users.id, row.userId), eq(users.status, 'active')))
      .returning();
    const user = updated[0];
    if (user === undefined) {
      throw new ApiRequestError('TOKEN_INVALID_OR_EXPIRED');
    }

    const revoked = await revokeUserSessions({
      db: tx,
      redis: deps.redis,
      userId: user.id,
      refreshRevokedReason: 'password_reset',
      now,
    });
    const revokedRefreshTokensCount = await revokeAllUserRefreshTokens({
      db: tx,
      userId: user.id,
      reason: 'password_reset',
      now,
    });

    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'auth.password_reset_completed',
        outcome: 'success',
        metadata: {
          revokedSessionsCount: revoked.revokedSessions.length,
          revokedRefreshTokensCount,
        },
        actorUserId: user.id,
        targetUserId: user.id,
      },
      deps.logger,
    );
    return user;
  });

  if (completed === undefined) {
    throw new ApiRequestError('TOKEN_INVALID_OR_EXPIRED');
  }

  sendOutOfBand(
    () =>
      deps.mailer.sendPasswordResetConfirmation({
        to: completed.email,
        name: completed.name,
        loginUrl: `${deps.env.publicOrigin}/login`,
      }),
    emailLogger(deps.logger),
  );
}

export async function changeAccountPassword(
  deps: AuthServiceDeps,
  input: {
    readonly user: User;
    readonly currentSession: CreatedSession['session'];
    readonly currentPassword: string;
    readonly newPassword: string;
    readonly ipAddress: string;
    readonly userAgent: string | undefined;
  },
  audit: AuditContext,
): Promise<{ rotated: CreatedSession; revokedOtherSessionsCount: number }> {
  const verification = await runLoginVerificationSuite({
    runtime: deps.runtime,
    password: input.currentPassword,
    storedHash: input.user.passwordHash,
  });
  if (!verification.matched) {
    throw new ApiRequestError('CURRENT_PASSWORD_INVALID');
  }

  const violations = checkPasswordPolicy(input.newPassword, {
    email: input.user.email,
    currentPassword: input.currentPassword,
    isCompromised: isCompromisedPassword,
  });
  if (violations.length > 0) {
    throw new ApiRequestError('PASSWORD_POLICY_VIOLATION', { details: { violations } });
  }

  const passwordHash = await deps.runtime.crypto.hash(
    input.newPassword,
    deps.runtime.configuredMemoryCostKiB,
  );

  const result = await deps.db.transaction(async (tx) => {
    const now = new Date();
    const updated = await tx.execute(sql`
      UPDATE users
      SET password_hash = ${passwordHash},
          failed_login_attempts = 0,
          locked_until = NULL,
          updated_at = now()
      WHERE id = ${input.user.id}
        AND status = 'active'
        AND password_hash = ${input.user.passwordHash}
      RETURNING id
    `);
    if (updated.rows.length === 0) {
      return undefined;
    }

    const rotated = await rotateSession({
      db: tx,
      redis: deps.redis,
      current: input.currentSession,
      user: input.user,
      rememberMe: sessionUsesRememberMe(input.currentSession),
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      now,
    });
    const revoked = await revokeUserSessions({
      db: tx,
      redis: deps.redis,
      userId: input.user.id,
      exceptSessionId: rotated.session.id,
      refreshRevokedReason: 'password_changed',
      now,
    });
    await revokeAllUserRefreshTokens({
      db: tx,
      userId: input.user.id,
      reason: 'password_changed',
      now,
    });

    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'auth.password_changed',
        outcome: 'success',
        metadata: { revokedOtherSessionsCount: revoked.revokedSessions.length },
        actorUserId: input.user.id,
        targetUserId: input.user.id,
        sessionId: rotated.session.id,
      },
      deps.logger,
    );
    await writeAuditLog(
      tx,
      audit,
      {
        eventType: 'session.rotated',
        outcome: 'success',
        metadata: { reason: 'password_changed' },
        actorUserId: input.user.id,
        targetUserId: input.user.id,
        sessionId: rotated.session.id,
      },
      deps.logger,
    );
    return { rotated, revokedOtherSessionsCount: revoked.revokedSessions.length, user: input.user };
  });

  if (result === undefined) {
    throw new ApiRequestError('CURRENT_PASSWORD_INVALID');
  }

  sendOutOfBand(
    () =>
      deps.mailer.sendPasswordChangedAlert({
        to: result.user.email,
        name: result.user.name,
        resetUrl: `${deps.env.publicOrigin}/forgot-password`,
      }),
    emailLogger(deps.logger),
  );

  return {
    rotated: result.rotated,
    revokedOtherSessionsCount: result.revokedOtherSessionsCount,
  };
}

async function findUsableResetToken(
  deps: AuthServiceDeps,
  tokenHash: string,
): Promise<{ user: User } | undefined> {
  const rows = await deps.db
    .select({ user: users, token: verificationTokens })
    .from(verificationTokens)
    .innerJoin(users, eq(verificationTokens.userId, users.id))
    .where(
      and(
        eq(verificationTokens.tokenHash, tokenHash),
        eq(verificationTokens.type, 'password_reset'),
        isNull(verificationTokens.consumedAt),
        sql`${verificationTokens.expiresAt} > now()`,
      ),
    )
    .limit(1);
  const row = rows[0];
  if (row === undefined || row.user.status !== 'active') {
    return undefined;
  }
  return { user: row.user };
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
