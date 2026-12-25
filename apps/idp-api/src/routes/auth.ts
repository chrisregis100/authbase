import {
  ForgotPasswordRequestSchema,
  ForgotPasswordResponseSchema,
  GetCsrfTokenResponseSchema,
  GetSessionResponseSchema,
  LoginRequestSchema,
  LoginResponseSchema,
  RegisterRequestSchema,
  RegisterResponseSchema,
  ResendVerificationRequestSchema,
  ResendVerificationResponseSchema,
  ResetPasswordRequestSchema,
  ResetPasswordResponseSchema,
  VerifyEmailRequestSchema,
  VerifyEmailResponseSchema,
} from '@authbase/contracts';
import type { Context, Hono } from 'hono';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from '../http/api-error.js';
import {
  clearSessionCookie,
  readSessionToken,
  setCsrfCookie,
  setSessionCookie,
} from '../http/cookies.js';
import { readJsonBody } from '../http/validate.js';
import {
  loginWithPassword,
  logoutSession,
  REGISTER_ACCEPTED_MESSAGE,
  registerAccount,
  RESEND_ACCEPTED_MESSAGE,
  resendVerificationEmail,
  toSessionUser,
  verifyEmailToken,
} from '../services/auth.js';
import { issueCsrfToken, storeCsrfToken } from '../services/csrf.js';
import {
  FORGOT_PASSWORD_ACCEPTED_MESSAGE,
  requestPasswordReset,
  resetPasswordWithToken,
} from '../services/password.js';
import { enforceRateLimits, hashRateLimitIdentifier, RATE_LIMITS } from '../services/rate-limit.js';

export function registerAuthRoutes(app: Hono<AppEnv>): void {
  app.get('/api/v1/auth/csrf', async (c) => {
    const session = c.get('currentSession');
    const issued = issueCsrfToken({
      secrets: c.get('env').cookieSigningSecrets,
      sessionId: session?.session.id,
    });
    try {
      await storeCsrfToken(c.get('redis'), issued.tokenId, issued.record);
    } catch {
      throw new ApiRequestError('SERVICE_UNAVAILABLE');
    }
    setCsrfCookie(c, issued.token);
    return c.json(GetCsrfTokenResponseSchema.parse({ csrfToken: issued.token }), 200);
  });

  app.get('/api/v1/auth/session', (c) => {
    const loaded = c.get('currentSession');
    if (loaded === undefined) {
      return c.json(GetSessionResponseSchema.parse({ authenticated: false }), 200);
    }
    return c.json(
      GetSessionResponseSchema.parse({
        authenticated: true,
        user: toSessionUser(loaded.user),
        session: {
          id: loaded.session.id,
          amr: loaded.session.amr,
          authTime: loaded.session.authTime.toISOString(),
          expiresAt: loaded.session.expiresAt.toISOString(),
        },
      }),
      200,
    );
  });

  app.post('/api/v1/auth/register', async (c) => {
    const body = await readJsonBody(c, RegisterRequestSchema);
    await enforceRateLimits(c.get('redis'), [
      {
        key: `rl:register:ip:${c.get('clientIp')}`,
        ...RATE_LIMITS.registerIp,
      },
    ]);
    await registerAccount(authDeps(c), body, auditContext(c));
    return c.json(RegisterResponseSchema.parse({ message: REGISTER_ACCEPTED_MESSAGE }), 202);
  });

  app.post('/api/v1/auth/login', async (c) => {
    const body = await readJsonBody(c, LoginRequestSchema);
    const emailHash = hashRateLimitIdentifier(body.email);
    await enforceRateLimits(c.get('redis'), [
      {
        key: `rl:login:ip_email:${c.get('clientIp')}:${emailHash}`,
        ...RATE_LIMITS.loginIpEmail,
      },
      {
        key: `rl:login:ip:${c.get('clientIp')}`,
        ...RATE_LIMITS.loginIp,
      },
    ]);
    const result = await loginWithPassword(authDeps(c), body, auditContext(c), readSessionToken(c));
    setSessionCookie(c, result.created.token, result.created.maxAgeSec);
    await issueBoundCsrf(c, result.created.session.id);
    return c.json(LoginResponseSchema.parse({ status: 'authenticated', user: result.user }), 200);
  });

  app.post('/api/v1/auth/logout', async (c) => {
    await logoutSession(authDeps(c), readSessionToken(c), auditContext(c));
    clearSessionCookie(c);
    await issueBoundCsrf(c, undefined);
    return c.body(null, 204);
  });

  app.post('/api/v1/auth/verify-email', async (c) => {
    const body = await readJsonBody(c, VerifyEmailRequestSchema);
    await verifyEmailToken(authDeps(c), body.token, auditContext(c));
    return c.json(VerifyEmailResponseSchema.parse({ verified: true }), 200);
  });

  app.post('/api/v1/auth/resend-verification', async (c) => {
    const body = await readJsonBody(c, ResendVerificationRequestSchema);
    const session = c.get('currentSession');
    const email = body.email ?? session?.user.email;
    if (email !== undefined) {
      await enforceRateLimits(c.get('redis'), [
        {
          key: `rl:resend_verif:email:${hashRateLimitIdentifier(email)}`,
          ...RATE_LIMITS.resendEmail,
        },
      ]);
    }
    await resendVerificationEmail(authDeps(c), body.email, readSessionToken(c));
    return c.json(
      ResendVerificationResponseSchema.parse({ message: RESEND_ACCEPTED_MESSAGE }),
      202,
    );
  });

  app.post('/api/v1/auth/forgot-password', async (c) => {
    const body = await readJsonBody(c, ForgotPasswordRequestSchema);
    await enforceRateLimits(c.get('redis'), [
      {
        key: `rl:forgot:ip:${c.get('clientIp')}`,
        ...RATE_LIMITS.forgotIp,
      },
      {
        key: `rl:forgot:email:${hashRateLimitIdentifier(body.email)}`,
        ...RATE_LIMITS.forgotEmail,
      },
    ]);
    await requestPasswordReset(authDeps(c), body.email, auditContext(c));
    return c.json(
      ForgotPasswordResponseSchema.parse({ message: FORGOT_PASSWORD_ACCEPTED_MESSAGE }),
      202,
    );
  });

  app.post('/api/v1/auth/reset-password', async (c) => {
    const body = await readJsonBody(c, ResetPasswordRequestSchema);
    await resetPasswordWithToken(authDeps(c), body, auditContext(c));
    clearSessionCookie(c);
    try {
      await issueBoundCsrf(c, undefined);
    } catch {
      // The password is already reset; the client can fetch a new CSRF token.
    }
    return c.json(ResetPasswordResponseSchema.parse({ reset: true }), 200);
  });
}

function authDeps(c: Context<AppEnv>) {
  return {
    db: c.get('db'),
    redis: c.get('redis'),
    env: c.get('env'),
    logger: c.get('logger'),
    mailer: c.get('mailer'),
    runtime: c.get('authRuntime'),
  };
}

function auditContext(c: Context<AppEnv>) {
  return {
    ipAddress: c.get('clientIp'),
    userAgent: c.req.header('user-agent'),
    requestId: c.get('requestId'),
  };
}

async function issueBoundCsrf(c: Context<AppEnv>, sessionId: string | undefined): Promise<void> {
  const issued = issueCsrfToken({
    secrets: c.get('env').cookieSigningSecrets,
    sessionId,
  });
  try {
    await storeCsrfToken(c.get('redis'), issued.tokenId, issued.record);
  } catch {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }
  setCsrfCookie(c, issued.token);
}
