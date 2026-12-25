import {
  ChangePasswordRequestSchema,
  ChangePasswordResponseSchema,
  GetProfileResponseSchema,
  ListAuthorizedAppsResponseSchema,
  ListSessionsResponseSchema,
  RevokeAuthorizedAppParamsSchema,
  RevokeSessionParamsSchema,
  RevokeSessionsQuerySchema,
  RevokeSessionsResponseSchema,
  UpdateProfileRequestSchema,
  UpdateProfileResponseSchema,
} from '@authbase/contracts';
import type { Context, Hono } from 'hono';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from '../http/api-error.js';
import { clearSessionCookie, setCsrfCookie, setSessionCookie } from '../http/cookies.js';
import { readJsonBody, readParams, readQuery } from '../http/validate.js';
import {
  listAccountSessions,
  listAuthorizedApps,
  revokeAccountSession,
  revokeAccountSessions,
  revokeAuthorizedApp,
  toProfile,
  updateProfile,
} from '../services/account.js';
import { issueCsrfToken, storeCsrfToken } from '../services/csrf.js';
import { changeAccountPassword } from '../services/password.js';
import { enforceRateLimits, RATE_LIMITS } from '../services/rate-limit.js';

export function registerAccountRoutes(app: Hono<AppEnv>): void {
  app.get('/api/v1/account/profile', (c) => {
    const loaded = requireSession(c);
    return c.json(GetProfileResponseSchema.parse(toProfile(loaded.user)), 200);
  });

  app.patch('/api/v1/account/profile', async (c) => {
    const loaded = requireSession(c);
    await enforceAccountWriteLimit(c, loaded.user.id);
    const body = await readJsonBody(c, UpdateProfileRequestSchema);
    const updated = await updateProfile(accountDeps(c), loaded.user, body, auditContext(c));
    return c.json(UpdateProfileResponseSchema.parse(updated), 200);
  });

  app.post('/api/v1/account/password', async (c) => {
    const loaded = requireSession(c);
    await enforceAccountWriteLimit(c, loaded.user.id);
    const body = await readJsonBody(c, ChangePasswordRequestSchema);
    const result = await changeAccountPassword(
      accountDeps(c),
      {
        user: loaded.user,
        currentSession: loaded.session,
        currentPassword: body.currentPassword,
        newPassword: body.newPassword,
        ipAddress: c.get('clientIp'),
        userAgent: c.req.header('user-agent'),
      },
      auditContext(c),
    );
    setSessionCookie(c, result.rotated.token, result.rotated.maxAgeSec);
    await issueBoundCsrf(c, result.rotated.session.id);
    return c.json(
      ChangePasswordResponseSchema.parse({
        rotated: true,
        revokedOtherSessionsCount: result.revokedOtherSessionsCount,
      }),
      200,
    );
  });

  app.get('/api/v1/account/sessions', async (c) => {
    const loaded = requireSession(c);
    const items = await listAccountSessions(accountDeps(c), loaded.user.id, loaded.session.id);
    return c.json(ListSessionsResponseSchema.parse({ items }), 200);
  });

  app.delete('/api/v1/account/sessions', async (c) => {
    const loaded = requireSession(c);
    await enforceAccountWriteLimit(c, loaded.user.id);
    const query = readQuery(
      c.req.query('scope') === undefined ? {} : { scope: c.req.query('scope') },
      RevokeSessionsQuerySchema,
    );
    const result = await revokeAccountSessions(
      accountDeps(c),
      loaded.user,
      loaded.session,
      query.scope,
      auditContext(c),
    );
    if (result.revokedCurrent) {
      clearSessionCookie(c);
      await issueBoundCsrf(c, undefined);
    }
    return c.json(RevokeSessionsResponseSchema.parse({ revokedCount: result.revokedCount }), 200);
  });

  app.delete('/api/v1/account/sessions/:sessionId', async (c) => {
    const loaded = requireSession(c);
    await enforceAccountWriteLimit(c, loaded.user.id);
    const params = readParams({ sessionId: c.req.param('sessionId') }, RevokeSessionParamsSchema);
    const result = await revokeAccountSession(
      accountDeps(c),
      loaded.user,
      loaded.session,
      params.sessionId,
      auditContext(c),
    );
    if (result.revokedCurrent) {
      clearSessionCookie(c);
      await issueBoundCsrf(c, undefined);
    }
    return c.body(null, 204);
  });

  app.get('/api/v1/account/apps', async (c) => {
    const loaded = requireSession(c);
    const items = await listAuthorizedApps(accountDeps(c), loaded.user.id);
    return c.json(ListAuthorizedAppsResponseSchema.parse({ items }), 200);
  });

  app.delete('/api/v1/account/apps/:clientId', async (c) => {
    const loaded = requireSession(c);
    await enforceAccountWriteLimit(c, loaded.user.id);
    const params = readParams(
      { clientId: c.req.param('clientId') },
      RevokeAuthorizedAppParamsSchema,
    );
    await revokeAuthorizedApp(accountDeps(c), loaded.user, params.clientId, auditContext(c));
    return c.body(null, 204);
  });
}

function requireSession(c: Context<AppEnv>) {
  const loaded = c.get('currentSession');
  if (loaded === undefined) {
    throw new ApiRequestError('UNAUTHORIZED');
  }
  return loaded;
}

async function enforceAccountWriteLimit(c: Context<AppEnv>, userId: string): Promise<void> {
  await enforceRateLimits(c.get('redis'), [
    {
      key: `rl:account_write:user:${userId}`,
      ...RATE_LIMITS.accountWrite,
    },
  ]);
}

function accountDeps(c: Context<AppEnv>) {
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
