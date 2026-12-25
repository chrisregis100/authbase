import {
  GetInteractionResponseSchema,
  InteractionAbortResponseSchema,
  InteractionConsentRequestSchema,
  InteractionConsentResponseSchema,
  InteractionLoginRequestSchema,
  InteractionLoginResponseSchema,
  InteractionParamsSchema,
} from '@authbase/contracts';
import type { Context, Hono } from 'hono';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from '../http/api-error.js';
import { readSessionToken, setSessionCookie } from '../http/cookies.js';
import { issueBoundCsrf } from '../http/csrf-issue.js';
import { nodeBindings } from '../http/node-bindings.js';
import { readJsonBody, readParams } from '../http/validate.js';
import {
  abortInteraction,
  consentInteraction,
  describeInteraction,
  loadInteraction,
  loginInteraction,
  requireInteractionCookie,
  type InteractionHttp,
} from '../services/interactions.js';
import { enforceRateLimits, hashRateLimitIdentifier, RATE_LIMITS } from '../services/rate-limit.js';

export function registerInteractionRoutes(app: Hono<AppEnv>): void {
  app.get('/api/v1/interactions/:uid', async (c) => {
    const params = readParams({ uid: c.req.param('uid') }, InteractionParamsSchema);
    const loaded = await loadInteraction(loadInput(c, params.uid));
    const body = await describeInteraction({
      loaded,
      db: c.get('db'),
      sessionUser: c.get('currentSession')?.user,
    });
    return c.json(GetInteractionResponseSchema.parse(body), 200);
  });

  app.post('/api/v1/interactions/:uid/login', async (c) => {
    const params = readParams({ uid: c.req.param('uid') }, InteractionParamsSchema);
    requireInteractionCookie(params.uid, c.req.header('cookie'), c.get('env'));
    const body = await readJsonBody(c, InteractionLoginRequestSchema);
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
    const loaded = await loadInteraction(loadInput(c, params.uid));
    const result = await loginInteraction({
      deps: authDeps(c),
      loaded,
      body,
      audit: auditContext(c),
      sessionToken: readSessionToken(c),
      http: requireHttp(c),
    });
    setSessionCookie(c, result.created.token, result.created.maxAgeSec);
    await issueBoundCsrf(c, result.created.session.id);
    if (result.kind === 'email_not_verified') {
      throw new ApiRequestError('EMAIL_NOT_VERIFIED');
    }
    return c.json(
      InteractionLoginResponseSchema.parse({
        status: 'redirect',
        redirectTo: result.redirectTo,
      }),
      200,
    );
  });

  app.post('/api/v1/interactions/:uid/consent', async (c) => {
    const params = readParams({ uid: c.req.param('uid') }, InteractionParamsSchema);
    requireInteractionCookie(params.uid, c.req.header('cookie'), c.get('env'));
    const session = c.get('currentSession');
    if (session === undefined) {
      throw new ApiRequestError('UNAUTHORIZED');
    }
    const body = await readJsonBody(c, InteractionConsentRequestSchema);
    const loaded = await loadInteraction(loadInput(c, params.uid));
    const redirectTo = await consentInteraction({
      deps: authDeps(c),
      loaded,
      body,
      user: session.user,
      sessionId: session.session.id,
      audit: auditContext(c),
      http: requireHttp(c),
    });
    return c.json(InteractionConsentResponseSchema.parse({ status: 'redirect', redirectTo }), 200);
  });

  app.post('/api/v1/interactions/:uid/abort', async (c) => {
    const params = readParams({ uid: c.req.param('uid') }, InteractionParamsSchema);
    requireInteractionCookie(params.uid, c.req.header('cookie'), c.get('env'));
    const loaded = await loadInteraction(loadInput(c, params.uid));
    const session = c.get('currentSession');
    const redirectTo = await abortInteraction({
      deps: authDeps(c),
      loaded,
      audit: auditContext(c),
      actorUserId: session?.user.id,
      sessionId: session?.session.id,
      http: requireHttp(c),
    });
    return c.json(InteractionAbortResponseSchema.parse({ status: 'redirect', redirectTo }), 200);
  });
}

function loadInput(c: Context<AppEnv>, uid: string) {
  return {
    uid,
    cookieHeader: c.req.header('cookie'),
    env: c.get('env'),
    db: c.get('db'),
    redis: c.get('redis'),
    logger: c.get('logger'),
    http: requireHttp(c),
  };
}

function requireHttp(c: Context<AppEnv>): InteractionHttp {
  const bindings = nodeBindings(c);
  if (bindings === undefined) {
    throw new ApiRequestError('INTERNAL_ERROR');
  }
  return {
    incoming: bindings.incoming,
    outgoing: bindings.outgoing,
    proto: c.get('requestProto'),
    host: c.get('requestHost'),
    clientIp: c.get('clientIp'),
  };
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
