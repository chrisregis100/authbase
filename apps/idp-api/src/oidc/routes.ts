import { RESPONSE_ALREADY_SENT } from '@hono/node-server/utils/response';
import type { HttpBindings } from '@hono/node-server';
import { oauthClients } from '@authbase/db';
import { eq } from 'drizzle-orm';
import type { Context, Hono } from 'hono';
import type { IncomingMessage } from 'node:http';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from '../http/api-error.js';
import { consumeRateLimit, rateLimitHeaders } from '../services/rate-limit.js';
import { writeAuditLog } from '../services/audit.js';
import { oidcCookieNames } from './cookies.js';
import { buildDiscoveryDocument } from './discovery.js';
import {
  authorizationErrorRedirect,
  errorPageLocation,
  evaluateAuthorizeGuards,
  resumeGuardAllows,
  resumeUidFromPath,
} from './guards.js';
import { loadPublishedSigningKeys, toPublicJwksDocument } from './jwks.js';
import { applyOauthSecurityHeaders, holdServerResponse } from './oauth-response.js';
import { getProviderRuntime } from './provider.js';
import { applyTrustedForwardedHeaders } from './proxy.js';
import {
  readIncomingBody,
  rewriteProviderRequest,
  type ProviderRequestRewrite,
} from './request-body.js';
import { stripUnknownSessionCookies } from './session-cookie.js';
import { handleLogout, handleLogoutConfirmGet, handleLogoutConfirmPost } from './logout.js';
import {
  auditRevokeOutcome,
  prepareRevokeRequest,
  revokeJwtAccessTokenIfPresented,
} from './revoke-route.js';
import {
  auditTokenOutcome,
  noteCodeReuseIfNeeded,
  prepareTokenRequest,
  tokenEndpointLockId,
  withTokenEndpointLock,
} from './token-route.js';
import { applyRefreshReuse, detectRefreshReuse } from './token-security.js';
import { handleUserInfo } from './userinfo.js';

const AUTHORIZE_LIMIT = { limit: 120, windowMs: 60_000 };

export function registerOidcRoutes(app: Hono<AppEnv>): void {
  app.get('/.well-known/openid-configuration', (c) => {
    c.header('Cache-Control', 'public, max-age=3600');
    return c.json(buildDiscoveryDocument(c.get('env').issuer));
  });

  app.get('/.well-known/jwks.json', async (c) => {
    const keys = await loadPublishedSigningKeys({
      db: c.get('db'),
      masterKeys: c.get('env').masterKeys,
      activeEncryptionKeyVersion: c.get('env').activeEncryptionKeyVersion,
      logger: c.get('logger'),
    });
    c.header('Cache-Control', 'public, max-age=300, stale-while-revalidate=60');
    return c.json(toPublicJwksDocument(keys));
  });

  app.on(['GET', 'POST'], '/oauth/authorize', (c) => handleAuthorize(c));
  app.on(['GET', 'POST'], '/oauth/authorize/:uid', (c) => handleAuthorize(c));
  app.post('/oauth/token', (c) => handleToken(c));
  app.post('/oauth/revoke', (c) => handleRevoke(c));
  app.on(['GET', 'POST'], '/oauth/userinfo', (c) => handleUserInfo(c));
  app.on(['GET', 'POST'], '/oauth/logout', (c) => handleLogout(c));
  app.get('/logout/confirm', (c) => handleLogoutConfirmGet(c));
  app.post('/logout/confirm', (c) => handleLogoutConfirmPost(c));
}

async function handleAuthorize(c: Context<AppEnv>): Promise<Response> {
  await enforceAuthorizeRateLimit(c);

  const resumeUid = resumeUidFromPath(c.req.path);
  if (resumeUid !== undefined) {
    const allowed = resumeGuardAllows({
      uid: resumeUid,
      cookieHeader: c.req.header('cookie'),
      cookieSecure: c.get('env').cookieSecure,
      cookieSigningSecrets: c.get('env').cookieSigningSecrets,
    });
    if (!allowed) {
      await auditDenied(c, 'invalid_request', undefined);
      return redirectErrorPage(c, 'invalid_request');
    }
    if (c.req.method === 'POST') {
      return delegateToProvider(c, {
        method: 'GET',
        url: c.req.path,
        body: '',
      });
    }
    return delegateToProvider(c);
  }

  const parsed = await readAuthorizeParams(c);
  const clientId = parsed.params.get('client_id') ?? undefined;
  const client = clientId === undefined ? undefined : await loadAuthorizeClient(c, clientId);
  const decision = evaluateAuthorizeGuards({
    params: parsed.params,
    client,
    env: c.get('env'),
  });
  if (decision.kind === 'error_page') {
    await auditDenied(c, decision.error, client?.status === 'active' ? client.clientId : undefined);
    return redirectErrorPage(c, decision.error);
  }
  if (decision.kind === 'redirect') {
    await auditDenied(c, decision.error, client?.clientId);
    const location = authorizationErrorRedirect({
      redirectUri: decision.redirectUri,
      error: decision.error,
      state: decision.state,
      issuer: trimSlash(c.get('env').issuer),
    });
    return c.redirect(location, 303);
  }

  if (parsed.body !== undefined) {
    return delegateToProvider(c, {
      method: 'GET',
      url: `/oauth/authorize?${parsed.params.toString()}`,
      body: '',
    });
  }

  return delegateToProvider(c);
}

async function handleToken(c: Context<AppEnv>): Promise<Response> {
  const bindings = nodeBindings(c);
  if (bindings === undefined) {
    throw new ApiRequestError('INTERNAL_ERROR');
  }
  const rawBody = await readIncomingBody(bindings.incoming);
  const snapshot = await prepareTokenRequest(c, rawBody);
  const lockId = tokenEndpointLockId(snapshot);
  const run = async (): Promise<Response> => {
    await noteCodeReuseIfNeeded(c, snapshot);
    return delegateToProvider(
      c,
      {
        method: 'POST',
        url: '/oauth/token',
        body: snapshot.body,
        ...(snapshot.authorization === undefined ? {} : { authorization: snapshot.authorization }),
      },
      async (held) => {
        const peeked = held.peek();
        if (
          snapshot.grantType === 'refresh_token' &&
          snapshot.refreshToken !== undefined &&
          peeked.statusCode === 400
        ) {
          const reused = await detectRefreshReuse({
            db: c.get('db'),
            token: snapshot.refreshToken,
          });
          if (reused !== undefined) {
            await applyRefreshReuse({
              db: c.get('db'),
              redis: c.get('redis'),
              logger: c.get('logger'),
              audit: {
                ipAddress: c.get('clientIp'),
                userAgent: c.req.header('user-agent'),
                requestId: c.get('requestId'),
              },
              row: reused,
              clientPublicId: snapshot.clientId,
            });
          }
        }
        await auditTokenOutcome(c, snapshot, peeked);
      },
    );
  };
  if (lockId === undefined) {
    return run();
  }
  return withTokenEndpointLock(c.get('redis'), lockId, run);
}

async function handleRevoke(c: Context<AppEnv>): Promise<Response> {
  const bindings = nodeBindings(c);
  if (bindings === undefined) {
    throw new ApiRequestError('INTERNAL_ERROR');
  }
  const rawBody = await readIncomingBody(bindings.incoming);
  const prepared = prepareRevokeRequest({
    body: rawBody,
    authorization: c.req.header('authorization'),
  });
  const jwtRevocation = await revokeJwtAccessTokenIfPresented(c, prepared);
  if (jwtRevocation !== undefined) {
    return jwtRevocation;
  }
  return delegateToProvider(
    c,
    {
      method: 'POST',
      url: '/oauth/revoke',
      body: prepared.body,
      ...(prepared.authorization === undefined ? {} : { authorization: prepared.authorization }),
    },
    async (held) => {
      await auditRevokeOutcome(c, {
        statusCode: held.peek().statusCode,
        tokenTypeHint: prepared.tokenTypeHint,
        clientId: prepared.clientId,
      });
    },
  );
}

async function delegateToProvider(
  c: Context<AppEnv>,
  rewrite?: ProviderRequestRewrite,
  afterProvider?: (held: { peek(): { statusCode: number; body: string } }) => Promise<void>,
): Promise<Response> {
  const bindings = nodeBindings(c);
  if (bindings === undefined) {
    throw new ApiRequestError('INTERNAL_ERROR');
  }
  const runtime = await getProviderRuntime({
    env: c.get('env'),
    db: c.get('db'),
    redis: c.get('redis'),
    logger: c.get('logger'),
  });
  if (runtime === undefined) {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }

  applyTrustedForwardedHeaders(bindings.incoming, {
    proto: c.get('requestProto'),
    host: c.get('requestHost'),
    clientIp: c.get('clientIp'),
  });

  const incoming =
    rewrite === undefined ? bindings.incoming : rewriteProviderRequest(bindings.incoming, rewrite);
  incoming.headers['x-request-id'] = c.get('requestId');
  const held = holdServerResponse(bindings.outgoing);
  try {
    await invokeProvider(runtime.provider.callback(), incoming, bindings.outgoing, held.finished);
    try {
      await stripUnknownSessionCookies({
        outgoing: bindings.outgoing,
        cookieSecure: c.get('env').cookieSecure,
        db: c.get('db'),
        redis: c.get('redis'),
      });
    } catch (caught) {
      c.get('logger').warn({ err: caught }, 'session cookie strip failed');
      dropSessionCookies(bindings.outgoing, c.get('env').cookieSecure);
    }
    applyOauthSecurityHeaders(bindings.outgoing, {
      isProduction: c.get('env').nodeEnv === 'production',
      requestProto: c.get('requestProto'),
    });
    if (c.req.path.startsWith('/oauth/authorize')) {
      await auditAuthorizeOutcome(c, bindings.outgoing);
    }
    if (afterProvider !== undefined) {
      await afterProvider(held);
    }
    await held.flush();
    return RESPONSE_ALREADY_SENT;
  } catch (caught) {
    held.release();
    throw caught;
  }
}

async function enforceAuthorizeRateLimit(c: Context<AppEnv>): Promise<void> {
  const result = await consumeRateLimit(c.get('redis'), {
    key: `rl:oauth_authorize:${c.get('clientIp')}`,
    limit: AUTHORIZE_LIMIT.limit,
    windowMs: AUTHORIZE_LIMIT.windowMs,
  });
  if (!result.allowed) {
    throw new ApiRequestError('RATE_LIMITED', { headers: rateLimitHeaders(result) });
  }
}

async function loadAuthorizeClient(
  c: Context<AppEnv>,
  clientId: string,
): Promise<
  { clientId: string; redirectUris: readonly string[]; status: 'active' | 'disabled' } | undefined
> {
  const rows = await c
    .get('db')
    .select({
      clientId: oauthClients.clientId,
      redirectUris: oauthClients.redirectUris,
      status: oauthClients.status,
    })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientId))
    .limit(1);
  return rows[0];
}

async function readAuthorizeParams(
  c: Context<AppEnv>,
): Promise<{ readonly params: URLSearchParams; readonly body?: string }> {
  const url = new URL(c.req.url);
  if (c.req.method === 'GET') {
    return { params: url.searchParams };
  }
  const contentType = c.req.header('content-type') ?? '';
  if (!contentType.includes('application/x-www-form-urlencoded')) {
    return { params: url.searchParams };
  }
  const bindings = nodeBindings(c);
  if (bindings === undefined) {
    return { params: url.searchParams };
  }
  const body = await readIncomingBody(bindings.incoming);
  return { params: new URLSearchParams(body), body };
}

function nodeBindings(c: Context<AppEnv>): HttpBindings | undefined {
  const env = c.env as Partial<HttpBindings> | undefined;
  if (env?.incoming !== undefined && env.outgoing !== undefined) {
    return env as HttpBindings;
  }
  return undefined;
}

function invokeProvider(
  callback: (req: IncomingMessage, res: HttpBindings['outgoing']) => unknown,
  incoming: IncomingMessage,
  outgoing: HttpBindings['outgoing'],
  finished: Promise<void>,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error): void => {
      cleanup();
      reject(error);
    };
    const cleanup = (): void => {
      outgoing.off('error', onError);
    };
    outgoing.once('error', onError);
    void finished.then(
      () => {
        cleanup();
        resolve();
      },
      (error: unknown) => {
        cleanup();
        reject(error instanceof Error ? error : new Error('provider response failed'));
      },
    );
    try {
      void Promise.resolve(callback(incoming, outgoing)).catch((error: unknown) => {
        cleanup();
        reject(error instanceof Error ? error : new Error('provider callback failed'));
      });
    } catch (error) {
      cleanup();
      reject(error instanceof Error ? error : new Error('provider callback failed'));
    }
  });
}

function dropSessionCookies(outgoing: HttpBindings['outgoing'], cookieSecure: boolean): void {
  const header = outgoing.getHeader('set-cookie');
  if (header === undefined) {
    return;
  }
  const cookies = Array.isArray(header) ? header : [String(header)];
  const sessionName = oidcCookieNames(cookieSecure).session;
  const kept = cookies.filter((cookie) => !cookie.startsWith(`${sessionName}=`));
  if (kept.length === 0) {
    outgoing.removeHeader('set-cookie');
    return;
  }
  outgoing.setHeader('set-cookie', kept);
}

function redirectErrorPage(c: Context<AppEnv>, error: string): Response {
  return c.redirect(errorPageLocation(c.get('env').publicOrigin, error), 303);
}

async function auditDenied(
  c: Context<AppEnv>,
  error: string,
  clientId: string | undefined,
): Promise<void> {
  try {
    await writeAuditLog(
      c.get('db'),
      {
        ipAddress: c.get('clientIp'),
        userAgent: c.req.header('user-agent'),
        requestId: c.get('requestId'),
      },
      {
        eventType: 'oidc.authorize_denied',
        outcome: 'denied',
        metadata: { error },
        clientId: clientId ?? null,
      },
      c.get('logger'),
    );
  } catch (caught) {
    c.get('logger').warn({ err: caught }, 'authorize denied audit failed');
  }
}

async function auditAuthorizeOutcome(
  c: Context<AppEnv>,
  outgoing: HttpBindings['outgoing'],
): Promise<void> {
  const location = outgoing.getHeader('location');
  if (typeof location !== 'string') {
    return;
  }
  try {
    const url = new URL(location, c.get('env').publicOrigin);
    const error = url.searchParams.get('error');
    if (error === null) {
      return;
    }
    await auditDenied(c, error, undefined);
  } catch {
    // Ignore unparsable Location values.
  }
}

function trimSlash(issuer: string): string {
  return issuer.endsWith('/') ? issuer.slice(0, -1) : issuer;
}
