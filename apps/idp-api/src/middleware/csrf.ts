import { CSRF_HEADER_NAME } from '@authbase/contracts';
import type { MiddlewareHandler } from 'hono';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from '../http/api-error.js';
import { CSRF_TTL_SEC, readCsrfCookie, readSessionToken } from '../http/cookies.js';
import { csrfTokensMatch, originAllowed, parseCsrfToken, readCsrfToken } from '../services/csrf.js';
import { loadSessionByToken } from '../services/session.js';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function csrfMiddleware(): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    if (!c.req.path.startsWith('/api/v1/') || !MUTATING_METHODS.has(c.req.method)) {
      await next();
      return;
    }

    const env = c.get('env');
    if (!originAllowed(env.publicOrigin, c.req.header('origin'), c.req.header('referer'))) {
      throw new ApiRequestError('CSRF_INVALID');
    }

    const cookieToken = readCsrfCookie(c);
    const headerToken = c.req.header(CSRF_HEADER_NAME) ?? c.req.header('x-csrf-token');
    if (cookieToken === undefined || headerToken === undefined || headerToken.length === 0) {
      throw new ApiRequestError('CSRF_INVALID');
    }
    if (!csrfTokensMatch(cookieToken, headerToken)) {
      throw new ApiRequestError('CSRF_INVALID');
    }

    const parsed = parseCsrfToken(cookieToken, env.cookieSigningSecrets);
    if (parsed === undefined) {
      throw new ApiRequestError('CSRF_INVALID');
    }
    const ageMs = Date.now() - parsed.issuedAt;
    if (ageMs < 0 || ageMs > CSRF_TTL_SEC * 1000) {
      throw new ApiRequestError('CSRF_INVALID');
    }

    const sessionToken = readSessionToken(c);
    let sessionId: string | undefined;
    if (sessionToken !== undefined) {
      const loaded = await loadSessionByToken({
        db: c.get('db'),
        redis: c.get('redis'),
        token: sessionToken,
      });
      sessionId = loaded?.session.id;
      c.set('currentSession', loaded);
    }

    const boundSessionId = parsed.sessionId.length === 0 ? undefined : parsed.sessionId;
    if (boundSessionId !== sessionId) {
      throw new ApiRequestError('CSRF_INVALID');
    }

    try {
      const stored = await readCsrfToken(c.get('redis'), parsed.tokenId);
      if (stored !== undefined && (stored.sessionId ?? undefined) !== sessionId) {
        throw new ApiRequestError('CSRF_INVALID');
      }
    } catch (error) {
      if (error instanceof ApiRequestError) {
        throw error;
      }
      // HMAC verification already succeeded; Redis is a secondary record.
    }

    await next();
  };
}
