import type { MiddlewareHandler } from 'hono';

import type { AppEnv } from '../context.js';
import { readSessionToken } from '../http/cookies.js';
import { loadSessionByToken } from '../services/session.js';

export function sessionMiddleware(): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    if (!c.req.path.startsWith('/api/')) {
      await next();
      return;
    }
    if (c.get('currentSession') !== undefined) {
      await next();
      return;
    }
    const token = readSessionToken(c);
    if (token === undefined) {
      c.set('currentSession', undefined);
      await next();
      return;
    }
    const loaded = await loadSessionByToken({
      db: c.get('db'),
      redis: c.get('redis'),
      token,
    });
    c.set('currentSession', loaded);
    await next();
  };
}
