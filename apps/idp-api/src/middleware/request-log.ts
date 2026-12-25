import type { MiddlewareHandler } from 'hono';
import type { Logger } from 'pino';

import type { AppEnv } from '../context.js';

export function requestLogMiddleware(root: Logger): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const started = Date.now();
    const logger = root.child({ requestId: c.get('requestId') });
    c.set('logger', logger);
    await next();
    logger.info(
      {
        method: c.req.method,
        path: c.req.path,
        statusCode: c.res.status,
        durationMs: Date.now() - started,
        clientIp: c.get('clientIp'),
      },
      'request',
    );
  };
}
