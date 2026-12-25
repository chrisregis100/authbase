import type { DatabaseConnection } from '@authbase/db';
import { Hono } from 'hono';
import type { Redis } from 'ioredis';
import type { Logger } from 'pino';

import type { IdpEnv } from './config/env.js';
import type { AppEnv } from './context.js';
import { clientIpMiddleware } from './middleware/client-ip.js';
import type { RemoteAddressReader } from './middleware/client-ip.js';
import { errorHandler, notFoundHandler } from './middleware/error-handler.js';
import { requestIdMiddleware } from './middleware/request-id.js';
import { requestLogMiddleware } from './middleware/request-log.js';
import { securityHeadersMiddleware } from './middleware/security-headers.js';
import { registerHealthRoutes } from './routes/health.js';
import { checkReadiness } from './services/readiness.js';
import type { ReadinessResult } from './services/readiness.js';

export interface CreateAppOptions {
  readonly env: IdpEnv;
  readonly logger: Logger;
  readonly database: DatabaseConnection;
  readonly redis: Redis;
  readonly startedAtMs?: number;
  readonly readRemoteAddress?: RemoteAddressReader;
  readonly checkReadiness?: () => Promise<ReadinessResult>;
}

export function createApp(options: CreateAppOptions): Hono<AppEnv> {
  const app = new Hono<AppEnv>();
  const startedAtMs = options.startedAtMs ?? Date.now();

  app.use(requestIdMiddleware());
  app.use(requestLogMiddleware(options.logger));
  app.use(clientIpMiddleware(options.env, options.readRemoteAddress));
  app.use(securityHeadersMiddleware(options.env.nodeEnv === 'production'));
  app.use(async (c, next) => {
    c.set('env', options.env);
    c.set('db', options.database.db);
    c.set('redis', options.redis);
    await next();
  });

  registerHealthRoutes(app, {
    startedAtMs,
    checkReadiness:
      options.checkReadiness ??
      (() =>
        checkReadiness({
          db: options.database.db,
          redis: options.redis,
          masterKeys: options.env.masterKeys,
          activeEncryptionKeyVersion: options.env.activeEncryptionKeyVersion,
        })),
  });

  app.notFound(notFoundHandler());
  app.onError(errorHandler());
  return app;
}
