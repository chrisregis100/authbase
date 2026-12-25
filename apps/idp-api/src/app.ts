import type { DatabaseConnection } from '@authbase/db';
import { createMailerFromEnv, type Mailer } from '@authbase/email';
import { Hono } from 'hono';
import type { Redis } from 'ioredis';
import type { Logger } from 'pino';

import type { IdpEnv } from './config/env.js';
import type { AppEnv } from './context.js';
import { clientIpMiddleware } from './middleware/client-ip.js';
import type { RemoteAddressReader } from './middleware/client-ip.js';
import { csrfMiddleware } from './middleware/csrf.js';
import { errorHandler, notFoundHandler } from './middleware/error-handler.js';
import { requestIdMiddleware } from './middleware/request-id.js';
import { requestLogMiddleware } from './middleware/request-log.js';
import { securityHeadersMiddleware } from './middleware/security-headers.js';
import { sessionMiddleware } from './middleware/session.js';
import { registerOidcRoutes } from './oidc/index.js';
import { registerAccountRoutes } from './routes/account.js';
import { registerAdminRoutes } from './routes/admin.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerHealthRoutes } from './routes/health.js';
import { registerInteractionRoutes } from './routes/interactions.js';
import { prepareAuthRuntime, type AuthRuntime } from './services/password-suite.js';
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
  readonly mailer?: Mailer;
  readonly authRuntime?: AuthRuntime;
}

export function createApp(options: CreateAppOptions): Hono<AppEnv> {
  const app = new Hono<AppEnv>();
  const startedAtMs = options.startedAtMs ?? Date.now();
  const mailer =
    options.mailer ??
    createMailerFromEnv(envToProcess(options.env), {
      logger: {
        info: (fields, message) => {
          options.logger.info(fields, message);
        },
        error: (fields, message) => {
          options.logger.error(fields, message);
        },
      },
    });
  let runtimePromise: Promise<AuthRuntime> | undefined =
    options.authRuntime === undefined ? undefined : Promise.resolve(options.authRuntime);

  app.use(requestIdMiddleware());
  app.use(requestLogMiddleware(options.logger));
  app.use(clientIpMiddleware(options.env, options.readRemoteAddress));
  app.use(securityHeadersMiddleware(options.env.nodeEnv === 'production'));
  app.use(async (c, next) => {
    c.set('env', options.env);
    c.set('db', options.database.db);
    c.set('redis', options.redis);
    c.set('mailer', mailer);
    if (c.req.path.startsWith('/api/')) {
      runtimePromise ??= prepareAuthRuntime({
        memoryCostKiB: options.env.argon2MemoryCostKib,
        otherMemoryCostsKiB: options.env.argon2OtherMemoryCostsKib,
      });
      c.set('authRuntime', await runtimePromise);
    }
    c.set('currentSession', undefined);
    await next();
  });
  app.use(sessionMiddleware());
  app.use(csrfMiddleware());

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
  registerAuthRoutes(app);
  registerAccountRoutes(app);
  registerInteractionRoutes(app);
  registerAdminRoutes(app);
  registerOidcRoutes(app);

  app.notFound(notFoundHandler());
  app.onError(errorHandler());
  return app;
}

function envToProcess(env: IdpEnv): NodeJS.ProcessEnv {
  return {
    NODE_ENV: env.nodeEnv,
    EMAIL_PROVIDER: env.emailProvider,
    EMAIL_FROM: env.emailFrom,
    ...(env.resendApiKey !== undefined ? { RESEND_API_KEY: env.resendApiKey } : {}),
    ...(env.smtp !== undefined
      ? {
          SMTP_HOST: env.smtp.host,
          SMTP_PORT: String(env.smtp.port),
          ...(env.smtp.user !== undefined ? { SMTP_USER: env.smtp.user } : {}),
          ...(env.smtp.pass !== undefined ? { SMTP_PASS: env.smtp.pass } : {}),
        }
      : {}),
  };
}
