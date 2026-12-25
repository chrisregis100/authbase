import { serve } from '@hono/node-server';
import { createDatabase } from '@authbase/db';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

import { createApp } from './app.js';
import { exitOnInvalidEnv, loadEnv } from './config/env.js';
import { createLogger } from './logging/logger.js';
import { createRedis } from './redis.js';
import { registerShutdownSignals, shutdownGracefully } from './shutdown.js';

function main(): void {
  let env;
  try {
    env = loadEnv();
  } catch (error) {
    exitOnInvalidEnv(error);
  }

  const logger = createLogger({ level: env.logLevel });
  const database = createDatabase(env.databaseUrl, {
    applicationName: 'idp-api',
    onIdleConnectionError: (error) => {
      logger.error({ err: error }, 'idle database connection failed');
    },
  });
  const redis = createRedis(env.redisUrl, env.redisKeyPrefix, {
    onError: (error) => {
      logger.error({ err: error }, 'redis connection failed');
    },
  });
  const app = createApp({ env, logger, database, redis });

  const server = serve(
    {
      fetch: app.fetch,
      hostname: '0.0.0.0',
      port: env.port,
    },
    (info) => {
      logger.info({ host: '0.0.0.0', port: info.port }, 'listening');
    },
  );

  registerShutdownSignals(async () => {
    try {
      await shutdownGracefully({ server, database, redis, logger });
      process.exit(0);
    } catch {
      process.exit(1);
    }
  });
}

function isDirectRun(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) {
    return false;
  }
  return import.meta.url === pathToFileURL(path.resolve(entry)).href;
}

if (isDirectRun()) {
  main();
}
