import type { ServerType } from '@hono/node-server';
import type { DatabaseConnection } from '@authbase/db';
import type { Redis } from 'ioredis';
import type { Logger } from 'pino';

import { closeRedis } from './redis.js';
import { withTimeout } from './timeout.js';

export const SHUTDOWN_TIMEOUT_MS = 10_000;

export interface ShutdownTargets {
  readonly server: ServerType;
  readonly database: DatabaseConnection;
  readonly redis: Redis;
  readonly logger: Logger;
}

export async function shutdownGracefully(targets: ShutdownTargets): Promise<void> {
  targets.logger.info('shutting down');
  try {
    await withTimeout(closeAll(targets), SHUTDOWN_TIMEOUT_MS);
  } catch (error) {
    targets.logger.error({ err: error }, 'shutdown timed out');
    throw error;
  }
}

async function closeAll(targets: ShutdownTargets): Promise<void> {
  await closeServer(targets.server);
  await targets.database.close();
  await closeRedis(targets.redis);
}

function closeServer(server: ServerType): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => {
      if (error !== undefined) {
        reject(error);
        return;
      }
      resolve();
    });
  });
}

export function registerShutdownSignals(run: () => Promise<void>): void {
  let started = false;
  const handle = (): void => {
    if (started) {
      return;
    }
    started = true;
    void run();
  };
  process.on('SIGTERM', handle);
  process.on('SIGINT', handle);
}
