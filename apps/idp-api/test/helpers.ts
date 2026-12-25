import { createDatabase } from '@authbase/db';
import type { DatabaseConnection } from '@authbase/db';
import type { Redis } from 'ioredis';
import { Writable } from 'node:stream';

import { createApp } from '../src/app.js';
import { loadEnv } from '../src/config/env.js';
import type { IdpEnv } from '../src/config/env.js';
import { createLogger } from '../src/logging/logger.js';
import { createRedis } from '../src/redis.js';
import type { ReadinessResult } from '../src/services/readiness.js';

export const TEST_MASTER_KEY = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
export const TEST_PEPPER = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
export const TEST_COOKIE_SECRET = 'local-dev-cookie-signing-secret-32b';

export function validEnvSource(
  overrides: Record<string, string | undefined> = {},
): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    HOST: '0.0.0.0',
    PORT: '4000',
    AUTHBASE_ISSUER: 'https://auth.authbase.local',
    AUTHBASE_PUBLIC_ORIGIN: 'https://auth.authbase.local',
    AUTHBASE_COOKIE_SECURE: 'true',
    TRUST_PROXY: 'false',
    DATABASE_URL: 'postgres://authbase:authbase_dev_password@localhost:5432/authbase',
    REDIS_URL: 'redis://localhost:6379',
    REDIS_KEY_PREFIX: 'authbase',
    MASTER_ENCRYPTION_KEY_V1: TEST_MASTER_KEY,
    ACTIVE_ENCRYPTION_KEY_VERSION: '1',
    COOKIE_SIGNING_SECRET: TEST_COOKIE_SECRET,
    CLIENT_SECRET_PEPPER: TEST_PEPPER,
    EMAIL_PROVIDER: 'console',
    EMAIL_FROM: 'AuthBase <no-reply@authbase.local>',
    LOG_LEVEL: 'info',
    ...overrides,
  };
}

export function loadTestEnv(overrides: Record<string, string | undefined> = {}): IdpEnv {
  return loadEnv(validEnvSource(overrides));
}

export function createLogSink(): { stream: Writable; lines: string[] } {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(String(chunk));
      callback();
    },
  });
  return { stream, lines };
}

const tracked: Array<{ database: DatabaseConnection; redis: Redis }> = [];

export async function closeTrackedTestResources(): Promise<void> {
  const pending = tracked.splice(0, tracked.length);
  await Promise.all(
    pending.map(async ({ database, redis }) => {
      await database.close();
      redis.disconnect();
    }),
  );
}

export function createTestApp(options: {
  env?: IdpEnv;
  remoteAddress?: string;
  readiness?: ReadinessResult;
}): ReturnType<typeof createApp> {
  const env = options.env ?? loadTestEnv();
  const sink = createLogSink();
  const logger = createLogger({
    level: 'info',
    destination: sink.stream,
  });
  const database = createDatabase(env.databaseUrl, { applicationName: 'idp-api-test' });
  const redis = createRedis(env.redisUrl, env.redisKeyPrefix);
  tracked.push({ database, redis });
  return createApp({
    env,
    logger,
    database,
    redis,
    startedAtMs: Date.now() - 1500,
    ...(options.remoteAddress !== undefined
      ? { readRemoteAddress: () => options.remoteAddress }
      : {}),
    checkReadiness: () =>
      Promise.resolve(
        options.readiness ?? {
          ok: true,
          body: { status: 'ready', checks: { postgres: 'ok', redis: 'ok', jwks: 'ok' } },
        },
      ),
  });
}
