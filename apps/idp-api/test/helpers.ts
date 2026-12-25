import { createDatabase, runMigrations } from '@authbase/db';
import type { DatabaseConnection } from '@authbase/db';
import type { Mailer } from '@authbase/email';
import type { Redis } from 'ioredis';
import { Writable } from 'node:stream';

import { createApp } from '../src/app.js';
import { loadEnv } from '../src/config/env.js';
import type { IdpEnv } from '../src/config/env.js';
import { createLogger } from '../src/logging/logger.js';
import { createRedis } from '../src/redis.js';
import { prepareAuthRuntime, type AuthRuntime } from '../src/services/password-suite.js';
import type { ReadinessResult } from '../src/services/readiness.js';

export const TEST_MASTER_KEY = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
export const TEST_PEPPER = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
export const TEST_COOKIE_SECRET = 'local-dev-cookie-signing-secret-32b';
export const TEST_ORIGIN = 'https://auth.authbase.local';
export const TEST_PASSWORD = 'violet-orbit-lantern-92';

export function validEnvSource(
  overrides: Record<string, string | undefined> = {},
): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    HOST: '0.0.0.0',
    PORT: '4000',
    AUTHBASE_ISSUER: 'https://auth.authbase.local',
    AUTHBASE_PUBLIC_ORIGIN: TEST_ORIGIN,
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
    ARGON2_MEMORY_COST_KIB: '19456',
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
const trackedAuth: Array<{ database: DatabaseConnection; redis: Redis }> = [];

async function closeConnections(
  pending: Array<{ database: DatabaseConnection; redis: Redis }>,
): Promise<void> {
  await Promise.all(
    pending.map(async ({ database, redis }) => {
      await database.close();
      redis.disconnect();
    }),
  );
}

export async function closeTrackedTestResources(): Promise<void> {
  await closeConnections(tracked.splice(0, tracked.length));
}

export async function closeTrackedAuthHarnesses(): Promise<void> {
  await closeConnections(trackedAuth.splice(0, trackedAuth.length));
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

export interface RecordedEmail {
  readonly kind:
    'verification' | 'existing' | 'locked' | 'reset' | 'reset-confirm' | 'password-changed';
  readonly to: string;
  readonly verifyUrl?: string;
  readonly resetUrl?: string;
}

export interface RecordingMailer extends Mailer {
  readonly sent: RecordedEmail[];
  delayLockedMs: number;
}

export function createRecordingMailer(): RecordingMailer {
  const sent: RecordedEmail[] = [];
  const mailer: RecordingMailer = {
    sent,
    delayLockedMs: 0,
    provider: 'console',
    sendEmailVerification(input) {
      sent.push({ kind: 'verification', to: input.to, verifyUrl: input.verifyUrl });
      return Promise.resolve({ provider: 'console', messageId: 'test-verification' });
    },
    sendExistingAccountNotice(input) {
      sent.push({ kind: 'existing', to: input.to });
      return Promise.resolve({ provider: 'console', messageId: 'test-existing' });
    },
    sendPasswordReset(input) {
      sent.push({ kind: 'reset', to: input.to, resetUrl: input.resetUrl });
      return Promise.resolve({ provider: 'console', messageId: 'test-reset' });
    },
    sendPasswordResetConfirmation(input) {
      sent.push({ kind: 'reset-confirm', to: input.to });
      return Promise.resolve({ provider: 'console', messageId: 'test-reset-confirm' });
    },
    sendPasswordChangedAlert(input) {
      sent.push({ kind: 'password-changed', to: input.to, resetUrl: input.resetUrl });
      return Promise.resolve({ provider: 'console', messageId: 'test-password-changed' });
    },
    sendAccountLockedAlert(input) {
      const record = (): { provider: 'console'; messageId: string } => {
        sent.push({ kind: 'locked', to: input.to });
        return { provider: 'console', messageId: 'test-locked' };
      };
      if (mailer.delayLockedMs <= 0) {
        return Promise.resolve(record());
      }
      return new Promise((resolve) => {
        setTimeout(() => {
          resolve(record());
        }, mailer.delayLockedMs);
      });
    },
    sendAccountLockedAlertOutOfBand(input) {
      void mailer.sendAccountLockedAlert(input);
    },
  };
  return mailer;
}

export interface AuthHarness {
  readonly app: ReturnType<typeof createApp>;
  readonly env: IdpEnv;
  readonly database: DatabaseConnection;
  readonly redis: Redis;
  readonly mailer: RecordingMailer;
  readonly logs: string[];
  readonly runtime: AuthRuntime;
}

let migrationsApplied = false;

export async function probeAuthInfra(): Promise<boolean> {
  const env = loadTestEnv();
  const database = createDatabase(env.databaseUrl, { applicationName: 'idp-api-probe' });
  const redis = createRedis(env.redisUrl, 'authbase-probe');
  try {
    await database.pool.query('select 1');
    await redis.connect();
    await redis.ping();
    return true;
  } catch {
    return false;
  } finally {
    await database.close();
    redis.disconnect();
  }
}

export async function createAuthHarness(
  overrides: Record<string, string | undefined> = {},
  options: { remoteAddress?: string } = {},
): Promise<AuthHarness> {
  const prefix = `authbase-test-${Math.random().toString(16).slice(2, 10)}`;
  const env = loadTestEnv({ REDIS_KEY_PREFIX: prefix, ...overrides });
  if (!migrationsApplied) {
    await runMigrations(env.databaseUrl);
    migrationsApplied = true;
  }
  const sink = createLogSink();
  const logger = createLogger({ level: 'info', destination: sink.stream });
  const database = createDatabase(env.databaseUrl, { applicationName: 'idp-api-auth-test' });
  const redis = createRedis(env.redisUrl, env.redisKeyPrefix);
  trackedAuth.push({ database, redis });
  await redis.connect();
  const mailer = createRecordingMailer();
  const runtime = await prepareAuthRuntime({
    memoryCostKiB: env.argon2MemoryCostKib,
    otherMemoryCostsKiB: env.argon2OtherMemoryCostsKib,
  });
  const app = createApp({
    env,
    logger,
    database,
    redis,
    mailer,
    authRuntime: runtime,
    startedAtMs: Date.now() - 1500,
    ...(options.remoteAddress !== undefined
      ? { readRemoteAddress: () => options.remoteAddress }
      : { readRemoteAddress: () => '203.0.113.10' }),
    checkReadiness: () =>
      Promise.resolve({
        ok: true,
        body: { status: 'ready', checks: { postgres: 'ok', redis: 'ok', jwks: 'ok' } },
      }),
  });
  return { app, env, database, redis, mailer, logs: sink.lines, runtime };
}

export async function resetAuthRedis(redis: Redis, keyPrefix: string): Promise<void> {
  const prefix = keyPrefix.endsWith(':') ? keyPrefix : `${keyPrefix}:`;
  const keys = await redis.keys('*');
  const owned = keys.filter((key) => key.startsWith(prefix)).map((key) => key.slice(prefix.length));
  if (owned.length > 0) {
    await redis.del(...owned);
  }
}

export async function resetAuthTables(database: DatabaseConnection): Promise<void> {
  await database.pool.query(`
    TRUNCATE TABLE
      refresh_tokens,
      authorization_codes,
      consents,
      sessions,
      verification_tokens,
      audit_logs,
      oauth_clients,
      users
    RESTART IDENTITY CASCADE
  `);
}

export function readSetCookies(response: Response): string[] {
  return response.headers.getSetCookie();
}

export function cookieValue(response: Response, name: string): string | undefined {
  for (const header of readSetCookies(response)) {
    const [pair] = header.split(';');
    if (pair === undefined) {
      continue;
    }
    const separator = pair.indexOf('=');
    if (separator === -1) {
      continue;
    }
    if (pair.slice(0, separator) === name) {
      return pair.slice(separator + 1);
    }
  }
  return undefined;
}

export function cookieHeader(response: Response, previous = ''): string {
  const jar = new Map<string, string>();
  for (const part of previous.split(';')) {
    const trimmed = part.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const separator = trimmed.indexOf('=');
    if (separator === -1) {
      continue;
    }
    jar.set(trimmed.slice(0, separator), trimmed.slice(separator + 1));
  }
  for (const header of readSetCookies(response)) {
    const [pair] = header.split(';');
    if (pair === undefined) {
      continue;
    }
    const separator = pair.indexOf('=');
    if (separator === -1) {
      continue;
    }
    const name = pair.slice(0, separator);
    const value = pair.slice(separator + 1);
    if (value.length === 0 || /(?:^|;)\s*max-age=0(?:;|$)/i.test(header)) {
      jar.delete(name);
      continue;
    }
    jar.set(name, value);
  }
  return [...jar.entries()].map(([name, value]) => `${name}=${value}`).join('; ');
}

export async function waitFor(predicate: () => boolean, timeoutMs = 1000): Promise<void> {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) {
      throw new Error('timed out waiting for condition');
    }
    await new Promise((resolve) => {
      setTimeout(resolve, 10);
    });
  }
}
