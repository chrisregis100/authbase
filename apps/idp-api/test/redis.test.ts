import { HealthzResponseSchema, ReadyzUnavailableResponseSchema } from '@authbase/contracts';
import { createDatabase } from '@authbase/db';
import { describe, expect, it } from 'vitest';

import { createApp } from '../src/app.js';
import { createLogger } from '../src/logging/logger.js';
import { createRedis } from '../src/redis.js';
import { createLogSink, loadTestEnv } from './helpers.js';

const UNREACHABLE_REDIS_URL = 'redis://127.0.0.1:1';

describe('createRedis', () => {
  it('handles connection errors without crashing the process', async () => {
    const errors: Error[] = [];
    const redis = createRedis(UNREACHABLE_REDIS_URL, 'authbase', {
      onError: (error) => {
        errors.push(error);
      },
    });

    await expect(redis.connect()).rejects.toThrow();
    expect(errors.length).toBeGreaterThan(0);
    redis.disconnect();
  });

  it('keeps GET /healthz up and GET /readyz at 503 when Redis is unreachable', async () => {
    const env = loadTestEnv({ REDIS_URL: UNREACHABLE_REDIS_URL });
    const sink = createLogSink();
    const logger = createLogger({ level: 'info', destination: sink.stream });
    const database = createDatabase(env.databaseUrl, { applicationName: 'idp-api-test' });
    const redis = createRedis(env.redisUrl, env.redisKeyPrefix, {
      onError: (error) => {
        logger.error({ err: error }, 'redis connection failed');
      },
    });

    try {
      const app = createApp({ env, logger, database, redis });
      const live = await app.request('/healthz');
      expect(live.status).toBe(200);
      HealthzResponseSchema.parse(await live.json());

      const ready = await app.request('/readyz');
      expect(ready.status).toBe(503);
      const body: unknown = await ready.json();
      const parsed = ReadyzUnavailableResponseSchema.parse(body);
      expect(parsed.checks.redis).toBe('error');
      expect(JSON.stringify(body)).not.toContain('ECONNREFUSED');
      expect(sink.lines.join('\n')).not.toContain(UNREACHABLE_REDIS_URL);
    } finally {
      redis.disconnect();
      await database.close();
    }
  });
});
