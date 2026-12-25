import { Redis } from 'ioredis';

export interface CreateRedisOptions {
  readonly onError?: (error: Error) => void;
}

export function createRedis(
  url: string,
  keyPrefix: string,
  options: CreateRedisOptions = {},
): Redis {
  const prefix = keyPrefix.endsWith(':') ? keyPrefix : `${keyPrefix}:`;
  const redis = new Redis(url, {
    keyPrefix: prefix,
    lazyConnect: true,
    maxRetriesPerRequest: 1,
    enableReadyCheck: true,
  });
  // ioredis emits `error` on connect/socket failures. An unhandled `error`
  // event is an uncaught exception in Node and would stop the process.
  redis.on('error', (error: Error) => {
    options.onError?.(error);
  });
  return redis;
}

export async function closeRedis(redis: Redis): Promise<void> {
  if (redis.status === 'end' || redis.status === 'wait') {
    redis.disconnect();
    return;
  }
  try {
    await redis.quit();
  } catch {
    redis.disconnect();
  }
}
