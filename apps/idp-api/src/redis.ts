import { Redis } from 'ioredis';

export function createRedis(url: string, keyPrefix: string): Redis {
  const prefix = keyPrefix.endsWith(':') ? keyPrefix : `${keyPrefix}:`;
  return new Redis(url, {
    keyPrefix: prefix,
    lazyConnect: true,
    maxRetriesPerRequest: 1,
    enableReadyCheck: true,
  });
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
