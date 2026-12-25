import { Redis } from 'ioredis';

export default async function globalSetup(): Promise<void> {
  const redisUrl = process.env.REDIS_URL ?? 'redis://127.0.0.1:6379';
  const prefix = process.env.REDIS_KEY_PREFIX ?? 'authbase';
  const redis = new Redis(redisUrl);
  try {
    const keys = await redis.keys(`${prefix}:rl:*`);
    if (keys.length > 0) {
      await redis.del(...keys);
    }
  } finally {
    redis.disconnect();
  }
}
