import { createHash, randomBytes } from 'node:crypto';

import type { Redis } from 'ioredis';

import { ApiRequestError } from '../http/api-error.js';

const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local resetAt = now + window
  if oldest[2] ~= nil then
    resetAt = tonumber(oldest[2]) + window
  end
  return {0, count, resetAt, limit}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
return {1, count + 1, now + window, limit}
`;

export interface RateLimitBucket {
  readonly key: string;
  readonly limit: number;
  readonly windowMs: number;
}

export interface RateLimitResult {
  readonly allowed: boolean;
  readonly limit: number;
  readonly remaining: number;
  readonly resetAtMs: number;
}

export function hashRateLimitIdentifier(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export async function consumeRateLimit(
  redis: Redis,
  bucket: RateLimitBucket,
  nowMs: number = Date.now(),
): Promise<RateLimitResult> {
  const member = `${nowMs}:${randomBytes(8).toString('hex')}`;
  let raw: unknown;
  try {
    raw = await redis.eval(
      SLIDING_WINDOW_LUA,
      1,
      bucket.key,
      String(nowMs),
      String(bucket.windowMs),
      String(bucket.limit),
      member,
    );
  } catch {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }
  if (!Array.isArray(raw) || raw.length < 4) {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }
  const allowed = Number(raw[0]) === 1;
  const count = Number(raw[1]);
  const resetAtMs = Number(raw[2]);
  const limit = Number(raw[3]);
  return {
    allowed,
    limit,
    remaining: Math.max(0, limit - count),
    resetAtMs,
  };
}

export async function enforceRateLimits(
  redis: Redis,
  buckets: readonly RateLimitBucket[],
): Promise<RateLimitResult> {
  let tightest: RateLimitResult | undefined;
  for (const bucket of buckets) {
    const result = await consumeRateLimit(redis, bucket);
    if (!result.allowed) {
      throw rateLimitedError(result);
    }
    if (tightest === undefined || result.remaining < tightest.remaining) {
      tightest = result;
    }
  }
  if (tightest === undefined) {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }
  return tightest;
}

export function rateLimitHeaders(result: RateLimitResult): Record<string, string> {
  const retryAfterSec = Math.max(1, Math.ceil((result.resetAtMs - Date.now()) / 1000));
  return {
    'Retry-After': String(retryAfterSec),
    'X-RateLimit-Limit': String(result.limit),
    'X-RateLimit-Remaining': String(result.remaining),
    'X-RateLimit-Reset': String(Math.ceil(result.resetAtMs / 1000)),
  };
}

function rateLimitedError(result: RateLimitResult): ApiRequestError {
  return new ApiRequestError('RATE_LIMITED', { headers: rateLimitHeaders(result) });
}

export const RATE_LIMITS = {
  loginIpEmail: { limit: 10, windowMs: 15 * 60 * 1000 },
  loginIp: { limit: 30, windowMs: 15 * 60 * 1000 },
  registerIp: { limit: 5, windowMs: 60 * 60 * 1000 },
  resendEmail: { limit: 3, windowMs: 15 * 60 * 1000 },
  forgotEmail: { limit: 3, windowMs: 15 * 60 * 1000 },
  forgotIp: { limit: 10, windowMs: 15 * 60 * 1000 },
  accountWrite: { limit: 30, windowMs: 60 * 1000 },
  adminUser: { limit: 120, windowMs: 60 * 1000 },
} as const;
