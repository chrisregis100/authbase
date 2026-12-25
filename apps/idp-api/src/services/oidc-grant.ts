import type { Redis } from 'ioredis';

import { accountGrantIndexKey } from '../oidc/existing-grant.js';

const GRANT_KEY_PREFIX = 'oidc:Grant:';
const GRANT_INDEX_PREFIX = 'oidc:grant:';
const REFRESH_TOKEN_KEY_PREFIX = 'oidc:RefreshToken:';

interface OidcStoredPayload {
  readonly accountId?: unknown;
  readonly clientId?: unknown;
  readonly grantId?: unknown;
}

/**
 * Deletes `node-oidc-provider` Grant and RefreshToken records for one
 * `(accountId, clientId)` pair. Keys follow specification section 5.3; the
 * Redis client already applies `REDIS_KEY_PREFIX`.
 */
export async function deleteOidcGrantsForClient(options: {
  readonly redis: Redis;
  readonly accountId: string;
  readonly clientId: string;
}): Promise<void> {
  const grantIds = new Set<string>();
  await scanPrefixedKeys(options.redis, `${GRANT_KEY_PREFIX}*`, async (key, raw) => {
    const payload = parsePayload(raw);
    if (payload?.accountId !== options.accountId || payload.clientId !== options.clientId) {
      return;
    }
    const grantId = key.slice(GRANT_KEY_PREFIX.length);
    grantIds.add(grantId);
    await options.redis.del(key);
  });

  for (const grantId of grantIds) {
    await options.redis.del(`${GRANT_INDEX_PREFIX}${grantId}`);
  }

  await scanPrefixedKeys(options.redis, `${REFRESH_TOKEN_KEY_PREFIX}*`, async (key, raw) => {
    const payload = parsePayload(raw);
    if (payload?.accountId !== options.accountId || payload.clientId !== options.clientId) {
      return;
    }
    await options.redis.del(key);
    if (typeof payload.grantId === 'string' && payload.grantId.length > 0) {
      grantIds.add(payload.grantId);
    }
  });

  for (const grantId of grantIds) {
    await options.redis.del(`${GRANT_INDEX_PREFIX}${grantId}`);
  }
  await options.redis.del(accountGrantIndexKey(options.accountId, options.clientId));
}

/**
 * Deletes Grant and RefreshToken records for every account of one public
 * `client_id`. Used when an administrator deletes or disables a client.
 */
export async function deleteOidcArtifactsForClient(options: {
  readonly redis: Redis;
  readonly clientId: string;
}): Promise<void> {
  const grantIds = new Set<string>();
  await scanPrefixedKeys(options.redis, `${GRANT_KEY_PREFIX}*`, async (key, raw) => {
    const payload = parsePayload(raw);
    if (payload?.clientId !== options.clientId) {
      return;
    }
    const grantId = key.slice(GRANT_KEY_PREFIX.length);
    grantIds.add(grantId);
    await options.redis.del(key);
    if (typeof payload.accountId === 'string' && payload.accountId.length > 0) {
      await options.redis.del(accountGrantIndexKey(payload.accountId, options.clientId));
    }
  });

  await scanPrefixedKeys(options.redis, `${REFRESH_TOKEN_KEY_PREFIX}*`, async (key, raw) => {
    const payload = parsePayload(raw);
    if (payload?.clientId !== options.clientId) {
      return;
    }
    await options.redis.del(key);
    if (typeof payload.grantId === 'string' && payload.grantId.length > 0) {
      grantIds.add(payload.grantId);
    }
  });

  for (const grantId of grantIds) {
    await options.redis.del(`${GRANT_INDEX_PREFIX}${grantId}`);
  }
}

async function scanPrefixedKeys(
  redis: Redis,
  match: string,
  visit: (logicalKey: string, raw: string) => Promise<void>,
): Promise<void> {
  let cursor = '0';
  do {
    const prefix = redis.options.keyPrefix ?? '';
    const [next, keys] = await redis.scan(cursor, 'MATCH', `${prefix}${match}`, 'COUNT', 100);
    cursor = next;
    for (const reported of keys) {
      const logicalKey = stripRedisPrefix(redis, reported);
      const raw = await redis.get(logicalKey);
      if (raw === null) {
        continue;
      }
      await visit(logicalKey, raw);
    }
  } while (cursor !== '0');
}

function stripRedisPrefix(redis: Redis, key: string): string {
  const prefix = redis.options.keyPrefix ?? '';
  if (prefix.length > 0 && key.startsWith(prefix)) {
    return key.slice(prefix.length);
  }
  return key;
}

function parsePayload(raw: string): OidcStoredPayload | undefined {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) {
      return undefined;
    }
    return {
      accountId: 'accountId' in parsed ? parsed.accountId : undefined,
      clientId: 'clientId' in parsed ? parsed.clientId : undefined,
      grantId: 'grantId' in parsed ? parsed.grantId : undefined,
    };
  } catch {
    return undefined;
  }
}
