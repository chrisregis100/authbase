import type { ReadyzUnavailableResponse, ReadyzResponse } from '@authbase/contracts';
import type { Database } from '@authbase/db';
import type { Redis } from 'ioredis';
import { sql } from 'drizzle-orm';

import { withTimeout } from '../timeout.js';
import { probeActiveJwks } from './jwks-probe.js';

export const READINESS_TIMEOUT_MS = 2_000;

export interface ReadinessDependencies {
  readonly db: Database;
  readonly redis: Redis;
  readonly masterKeys: ReadonlyMap<number, Uint8Array>;
  readonly activeEncryptionKeyVersion: number;
}

export type ReadinessResult =
  | { readonly ok: true; readonly body: ReadyzResponse }
  | { readonly ok: false; readonly body: ReadyzUnavailableResponse };

export async function checkReadiness(deps: ReadinessDependencies): Promise<ReadinessResult> {
  const [postgres, redis, jwks] = await Promise.all([
    probe('postgres', () => pingPostgres(deps.db)),
    probe('redis', () => pingRedis(deps.redis)),
    probe('jwks', () => pingJwks(deps)),
  ]);

  if (postgres && redis && jwks) {
    return {
      ok: true,
      body: { status: 'ready', checks: { postgres: 'ok', redis: 'ok', jwks: 'ok' } },
    };
  }

  return {
    ok: false,
    body: {
      status: 'not_ready',
      checks: {
        postgres: postgres ? 'ok' : 'error',
        redis: redis ? 'ok' : 'error',
        jwks: jwks ? 'ok' : 'error',
      },
    },
  };
}

async function probe(_name: string, check: () => Promise<boolean>): Promise<boolean> {
  try {
    return await withTimeout(check(), READINESS_TIMEOUT_MS);
  } catch {
    return false;
  }
}

async function pingPostgres(db: Database): Promise<boolean> {
  await db.execute(sql`select 1`);
  return true;
}

async function pingRedis(redis: Redis): Promise<boolean> {
  if (redis.status === 'wait') {
    await redis.connect();
  }
  await redis.ping();
  return true;
}

async function pingJwks(deps: ReadinessDependencies): Promise<boolean> {
  return probeActiveJwks({
    db: deps.db,
    masterKeys: deps.masterKeys,
    activeEncryptionKeyVersion: deps.activeEncryptionKeyVersion,
  });
}
