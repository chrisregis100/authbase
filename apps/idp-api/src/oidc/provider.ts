import type { Database } from '@authbase/db';
import type { Redis } from 'ioredis';
import Provider from 'oidc-provider';
import type { Logger } from 'pino';

import type { IdpEnv } from '../config/env.js';
import {
  bindClientIncludeSid,
  bindClientSecretComparer,
  bindSessionSid,
  buildProviderConfiguration,
} from './configuration.js';
import { hasActiveSigningKey, loadPublishedSigningKeys, type LoadedSigningKey } from './jwks.js';

export interface ProviderRuntime {
  readonly provider: Provider;
  readonly keys: readonly LoadedSigningKey[];
}

interface CachedRuntime {
  readonly fingerprint: string;
  readonly runtime: ProviderRuntime;
}

const cache = new WeakMap<Database, CachedRuntime>();

export async function getProviderRuntime(input: {
  readonly env: IdpEnv;
  readonly db: Database;
  readonly redis: Redis;
  readonly logger: Logger;
}): Promise<ProviderRuntime | undefined> {
  const keys = await loadPublishedSigningKeys({
    db: input.db,
    masterKeys: input.env.masterKeys,
    activeEncryptionKeyVersion: input.env.activeEncryptionKeyVersion,
    logger: input.logger,
  });
  if (!hasActiveSigningKey(keys)) {
    return undefined;
  }
  const fingerprint = keys.map((key) => `${key.status}:${key.kid}`).join('|');
  const cached = cache.get(input.db);
  if (cached !== undefined && cached.fingerprint === fingerprint) {
    return cached.runtime;
  }

  const provider = new Provider(
    trimSlash(input.env.issuer),
    buildProviderConfiguration({
      env: input.env,
      db: input.db,
      redis: input.redis,
      keys,
      logger: input.logger,
    }),
  );
  provider.proxy = true;
  bindClientSecretComparer(provider, {
    db: input.db,
    pepper: input.env.clientSecretPepper,
  });
  bindClientIncludeSid(provider);
  bindSessionSid(provider);

  const runtime = { provider, keys };
  cache.set(input.db, { fingerprint, runtime });
  return runtime;
}

function trimSlash(issuer: string): string {
  return issuer.endsWith('/') ? issuer.slice(0, -1) : issuer;
}
