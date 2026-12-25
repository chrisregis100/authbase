import { createRemoteJWKSet } from 'jose';
import type { RemoteJWKSet } from 'jose';

import type { ResolvedAuthBaseConfig } from './config.js';

export function createJwks(jwksUri: string, config: ResolvedAuthBaseConfig): RemoteJWKSet {
  return createRemoteJWKSet(new URL(jwksUri), {
    cacheMaxAge: config.jwksCacheTtlMs,
    cooldownDuration: config.jwksCooldownMs,
  });
}
