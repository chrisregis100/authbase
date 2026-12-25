import { generateSigningKey, parsePrivateSigningJwk } from '@authbase/crypto';
import { describe, expect, it } from 'vitest';

import { buildProviderConfiguration } from '../src/oidc/configuration.js';
import type { LoadedSigningKey } from '../src/oidc/jwks.js';
import { createLogger } from '../src/logging/logger.js';
import { loadTestEnv } from './helpers.js';

describe('OIDC signing keystore', () => {
  it('gives the provider private material only for active keys', async () => {
    const active = await generateSigningKey('RS256', { rsaModulusLength: 2048 });
    const next = await generateSigningKey('RS256', { rsaModulusLength: 2048 });
    const verifyOnly = await generateSigningKey('ES256');
    const keys: LoadedSigningKey[] = [
      loaded(active, 'active'),
      loaded(next, 'next'),
      loaded(verifyOnly, 'verify_only'),
    ];
    const configuration = buildProviderConfiguration({
      env: loadTestEnv(),
      db: {} as never,
      redis: {} as never,
      keys,
      logger: createLogger({ level: 'error' }),
    });
    const jwks = configuration.jwks?.keys ?? [];
    expect(jwks).toHaveLength(1);
    expect(jwks[0]?.kid).toBe(active.kid);
    expect(jwks[0] !== undefined && 'd' in jwks[0] && typeof jwks[0].d === 'string').toBe(true);
    expect(jwks.map((key) => key.kid)).not.toContain(next.kid);
    expect(jwks.map((key) => key.kid)).not.toContain(verifyOnly.kid);
  });
});

function loaded(
  generated: Awaited<ReturnType<typeof generateSigningKey>>,
  status: LoadedSigningKey['status'],
): LoadedSigningKey {
  return {
    kid: generated.kid,
    status,
    privateJwk: parsePrivateSigningJwk(generated.serializedPrivateJwk),
    publicJwk: generated.publicJwk,
  };
}
