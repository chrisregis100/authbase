import { describe, expect, it } from 'vitest';

import { EnvValidationError, loadEnv } from '../src/server/env.js';

const base = {
  AUTHBASE_PUBLIC_ORIGIN: 'https://auth.authbase.local',
  AUTHBASE_COOKIE_SECURE: 'true',
  TRUST_PROXY: 'true',
  TRUSTED_PROXY_PEERS: '10.0.0.8',
};

describe('loadEnv', () => {
  it('fails closed when TRUST_PROXY is true without TRUSTED_PROXY_PEERS', () => {
    expect(() =>
      loadEnv({
        ...base,
        NODE_ENV: 'development',
        TRUSTED_PROXY_PEERS: '',
      }),
    ).toThrow(EnvValidationError);
  });

  it('loads a valid development configuration', () => {
    const env = loadEnv({
      ...base,
      NODE_ENV: 'development',
      PORT: '3000',
    });
    expect(env.port).toBe(3000);
    expect(env.host).toBe('0.0.0.0');
    expect(env.trustProxy).toBe(true);
  });
});
