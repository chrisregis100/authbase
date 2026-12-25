import { describe, expect, it } from 'vitest';

import {
  EnvValidationError,
  exitOnInvalidEnv,
  formatEnvFailure,
  loadEnv,
} from '../src/config/env.js';
import { loadTestEnv, validEnvSource } from './helpers.js';

describe('loadEnv', () => {
  it('loads a complete development configuration', () => {
    const env = loadTestEnv();
    expect(env.port).toBe(4000);
    expect(env.trustProxy).toBe(false);
    expect(env.emailProvider).toBe('console');
  });

  it('fails fast when TRUST_PROXY=true and TRUSTED_PROXY_PEERS is empty', () => {
    expect(() =>
      loadEnv(
        validEnvSource({
          TRUST_PROXY: 'true',
          TRUSTED_PROXY_PEERS: '',
        }),
      ),
    ).toThrow(EnvValidationError);

    try {
      loadEnv(validEnvSource({ TRUST_PROXY: 'true', TRUSTED_PROXY_PEERS: '   ' }));
    } catch (error) {
      expect(error).toBeInstanceOf(EnvValidationError);
      expect((error as EnvValidationError).keys).toContain('TRUSTED_PROXY_PEERS');
    }
  });

  it('fails fast when TRUST_PROXY=true and TRUSTED_PROXY_PEERS is missing', () => {
    try {
      loadEnv(validEnvSource({ TRUST_PROXY: 'true' }));
      throw new Error('expected failure');
    } catch (error) {
      expect(error).toBeInstanceOf(EnvValidationError);
      expect((error as EnvValidationError).keys).toContain('TRUSTED_PROXY_PEERS');
    }
  });

  it('fails fast when TRUSTED_PROXY_PEERS contains an invalid token', () => {
    try {
      loadEnv(
        validEnvSource({
          TRUST_PROXY: 'true',
          TRUSTED_PROXY_PEERS: 'caddy.local',
        }),
      );
      throw new Error('expected failure');
    } catch (error) {
      expect(error).toBeInstanceOf(EnvValidationError);
      expect((error as EnvValidationError).keys).toContain('TRUSTED_PROXY_PEERS');
    }
  });

  it('accepts IPv4, IPv6 and CIDR peers', () => {
    const env = loadEnv(
      validEnvSource({
        TRUST_PROXY: 'true',
        TRUSTED_PROXY_PEERS: '172.18.0.4, 2001:db8::1, 10.0.0.0/8, ::ffff:192.0.2.10',
      }),
    );
    expect(env.trustedProxyPeers.has('172.18.0.4')).toBe(true);
    expect(env.trustedProxyPeers.has('::ffff:172.18.0.4')).toBe(true);
    expect(env.trustedProxyPeers.has('10.1.2.3')).toBe(true);
    expect(env.trustedProxyPeers.has('2001:db8::1')).toBe(true);
    expect(env.trustedProxyPeers.has('192.0.2.10')).toBe(true);
  });

  it('never prints secret values when reporting a failure', () => {
    const secret = 'super-secret-database-password';
    try {
      loadEnv(validEnvSource({ DATABASE_URL: `not-a-url-${secret}` }));
      throw new Error('expected failure');
    } catch (error) {
      expect(error).toBeInstanceOf(EnvValidationError);
      const message = formatEnvFailure(error as EnvValidationError);
      expect(message).toContain('DATABASE_URL');
      expect(message).not.toContain(secret);
    }
  });

  it('exits with status 1 and lists keys only', () => {
    const writes: string[] = [];
    const error = new EnvValidationError(['TRUSTED_PROXY_PEERS', 'PORT']);
    expect(() =>
      exitOnInvalidEnv(
        error,
        (chunk) => {
          writes.push(chunk);
        },
        (code: number) => {
          throw new Error(`exit:${code}`);
        },
      ),
    ).toThrow('exit:1');
    expect(writes.join('')).toBe('Invalid environment: TRUSTED_PROXY_PEERS, PORT\n');
  });
});
