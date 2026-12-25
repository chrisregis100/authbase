import { describe, expect, it } from 'vitest';

import {
  cookiePrefixForClient,
  EnvValidationError,
  exitOnInvalidEnv,
  loadEnv,
} from '../src/config/env.js';

function validEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'development',
    HOST: '0.0.0.0',
    PORT: '3001',
    APP_NAME: 'Demo App 1 (Tiers)',
    APP_THEME_COLOR: 'blue',
    AUTHBASE_ISSUER: 'https://auth.authbase.local',
    AUTHBASE_CLIENT_ID: 'demo-app-1',
    AUTHBASE_CLIENT_SECRET: 'ab_sec_local_dev_demo_app_1_client_secret_devlocal',
    AUTHBASE_REDIRECT_URI: 'http://localhost:3001/api/auth/callback',
    AUTHBASE_POST_LOGOUT_REDIRECT_URI: 'http://localhost:3001',
    DEMO_SESSION_SECRET: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
    ...overrides,
  };
}

describe('loadEnv', () => {
  it('loads a complete development configuration', () => {
    const env = loadEnv(validEnv());
    expect(env.port).toBe(3001);
    expect(env.clientId).toBe('demo-app-1');
    expect(env.cookiePrefix).toBe('demo_app_1_rp_');
  });

  it('accepts http://127.0.0.1 redirect URIs outside production', () => {
    const env = loadEnv(
      validEnv({
        AUTHBASE_REDIRECT_URI: 'http://127.0.0.1:3001/api/auth/callback',
        AUTHBASE_POST_LOGOUT_REDIRECT_URI: 'http://127.0.0.1:3001',
      }),
    );
    expect(env.redirectUri).toBe('http://127.0.0.1:3001/api/auth/callback');
  });

  it('refuses a private-scheme redirect URI', () => {
    expect(() =>
      loadEnv(validEnv({ AUTHBASE_REDIRECT_URI: 'com.authbase.demo://callback' })),
    ).toThrow(EnvValidationError);
  });

  it('refuses loopback http redirect URIs in production', () => {
    try {
      loadEnv(
        validEnv({
          NODE_ENV: 'production',
          AUTHBASE_ISSUER: 'https://auth.authbase.dev',
        }),
      );
      throw new Error('expected failure');
    } catch (error) {
      expect(error).toBeInstanceOf(EnvValidationError);
      expect((error as EnvValidationError).keys).toEqual(
        expect.arrayContaining(['AUTHBASE_REDIRECT_URI', 'AUTHBASE_POST_LOGOUT_REDIRECT_URI']),
      );
    }
  });

  it('lists missing keys without quoting secret values', () => {
    const secret = 'super-secret-value-that-must-not-leak';
    try {
      loadEnv(
        validEnv({
          AUTHBASE_CLIENT_SECRET: secret,
          DEMO_SESSION_SECRET: 'short',
        }),
      );
      throw new Error('expected failure');
    } catch (error) {
      expect(error).toBeInstanceOf(EnvValidationError);
      expect((error as EnvValidationError).keys).toContain('DEMO_SESSION_SECRET');
      expect(String(error)).not.toContain(secret);
      expect(String(error)).not.toContain('short');
    }
  });

  it('writes only key names on fail-fast exit', () => {
    const chunks: string[] = [];
    try {
      loadEnv(validEnv({ AUTHBASE_CLIENT_ID: '' }));
    } catch (error) {
      try {
        exitOnInvalidEnv(
          error,
          (chunk) => {
            chunks.push(chunk);
          },
          (code) => {
            throw new Error(`exit ${String(code)}`);
          },
        );
      } catch (exitError) {
        expect(String(exitError)).toBe('Error: exit 1');
      }
    }
    expect(chunks.join('')).toBe('Invalid environment: AUTHBASE_CLIENT_ID\n');
  });
});

describe('cookiePrefixForClient', () => {
  it('isolates localhost cookies that ignore ports', () => {
    expect(cookiePrefixForClient('demo-app-1')).not.toBe(cookiePrefixForClient('demo-app-2'));
  });
});
