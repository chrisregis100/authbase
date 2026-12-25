import { z } from 'zod';

import {
  DEFAULT_CLOCK_TOLERANCE_SEC,
  DEFAULT_JWKS_CACHE_TTL_MS,
  DEFAULT_JWKS_COOLDOWN_MS,
  DEFAULT_SCOPES,
  MAX_CLOCK_TOLERANCE_SEC,
  REQUIRED_SCOPE,
} from './constants.js';
import { AuthBaseError } from './errors.js';
import type { AuthBaseConfig } from './types.js';
import { assertRedirectUri, parseIssuer } from './uri.js';

const ConfigSchema = z.object({
  issuer: z.string().min(1),
  clientId: z.string().min(1),
  clientSecret: z.string().min(1).optional(),
  redirectUri: z.string().min(1),
  postLogoutRedirectUri: z.string().min(1).optional(),
  scopes: z.array(z.string().min(1)).min(1).optional(),
  jwksCacheTtlMs: z.number().int().positive().optional(),
  jwksCooldownMs: z.number().int().nonnegative().optional(),
  clockToleranceSec: z.number().int().nonnegative().max(MAX_CLOCK_TOLERANCE_SEC).optional(),
  allowInsecureLoopback: z.boolean().optional(),
  tokenEndpointAuthMethod: z.enum(['client_secret_basic', 'client_secret_post']).optional(),
});

export interface ResolvedAuthBaseConfig {
  issuer: string;
  issuerUrl: URL;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  postLogoutRedirectUri?: string;
  scopes: string[];
  jwksCacheTtlMs: number;
  jwksCooldownMs: number;
  clockToleranceSec: number;
  allowInsecureLoopback: boolean;
  tokenEndpointAuthMethod: 'client_secret_basic' | 'client_secret_post' | 'none';
}

export function normalizeScopes(scopes: readonly string[]): string[] {
  const unique: string[] = [];
  for (const scope of scopes) {
    if (!unique.includes(scope)) {
      unique.push(scope);
    }
  }
  if (!unique.includes(REQUIRED_SCOPE)) {
    throw new AuthBaseError('INVALID_SCOPE', 'scope must include openid');
  }
  return unique;
}

export function resolveConfig(config: AuthBaseConfig): ResolvedAuthBaseConfig {
  const parsed = ConfigSchema.safeParse(config);
  if (!parsed.success) {
    throw new AuthBaseError('INVALID_CONFIG', 'AuthBase client configuration is invalid');
  }

  const allowInsecureLoopback =
    parsed.data.allowInsecureLoopback ?? process.env.NODE_ENV !== 'production';
  const issuerUrl = parseIssuer(parsed.data.issuer);
  if (issuerUrl.protocol === 'http:' && !allowInsecureLoopback) {
    throw new AuthBaseError('INVALID_CONFIG', 'issuer must use https outside local loopback');
  }
  if (
    issuerUrl.protocol === 'http:' &&
    issuerUrl.hostname !== 'localhost' &&
    issuerUrl.hostname !== '127.0.0.1'
  ) {
    throw new AuthBaseError('INVALID_CONFIG', 'http issuer is allowed only on localhost loopback');
  }
  if (issuerUrl.protocol !== 'https:' && issuerUrl.protocol !== 'http:') {
    throw new AuthBaseError('INVALID_CONFIG', 'issuer must use https');
  }

  assertRedirectUri(parsed.data.redirectUri, { allowInsecureLoopback }, 'redirectUri');
  if (parsed.data.postLogoutRedirectUri !== undefined) {
    assertRedirectUri(
      parsed.data.postLogoutRedirectUri,
      { allowInsecureLoopback },
      'postLogoutRedirectUri',
    );
  }

  const scopes = normalizeScopes(parsed.data.scopes ?? [...DEFAULT_SCOPES]);
  const clientSecret = parsed.data.clientSecret;
  const tokenEndpointAuthMethod =
    clientSecret === undefined
      ? 'none'
      : (parsed.data.tokenEndpointAuthMethod ?? 'client_secret_basic');

  return {
    issuer: parsed.data.issuer,
    issuerUrl,
    clientId: parsed.data.clientId,
    ...(clientSecret === undefined ? {} : { clientSecret }),
    redirectUri: parsed.data.redirectUri,
    ...(parsed.data.postLogoutRedirectUri === undefined
      ? {}
      : { postLogoutRedirectUri: parsed.data.postLogoutRedirectUri }),
    scopes,
    jwksCacheTtlMs: parsed.data.jwksCacheTtlMs ?? DEFAULT_JWKS_CACHE_TTL_MS,
    jwksCooldownMs: parsed.data.jwksCooldownMs ?? DEFAULT_JWKS_COOLDOWN_MS,
    clockToleranceSec: parsed.data.clockToleranceSec ?? DEFAULT_CLOCK_TOLERANCE_SEC,
    allowInsecureLoopback,
    tokenEndpointAuthMethod,
  };
}
