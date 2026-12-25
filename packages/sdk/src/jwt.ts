import { createHash } from 'node:crypto';

import { decodeProtectedHeader, jwtVerify } from 'jose';
import type { JWTPayload, RemoteJWKSet } from 'jose';

import {
  ACCESS_TOKEN_TYP,
  BACKCHANNEL_LOGOUT_EVENT,
  ID_TOKEN_TYP,
  LOGOUT_TOKEN_TYP,
  SIGNING_ALGORITHMS,
} from './constants.js';
import type { ResolvedAuthBaseConfig } from './config.js';
import {
  AccessTokenPayloadSchema,
  audienceValues,
  IdTokenPayloadSchema,
  LogoutTokenPayloadSchema,
  parseScopeClaim,
  toUserClaims,
} from './claims.js';
import { AuthBaseError } from './errors.js';
import { constantTimeEqual } from './timing.js';
import type {
  AuthBaseUserClaims,
  VerifiedAccessToken,
  VerifiedLogoutToken,
  VerifyAccessTokenOptions,
} from './types.js';

function readHeader(
  token: string,
  code: 'INVALID_ID_TOKEN' | 'INVALID_ACCESS_TOKEN' | 'INVALID_LOGOUT_TOKEN',
): { alg: string; typ?: string } {
  try {
    const header = decodeProtectedHeader(token);
    if (typeof header.alg !== 'string') {
      throw new Error('missing alg');
    }
    return {
      alg: header.alg,
      ...(typeof header.typ === 'string' ? { typ: header.typ } : {}),
    };
  } catch {
    throw new AuthBaseError(code, 'JWT header is invalid');
  }
}

function assertAllowedAlgorithm(
  alg: string,
  code: 'INVALID_ID_TOKEN' | 'INVALID_ACCESS_TOKEN' | 'INVALID_LOGOUT_TOKEN',
): void {
  if (!(SIGNING_ALGORITHMS as readonly string[]).includes(alg)) {
    throw new AuthBaseError(code, 'JWT algorithm is not allowed');
  }
}

async function verifySignedJwt(
  token: string,
  jwks: RemoteJWKSet,
  config: ResolvedAuthBaseConfig,
  audience: string | string[],
  code: 'INVALID_ID_TOKEN' | 'INVALID_ACCESS_TOKEN' | 'INVALID_LOGOUT_TOKEN',
): Promise<JWTPayload> {
  try {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: config.issuer,
      audience,
      algorithms: [...SIGNING_ALGORITHMS],
      clockTolerance: config.clockToleranceSec,
    });
    return payload;
  } catch {
    throw new AuthBaseError(code, 'JWT verification failed');
  }
}

function assertAzp(aud: string | string[], azp: string | undefined, clientId: string): void {
  const audiences = audienceValues(aud);
  if (!audiences.includes(clientId)) {
    throw new AuthBaseError('INVALID_ID_TOKEN', 'ID token audience is invalid');
  }
  if (audiences.length > 1 && azp !== clientId) {
    throw new AuthBaseError('INVALID_ID_TOKEN', 'ID token azp is required for multiple audiences');
  }
  if (azp !== undefined && azp !== clientId) {
    throw new AuthBaseError('INVALID_ID_TOKEN', 'ID token azp is invalid');
  }
}

function computeAtHash(accessToken: string): string {
  const digest = createHash('sha256').update(accessToken, 'ascii').digest();
  return digest.subarray(0, digest.byteLength / 2).toString('base64url');
}

export async function verifyIdToken(options: {
  idToken: string;
  jwks: RemoteJWKSet;
  config: ResolvedAuthBaseConfig;
  expectedNonce?: string;
  maxAge?: number;
  accessToken?: string;
}): Promise<{ claims: AuthBaseUserClaims; raw: Record<string, unknown> }> {
  const header = readHeader(options.idToken, 'INVALID_ID_TOKEN');
  assertAllowedAlgorithm(header.alg, 'INVALID_ID_TOKEN');
  if (header.typ !== undefined && header.typ !== ID_TOKEN_TYP) {
    throw new AuthBaseError('INVALID_ID_TOKEN', 'ID token typ is invalid');
  }

  const payload = await verifySignedJwt(
    options.idToken,
    options.jwks,
    options.config,
    options.config.clientId,
    'INVALID_ID_TOKEN',
  );
  const parsed = IdTokenPayloadSchema.safeParse(payload);
  if (!parsed.success) {
    throw new AuthBaseError('INVALID_ID_TOKEN', 'ID token claims are invalid');
  }
  if (parsed.data.iss !== options.config.issuer) {
    throw new AuthBaseError('INVALID_ID_TOKEN', 'ID token issuer is invalid');
  }
  assertAzp(parsed.data.aud, parsed.data.azp, options.config.clientId);

  if (options.expectedNonce !== undefined) {
    if (
      parsed.data.nonce === undefined ||
      !constantTimeEqual(parsed.data.nonce, options.expectedNonce)
    ) {
      throw new AuthBaseError('INVALID_NONCE', 'ID token nonce is invalid');
    }
  }

  if (options.maxAge !== undefined) {
    const now = Math.floor(Date.now() / 1000);
    if (now - parsed.data.auth_time > options.maxAge + options.config.clockToleranceSec) {
      throw new AuthBaseError('INVALID_ID_TOKEN', 'ID token auth_time exceeds max_age');
    }
  }

  if (options.accessToken !== undefined && parsed.data.at_hash !== undefined) {
    if (!constantTimeEqual(parsed.data.at_hash, computeAtHash(options.accessToken))) {
      throw new AuthBaseError('INVALID_ID_TOKEN', 'ID token at_hash is invalid');
    }
  }

  return {
    claims: toUserClaims(parsed.data),
    raw: { ...parsed.data },
  };
}

export async function verifyAccessToken(options: {
  accessToken: string;
  jwks: RemoteJWKSet;
  config: ResolvedAuthBaseConfig;
  defaultAudience: string;
  verifyOptions?: VerifyAccessTokenOptions;
}): Promise<VerifiedAccessToken> {
  const header = readHeader(options.accessToken, 'INVALID_ACCESS_TOKEN');
  assertAllowedAlgorithm(header.alg, 'INVALID_ACCESS_TOKEN');
  if (header.typ !== ACCESS_TOKEN_TYP) {
    throw new AuthBaseError('INVALID_ACCESS_TOKEN', 'Access token typ must be at+jwt');
  }

  const expectedAudience = options.verifyOptions?.expectedAudience ?? options.defaultAudience;
  const payload = await verifySignedJwt(
    options.accessToken,
    options.jwks,
    options.config,
    expectedAudience,
    'INVALID_ACCESS_TOKEN',
  );
  const parsed = AccessTokenPayloadSchema.safeParse(payload);
  if (!parsed.success) {
    throw new AuthBaseError('INVALID_ACCESS_TOKEN', 'Access token claims are invalid');
  }
  if (parsed.data.iss !== options.config.issuer) {
    throw new AuthBaseError('INVALID_ACCESS_TOKEN', 'Access token issuer is invalid');
  }
  if (parsed.data.aud !== expectedAudience) {
    throw new AuthBaseError('INVALID_ACCESS_TOKEN', 'Access token audience is invalid');
  }
  if (parsed.data.client_id !== options.config.clientId) {
    throw new AuthBaseError('INVALID_ACCESS_TOKEN', 'Access token client_id is invalid');
  }

  const scopes = parseScopeClaim(parsed.data.scope);
  const requiredScopes = options.verifyOptions?.requiredScopes ?? [];
  for (const scope of requiredScopes) {
    if (!scopes.includes(scope)) {
      throw new AuthBaseError('INVALID_ACCESS_TOKEN', 'Access token is missing a required scope');
    }
  }

  return {
    sub: parsed.data.sub,
    sid: parsed.data.sid,
    clientId: parsed.data.client_id,
    scopes,
    exp: parsed.data.exp,
  };
}

export async function verifyLogoutToken(options: {
  logoutToken: string;
  jwks: RemoteJWKSet;
  config: ResolvedAuthBaseConfig;
}): Promise<VerifiedLogoutToken> {
  const header = readHeader(options.logoutToken, 'INVALID_LOGOUT_TOKEN');
  assertAllowedAlgorithm(header.alg, 'INVALID_LOGOUT_TOKEN');
  if (header.typ !== LOGOUT_TOKEN_TYP) {
    throw new AuthBaseError('INVALID_LOGOUT_TOKEN', 'Logout token typ must be logout+jwt');
  }

  const payload = await verifySignedJwt(
    options.logoutToken,
    options.jwks,
    options.config,
    options.config.clientId,
    'INVALID_LOGOUT_TOKEN',
  );
  const parsed = LogoutTokenPayloadSchema.safeParse(payload);
  if (!parsed.success) {
    throw new AuthBaseError('INVALID_LOGOUT_TOKEN', 'Logout token claims are invalid');
  }
  if (parsed.data.nonce !== undefined) {
    throw new AuthBaseError('INVALID_LOGOUT_TOKEN', 'Logout token must not contain nonce');
  }
  const event = parsed.data.events[BACKCHANNEL_LOGOUT_EVENT];
  if (event === undefined || typeof event !== 'object' || event === null || Array.isArray(event)) {
    throw new AuthBaseError('INVALID_LOGOUT_TOKEN', 'Logout token events claim is invalid');
  }
  if (Object.keys(event).length !== 0) {
    throw new AuthBaseError('INVALID_LOGOUT_TOKEN', 'Logout token events claim is invalid');
  }
  if (parsed.data.sid === undefined && parsed.data.sub === undefined) {
    throw new AuthBaseError('INVALID_LOGOUT_TOKEN', 'Logout token must contain sid or sub');
  }
  const audiences = audienceValues(parsed.data.aud);
  if (!audiences.includes(options.config.clientId)) {
    throw new AuthBaseError('INVALID_LOGOUT_TOKEN', 'Logout token audience is invalid');
  }

  return {
    jti: parsed.data.jti,
    iss: parsed.data.iss,
    iat: parsed.data.iat,
    ...(parsed.data.sub === undefined ? {} : { sub: parsed.data.sub }),
    ...(parsed.data.sid === undefined ? {} : { sid: parsed.data.sid }),
  };
}
