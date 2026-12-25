import { z } from 'zod';

import type { AuthBaseUserClaims } from './types.js';

const EpochSecondsSchema = z.number().int().nonnegative();

export const IdTokenPayloadSchema = z
  .object({
    iss: z.string().min(1),
    sub: z.string().min(1),
    aud: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]),
    exp: EpochSecondsSchema,
    iat: EpochSecondsSchema,
    auth_time: EpochSecondsSchema,
    sid: z.string().min(1),
    nonce: z.string().min(1).optional(),
    at_hash: z.string().min(1).optional(),
    azp: z.string().min(1).optional(),
    amr: z.array(z.string().min(1)).optional(),
    email: z.string().optional(),
    email_verified: z.boolean().optional(),
    name: z.string().optional(),
    picture: z.string().optional(),
  })
  .loose();

export const AccessTokenPayloadSchema = z
  .object({
    iss: z.string().min(1),
    sub: z.string().min(1),
    aud: z.string().min(1),
    client_id: z.string().min(1),
    exp: EpochSecondsSchema,
    iat: EpochSecondsSchema,
    nbf: EpochSecondsSchema,
    jti: z.string().min(1),
    scope: z.string(),
    sid: z.string().min(1),
  })
  .loose();

export const UserInfoSchema = z
  .object({
    sub: z.string().min(1),
    sid: z.string().min(1).optional(),
    email: z.string().optional(),
    email_verified: z.boolean().optional(),
    name: z.string().optional(),
    picture: z.string().optional(),
    amr: z.array(z.string().min(1)).optional(),
    auth_time: EpochSecondsSchema.optional(),
  })
  .loose();

export const LogoutTokenPayloadSchema = z
  .object({
    iss: z.string().min(1),
    aud: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]),
    iat: EpochSecondsSchema,
    exp: EpochSecondsSchema,
    jti: z.string().min(1),
    sub: z.string().min(1).optional(),
    sid: z.string().min(1).optional(),
    events: z.record(z.string(), z.unknown()),
    nonce: z.unknown().optional(),
  })
  .loose();

export function toUserClaims(payload: z.infer<typeof IdTokenPayloadSchema>): AuthBaseUserClaims {
  return {
    sub: payload.sub,
    sid: payload.sid,
    authTime: payload.auth_time,
    ...(payload.email === undefined ? {} : { email: payload.email }),
    ...(payload.email_verified === undefined ? {} : { emailVerified: payload.email_verified }),
    ...(payload.name === undefined ? {} : { name: payload.name }),
    ...(payload.picture === undefined ? {} : { picture: payload.picture }),
    ...(payload.amr === undefined ? {} : { amr: payload.amr }),
  };
}

export function audienceValues(aud: string | string[]): string[] {
  return typeof aud === 'string' ? [aud] : aud;
}

export function parseScopeClaim(scope: string): string[] {
  return scope.split(' ').filter((token) => token !== '');
}
