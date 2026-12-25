import { z } from 'zod';

import { AcrSchema, AmrSchema, ClientIdSchema, UuidV7Schema } from './primitives.js';

/** `typ` header of each JWT issued by AuthBase (specification, section 3.2). */
export const JWT_TYP = {
  idToken: 'JWT',
  accessToken: 'at+jwt',
  logoutToken: 'logout+jwt',
} as const;

const EpochSecondsSchema = z.int().min(0);

const userClaimsShape = {
  name: z.string().optional(),
  picture: z.string().optional(),
  updated_at: EpochSecondsSchema.optional(),
  email: z.string().optional(),
  email_verified: z.boolean().optional(),
};

/** Response of `/oauth/userinfo`: `sub` plus the claims of the scopes of the access token. */
export const UserInfoClaimsSchema = z.object({
  sub: UuidV7Schema,
  ...userClaimsShape,
});
export type UserInfoClaims = z.infer<typeof UserInfoClaimsSchema>;

export const IdTokenClaimsSchema = z.object({
  iss: z.string().min(1),
  sub: UuidV7Schema,
  aud: ClientIdSchema,
  exp: EpochSecondsSchema,
  iat: EpochSecondsSchema,
  auth_time: EpochSecondsSchema,
  sid: UuidV7Schema,
  nonce: z.string().optional(),
  at_hash: z.string().optional(),
  amr: AmrSchema.optional(),
  acr: AcrSchema.optional(),
  ...userClaimsShape,
});
export type IdTokenClaims = z.infer<typeof IdTokenClaimsSchema>;

/**
 * Claims of the `access_token` (specification, section 3.2). The `/oauth/userinfo` route of
 * AuthBase validates them with this schema once it has verified the `typ` header and the
 * signature; it must then check `iss`, `aud`, `exp`, `nbf` and the `openid` scope, then, in the
 * data of AuthBase, the account, the client, the grant and the session (section 3.1; ADR-0001,
 * E1).
 *
 * `aud` is a single string, never a list: the `userinfo_endpoint` of the discovery document, that
 * is the issuer followed by `/oauth/userinfo`. A verifier compares it for strict equality,
 * character by character; a search for `/oauth/userinfo` in it would accept the URL of another
 * host. Every client receives the same audience: an API that verifies the token offline must
 * also check that `client_id` is the one of its application (ADR-0004, E6).
 *
 * `jti` is the opaque identifier the OIDC engine generates, which is also its revocation key. It
 * is not a UUIDv7, unlike the `jti` of the `logout_token` (ADR-0001, E2).
 */
export const AccessTokenClaimsSchema = z.object({
  iss: z.string().min(1),
  sub: UuidV7Schema,
  aud: z.string().min(1),
  client_id: ClientIdSchema,
  exp: EpochSecondsSchema,
  iat: EpochSecondsSchema,
  nbf: EpochSecondsSchema,
  jti: z.string().min(1),
  scope: z.string(),
  sid: UuidV7Schema,
  amr: AmrSchema,
});
export type AccessTokenClaims = z.infer<typeof AccessTokenClaimsSchema>;
