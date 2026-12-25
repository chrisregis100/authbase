import { z } from 'zod';

import { AuthBaseError } from '../errors.js';
import type { AuthBaseTokens, AuthBaseUserClaims } from '../types.js';

export const TRANSACTION_TTL_SEC = 600;

export const TransactionPayloadSchema = z.object({
  state: z.string().min(1),
  nonce: z.string().min(1),
  codeVerifier: z.string().min(1),
  returnTo: z.string().min(1),
  maxAge: z.number().int().nonnegative().optional(),
  exp: z.number().int().positive(),
});

export type TransactionPayload = z.infer<typeof TransactionPayloadSchema>;

const TokensSchema = z.object({
  accessToken: z.string().min(1),
  idToken: z.string().min(1),
  refreshToken: z.string().min(1).optional(),
  tokenType: z.literal('Bearer'),
  expiresIn: z.number().int().positive(),
  expiresAt: z.number().int().positive(),
  scope: z.string(),
});

const UserSchema = z.object({
  sub: z.string().min(1),
  sid: z.string().min(1),
  email: z.string().optional(),
  emailVerified: z.boolean().optional(),
  name: z.string().optional(),
  picture: z.string().optional(),
  amr: z.array(z.string()).optional(),
  authTime: z.number().int().nonnegative(),
});

export const SessionPayloadSchema = z.object({
  tokens: TokensSchema,
  user: UserSchema,
  exp: z.number().int().positive(),
});

export interface SessionPayload {
  tokens: AuthBaseTokens;
  user: AuthBaseUserClaims;
  exp: number;
}

export function parseTransactionPayload(raw: string, nowSec: number): TransactionPayload {
  let json: unknown;
  try {
    json = JSON.parse(raw) as unknown;
  } catch {
    throw new AuthBaseError('INVALID_TRANSACTION', 'Transaction cookie is invalid');
  }
  const parsed = TransactionPayloadSchema.safeParse(json);
  if (!parsed.success || parsed.data.exp <= nowSec) {
    throw new AuthBaseError('INVALID_TRANSACTION', 'Transaction cookie is invalid or expired');
  }
  return parsed.data;
}

export function parseSessionPayload(raw: string, nowSec: number): SessionPayload {
  let json: unknown;
  try {
    json = JSON.parse(raw) as unknown;
  } catch {
    throw new AuthBaseError('INVALID_SESSION', 'Session cookie is invalid');
  }
  const parsed = SessionPayloadSchema.safeParse(json);
  if (!parsed.success || parsed.data.exp <= nowSec) {
    throw new AuthBaseError('INVALID_SESSION', 'Session cookie is invalid or expired');
  }
  const tokens: AuthBaseTokens = {
    accessToken: parsed.data.tokens.accessToken,
    idToken: parsed.data.tokens.idToken,
    tokenType: 'Bearer',
    expiresIn: parsed.data.tokens.expiresIn,
    expiresAt: parsed.data.tokens.expiresAt,
    scope: parsed.data.tokens.scope,
    ...(parsed.data.tokens.refreshToken === undefined
      ? {}
      : { refreshToken: parsed.data.tokens.refreshToken }),
  };
  const user: AuthBaseUserClaims = {
    sub: parsed.data.user.sub,
    sid: parsed.data.user.sid,
    authTime: parsed.data.user.authTime,
    ...(parsed.data.user.email === undefined ? {} : { email: parsed.data.user.email }),
    ...(parsed.data.user.emailVerified === undefined
      ? {}
      : { emailVerified: parsed.data.user.emailVerified }),
    ...(parsed.data.user.name === undefined ? {} : { name: parsed.data.user.name }),
    ...(parsed.data.user.picture === undefined ? {} : { picture: parsed.data.user.picture }),
    ...(parsed.data.user.amr === undefined ? {} : { amr: parsed.data.user.amr }),
  };
  return { tokens, user, exp: parsed.data.exp };
}
