import { createHash, createHmac, randomBytes } from 'node:crypto';

import {
  auditLogs,
  authorizationCodes,
  consents,
  mfaFactors,
  newId,
  oauthClients,
  refreshTokens,
  sessions,
  signingKeys,
  users,
  verificationTokens,
} from '../../../src/index.js';
import type {
  AuditLog,
  AuthorizationCode,
  Consent,
  Database,
  MfaFactor,
  NewAuditLog,
  NewAuthorizationCode,
  NewConsent,
  NewMfaFactor,
  NewOAuthClient,
  NewRefreshToken,
  NewSession,
  NewSigningKey,
  NewUser,
  NewVerificationToken,
  OAuthClient,
  RefreshToken,
  Session,
  SigningKey,
  User,
  VerificationToken,
} from '../../../src/index.js';

import {
  SEALED_EC_V1,
  EC_PUBLIC_JWK,
  PASSWORD_HASH,
  SEALED_RSA_V1,
  RSA_PUBLIC_JWK,
} from './crypto-samples.js';

// The database refuses values that do not have the form @authbase/crypto
// produces. Constraint tests keep using recorded output of that package
// (`crypto-samples.ts`) or, where each row needs its own, values computed here
// the way it computes them. The development seed is what calls @authbase/crypto.

let sequence = 0;

function unique(prefix: string, width = 0): string {
  sequence += 1;
  return `${prefix}${String(sequence).padStart(width, '0')}`;
}

/** Same form as `generateOpaqueToken()`: 32 random bytes in unpadded base64url. */
export function opaqueToken(): string {
  return randomBytes(32).toString('base64url');
}

/** Same computation as `hashOpaqueToken()`: SHA-256 of the token, in hexadecimal. */
export function hexDigest(token: string = opaqueToken()): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

/** Same computation as `hashClientSecret()`: HMAC-SHA-256 under a pepper, in hexadecimal. */
export function clientSecretDigest(): string {
  return createHmac('sha256', randomBytes(32)).update(opaqueToken(), 'utf8').digest('hex');
}

/** Same computation as `computeS256CodeChallenge()` (RFC 7636, section 4.2). */
export function codeChallenge(): string {
  return createHash('sha256').update(opaqueToken(), 'ascii').digest('base64url');
}

/** Same form as `generateClientId()`. */
export function publicClientId(): string {
  return unique('ab_cli_', 24);
}

export function inOneHour(): Date {
  return new Date(Date.now() + 3_600_000);
}

function single<Row>(rows: Row[]): Row {
  const [row] = rows;
  if (row === undefined) {
    throw new Error('The insert returned no row');
  }
  return row;
}

export function userValues(overrides: Partial<NewUser> = {}): NewUser {
  return {
    email: `${unique('user')}@example.test`,
    passwordHash: PASSWORD_HASH,
    name: 'Test User',
    ...overrides,
  };
}

export async function insertUser(db: Database, overrides: Partial<NewUser> = {}): Promise<User> {
  return single(await db.insert(users).values(userValues(overrides)).returning());
}

export function sessionValues(userId: string, overrides: Partial<NewSession> = {}): NewSession {
  return { userId, tokenHash: hexDigest(), expiresAt: inOneHour(), ...overrides };
}

export async function insertSession(
  db: Database,
  userId: string,
  overrides: Partial<NewSession> = {},
): Promise<Session> {
  return single(await db.insert(sessions).values(sessionValues(userId, overrides)).returning());
}

export function verificationTokenValues(
  userId: string,
  overrides: Partial<NewVerificationToken> = {},
): NewVerificationToken {
  return {
    userId,
    type: 'email_verification',
    tokenHash: hexDigest(),
    expiresAt: inOneHour(),
    ...overrides,
  };
}

export async function insertVerificationToken(
  db: Database,
  userId: string,
  overrides: Partial<NewVerificationToken> = {},
): Promise<VerificationToken> {
  return single(
    await db
      .insert(verificationTokens)
      .values(verificationTokenValues(userId, overrides))
      .returning(),
  );
}

export function clientValues(overrides: Partial<NewOAuthClient> = {}): NewOAuthClient {
  return {
    clientId: publicClientId(),
    clientSecretHash: clientSecretDigest(),
    name: 'Test Client',
    clientType: 'confidential',
    redirectUris: ['https://rp.example.test/callback'],
    ...overrides,
  };
}

export async function insertClient(
  db: Database,
  overrides: Partial<NewOAuthClient> = {},
): Promise<OAuthClient> {
  return single(await db.insert(oauthClients).values(clientValues(overrides)).returning());
}

type AuthorizationCodeParents = Pick<NewAuthorizationCode, 'clientId' | 'userId' | 'sessionId'>;

export function authorizationCodeValues(
  parents: AuthorizationCodeParents,
  overrides: Partial<NewAuthorizationCode> = {},
): NewAuthorizationCode {
  return {
    ...parents,
    codeHash: hexDigest(),
    redirectUri: 'https://rp.example.test/callback',
    scope: 'openid',
    codeChallenge: codeChallenge(),
    expiresAt: inOneHour(),
    ...overrides,
  };
}

export async function insertAuthorizationCode(
  db: Database,
  parents: AuthorizationCodeParents,
  overrides: Partial<NewAuthorizationCode> = {},
): Promise<AuthorizationCode> {
  return single(
    await db
      .insert(authorizationCodes)
      .values(authorizationCodeValues(parents, overrides))
      .returning(),
  );
}

type RefreshTokenParents = Pick<NewRefreshToken, 'clientId' | 'userId'>;

export function refreshTokenValues(
  parents: RefreshTokenParents,
  overrides: Partial<NewRefreshToken> = {},
): NewRefreshToken {
  return {
    ...parents,
    tokenHash: hexDigest(),
    familyId: newId(),
    scope: 'openid offline_access',
    expiresAt: inOneHour(),
    ...overrides,
  };
}

export async function insertRefreshToken(
  db: Database,
  parents: RefreshTokenParents,
  overrides: Partial<NewRefreshToken> = {},
): Promise<RefreshToken> {
  return single(
    await db.insert(refreshTokens).values(refreshTokenValues(parents, overrides)).returning(),
  );
}

type ConsentParents = Pick<NewConsent, 'userId' | 'clientId'>;

export function consentValues(
  parents: ConsentParents,
  overrides: Partial<NewConsent> = {},
): NewConsent {
  return { ...parents, scopes: ['openid'], ...overrides };
}

export async function insertConsent(
  db: Database,
  parents: ConsentParents,
  overrides: Partial<NewConsent> = {},
): Promise<Consent> {
  return single(await db.insert(consents).values(consentValues(parents, overrides)).returning());
}

/**
 * A key of the requested algorithm whose `public_jwk` names the `kid` of the
 * row, as the database requires. The envelope is the recorded one: it has the
 * real form but was sealed for the `kid` of the sample, which the database
 * cannot tell.
 */
export function signingKeyValues(overrides: Partial<NewSigningKey> = {}): NewSigningKey {
  const kid = overrides.kid ?? unique('ab_k_20261225_', 12);
  const sample =
    overrides.algorithm === 'ES256'
      ? {
          algorithm: 'ES256' as const,
          publicJwk: { ...EC_PUBLIC_JWK, kid },
          privateKeyEncrypted: SEALED_EC_V1,
        }
      : {
          algorithm: 'RS256' as const,
          publicJwk: { ...RSA_PUBLIC_JWK, kid },
          privateKeyEncrypted: SEALED_RSA_V1,
        };
  return { kid, ...sample, ...overrides };
}

export async function insertSigningKey(
  db: Database,
  overrides: Partial<NewSigningKey> = {},
): Promise<SigningKey> {
  return single(await db.insert(signingKeys).values(signingKeyValues(overrides)).returning());
}

export function auditLogValues(overrides: Partial<NewAuditLog> = {}): NewAuditLog {
  return {
    eventType: 'auth.login_success',
    outcome: 'success',
    requestId: newId(),
    ...overrides,
  };
}

export async function insertAuditLog(
  db: Database,
  overrides: Partial<NewAuditLog> = {},
): Promise<AuditLog> {
  return single(await db.insert(auditLogs).values(auditLogValues(overrides)).returning());
}

export function mfaFactorValues(
  userId: string,
  overrides: Partial<NewMfaFactor> = {},
): NewMfaFactor {
  return { userId, type: 'totp', ...overrides };
}

export async function insertMfaFactor(
  db: Database,
  userId: string,
  overrides: Partial<NewMfaFactor> = {},
): Promise<MfaFactor> {
  return single(await db.insert(mfaFactors).values(mfaFactorValues(userId, overrides)).returning());
}
