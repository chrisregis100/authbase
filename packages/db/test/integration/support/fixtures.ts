import { randomBytes } from 'node:crypto';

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

// Every value below is a placeholder with the right shape: these tests exercise
// the database, not the hashing or encryption that produces the real values.

let sequence = 0;

function unique(prefix: string): string {
  sequence += 1;
  return `${prefix}${sequence}`;
}

export function hexDigest(): string {
  return randomBytes(32).toString('hex');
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
    passwordHash: '$argon2id$placeholder',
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
    clientId: unique('ab_cli_test'),
    clientSecretHash: 'hmac-placeholder',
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
    codeChallenge: 'pkce-challenge-placeholder',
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

export function signingKeyValues(overrides: Partial<NewSigningKey> = {}): NewSigningKey {
  return {
    kid: unique('ab_k_test_'),
    publicJwk: { kty: 'RSA', n: 'modulus-placeholder', e: 'AQAB' },
    privateKeyEncrypted: 'envelope-placeholder',
    ...overrides,
  };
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
