import { describe, expect, it } from 'vitest';

import {
  AUDIT_EVENT_METADATA_SCHEMAS,
  AUDIT_EVENT_TYPES,
  AUDIT_METADATA_FORBIDDEN_KEYS,
  AUDIT_OUTCOMES,
  AuditLogEntrySchema,
  isForbiddenAuditMetadataKey,
  looksLikeSecret,
  parseAuditMetadata,
} from '../src/index.js';
import type { AuditEventMetadata, AuditEventType } from '../src/index.js';
import { USER_ID } from './fixtures.js';

/** One valid `metadata` per event of the catalogue (specification, section 4.4). */
const validMetadata: { [Event in AuditEventType]: AuditEventMetadata<Event> } = {
  'auth.register': { duplicateAttempt: true },
  'auth.email_verified': {},
  'auth.login_success': { amr: ['pwd'], rememberMe: false, viaInteraction: true },
  'auth.login_failed': { reason: 'invalid_credentials', failedAttempts: 3 },
  'auth.account_locked': { failedAttempts: 10, lockDurationSec: 900 },
  'auth.mfa_challenge_success': { method: 'recovery_code', recoveryCodesRemaining: 9 },
  'auth.mfa_challenge_failed': { method: 'totp', attemptsOnChallenge: 2 },
  'auth.logout': { initiatedBy: 'rp_logout' },
  'auth.password_reset_requested': {},
  'auth.password_reset_completed': { revokedSessionsCount: 2, revokedRefreshTokensCount: 3 },
  'auth.password_changed': { revokedOtherSessionsCount: 1 },
  'oidc.authorize_granted': {
    scopes: ['openid', 'profile'],
    prompt: 'consent',
    firstParty: false,
    silent: false,
  },
  'oidc.authorize_denied': { error: 'access_denied', scopes: ['openid', 'unknown:scope'] },
  'oidc.code_exchanged': { scopes: ['openid'], issuedRefreshToken: true },
  'oidc.code_reuse_blocked': { revokedRelatedTokens: true },
  'oidc.token_refreshed': { familyId: USER_ID, scopes: ['openid', 'offline_access'] },
  'oidc.refresh_reuse_detected': { familyId: USER_ID, revokedFamilyCount: 4, sessionRevoked: true },
  'oidc.token_revoked': { tokenTypeHint: 'refresh_token' },
  'oidc.backchannel_logout_sent': { statusCode: 200, attempt: 1 },
  'oidc.backchannel_logout_failed': { statusCode: 502, errorCode: 'ETIMEDOUT', attempt: 3 },
  'session.created': { reason: 'login' },
  'session.rotated': { reason: 'password_changed' },
  'session.revoked': {},
  'session.revoked_all': { scope: 'others', revokedCount: 3 },
  'consent.granted': { scopes: ['openid'], implicit: true },
  'consent.updated': { scopes: ['openid', 'email'], addedScopes: ['email'], implicit: false },
  'consent.revoked': { revokedRefreshTokensCount: 2 },
  'account.profile_updated': { changedFields: ['name', 'avatarUrl'] },
  'account.mfa_enabled': { type: 'totp' },
  'account.mfa_disabled': { type: 'totp' },
  'account.recovery_codes_regenerated': { count: 10 },
  'admin.access_denied': { path: '/api/v1/admin/clients', reason: 'insufficient_role' },
  'admin.client_created': { clientType: 'confidential' },
  'admin.client_updated': { clientType: 'public', changedFields: ['redirectUris', 'name'] },
  'admin.client_disabled': { clientType: 'public', revokeActiveTokens: true },
  'admin.client_deleted': { clientType: 'confidential' },
  'admin.client_secret_rotated': { gracePeriodHours: 0 },
  'admin.jwks_key_created': { kid: 'key-2026-12', algorithm: 'RS256', toStatus: 'next' },
  'admin.jwks_key_activated': {
    kid: 'key-2026-12',
    algorithm: 'RS256',
    fromStatus: 'next',
    toStatus: 'active',
  },
  'admin.jwks_key_revoked': {
    kid: 'key-2026-11',
    algorithm: 'ES256',
    fromStatus: 'verify_only',
    toStatus: 'revoked',
    reason: 'Suspected compromise of the signing host.',
  },
};

const events = Object.keys(validMetadata) as AuditEventType[];

/** Names the specification forbids in `metadata`, in the spellings a caller could use. */
const FORBIDDEN_NAMES = [
  'password',
  'newPassword',
  'currentPassword',
  'password_hash',
  'passwordHash',
  'client_secret',
  'clientSecret',
  'client_secret_hash',
  'authorization_code',
  'authorizationCode',
  'code',
  'code_verifier',
  'codeVerifier',
  'access_token',
  'accessToken',
  'refresh_token',
  'refreshToken',
  'id_token',
  'idToken',
  'logout_token',
  'logoutToken',
  'token',
  'totpSecret',
  'totp_secret',
  'secret',
  'recoveryCode',
  'recovery_codes',
  'cookie',
  'Set-Cookie',
  'authorization',
  'Authorization',
];

/**
 * Credential-shaped values are computed rather than written out, so that the secret scanner of
 * the CI does not report these fixtures.
 */
function base64url(value: string | Uint8Array): string {
  return Buffer.from(value).toString('base64url');
}

const OPAQUE_TOKEN = base64url(
  Uint8Array.from({ length: 32 }, (_, index) => (index * 37 + 11) % 256),
);
const JWT = [
  base64url(JSON.stringify({ alg: 'RS256', typ: 'at+jwt' })),
  base64url(JSON.stringify({ sub: USER_ID })),
  base64url('signature-value'),
].join('.');

const SECRET_VALUES = [
  ['a JWT (id_token, access_token, logout_token)', JWT],
  ['an Authorization header', `Bearer ${OPAQUE_TOKEN}`],
  ['a Basic Authorization header', 'Basic ZGVtby1hcHAtMTpzZWNyZXQ='],
  ['an opaque 256-bit token (code, refresh_token, code_verifier, session)', OPAQUE_TOKEN],
  ['a SHA-256 hex digest', 'a'.repeat(64)],
  ['a client secret', `ab_sec_${OPAQUE_TOKEN}`],
  ['a password hash', '$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA'],
  ['a TOTP provisioning URI', 'otpauth://totp/AuthBase:ada@example.com?secret=JBSWY3DPEHPK3PXP'],
  ['a TOTP secret', 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'],
  ['a TOTP code', '123456'],
  ['a recovery code', 'A1B2C-D3E4F'],
  ['a raw cookie', `__Host-authbase_sid=${OPAQUE_TOKEN}; Path=/; HttpOnly`],
] as const;

/** The other shapes are only recognized when they are the whole value. */
const SECRETS_FOUND_WITHIN_TEXT = [
  'a JWT (id_token, access_token, logout_token)',
  'an Authorization header',
  'an opaque 256-bit token (code, refresh_token, code_verifier, session)',
  'a SHA-256 hex digest',
  'a client secret',
  'a password hash',
  'a TOTP provisioning URI',
  'a raw cookie',
] as const;

describe('audit event catalogue (specification, section 4.4)', () => {
  it('lists exactly the events of the specification', () => {
    expect([...AUDIT_EVENT_TYPES].sort()).toEqual(
      [
        'auth.register',
        'auth.email_verified',
        'auth.login_success',
        'auth.login_failed',
        'auth.account_locked',
        'auth.mfa_challenge_success',
        'auth.mfa_challenge_failed',
        'auth.logout',
        'auth.password_reset_requested',
        'auth.password_reset_completed',
        'auth.password_changed',
        'oidc.authorize_granted',
        'oidc.authorize_denied',
        'oidc.code_exchanged',
        'oidc.code_reuse_blocked',
        'oidc.token_refreshed',
        'oidc.refresh_reuse_detected',
        'oidc.token_revoked',
        'oidc.backchannel_logout_sent',
        'oidc.backchannel_logout_failed',
        'session.created',
        'session.rotated',
        'session.revoked',
        'session.revoked_all',
        'consent.granted',
        'consent.updated',
        'consent.revoked',
        'account.profile_updated',
        'account.mfa_enabled',
        'account.mfa_disabled',
        'account.recovery_codes_regenerated',
        'admin.access_denied',
        'admin.client_created',
        'admin.client_updated',
        'admin.client_disabled',
        'admin.client_deleted',
        'admin.client_secret_rotated',
        'admin.jwks_key_created',
        'admin.jwks_key_activated',
        'admin.jwks_key_revoked',
      ].sort(),
    );
    expect(AUDIT_OUTCOMES).toEqual(['success', 'failure', 'denied']);
  });

  it('names every event <domain>.<action> in snake_case', () => {
    for (const event of AUDIT_EVENT_TYPES) {
      expect(event).toMatch(/^[a-z]+\.[a-z]+(?:_[a-z]+)*$/);
    }
  });

  it.each(events)('%s accepts the metadata of the specification', (event) => {
    expect(parseAuditMetadata(event, validMetadata[event])).toEqual(validMetadata[event]);
  });

  it.each([
    ['auth.login_success', { amr: ['pwd'], rememberMe: false }],
    ['auth.login_failed', { reason: 'unknown_email' }],
    ['auth.login_failed', { reason: 'wrong_password' }],
    ['auth.account_locked', { failedAttempts: 10 }],
    ['oidc.authorize_denied', { error: 'user entered the password hunter2' }],
    ['oidc.token_revoked', { tokenTypeHint: 'id_token' }],
    ['account.recovery_codes_regenerated', { count: 8 }],
    ['account.mfa_enabled', { type: 'sms' }],
    ['account.profile_updated', { changedFields: ['role'] }],
    ['admin.access_denied', { path: '/admin?token=abc', reason: 'insufficient_role' }],
    ['admin.client_updated', { clientType: 'public', changedFields: ['clientSecret'] }],
    ['admin.client_secret_rotated', { gracePeriodHours: 25 }],
    ['admin.jwks_key_created', { kid: 'k1', algorithm: 'HS256', toStatus: 'next' }],
  ] as const)('%s rejects %j', (event, metadata) => {
    expect(() => parseAuditMetadata(event, metadata)).toThrow();
  });

  it('does not distinguish an unknown email from a wrong password (SEC-13)', () => {
    const reasons = AUDIT_EVENT_METADATA_SCHEMAS['auth.login_failed'].shape.reason.options;
    expect(reasons).toEqual(['invalid_credentials', 'inactive_status']);
  });
});

describe('secrets cannot enter audit metadata', () => {
  it('covers every category the specification forbids', () => {
    for (const name of FORBIDDEN_NAMES) {
      expect(isForbiddenAuditMetadataKey(name), name).toBe(true);
    }
    for (const name of AUDIT_METADATA_FORBIDDEN_KEYS) {
      expect(isForbiddenAuditMetadataKey(name), name).toBe(true);
    }
  });

  it('defines no forbidden property in any event', () => {
    for (const [event, schema] of Object.entries(AUDIT_EVENT_METADATA_SCHEMAS)) {
      const keys = Object.keys(schema.shape);
      expect(keys.filter(isForbiddenAuditMetadataKey), event).toEqual([]);
    }
  });

  it('allows the harmless properties of the catalogue', () => {
    for (const name of ['tokenTypeHint', 'revokedRefreshTokensCount', 'issuedRefreshToken']) {
      expect(isForbiddenAuditMetadataKey(name), name).toBe(false);
    }
  });

  it.each(events)('%s rejects every forbidden property, whatever its value', (event) => {
    const schema = AUDIT_EVENT_METADATA_SCHEMAS[event];
    for (const name of FORBIDDEN_NAMES) {
      for (const value of ['x', OPAQUE_TOKEN, 1, true, null]) {
        const result = schema.safeParse({ ...validMetadata[event], [name]: value });
        expect(result.success, `${name}=${String(value)}`).toBe(false);
      }
    }
  });

  it.each(events)('%s rejects any property outside its allow-list', (event) => {
    const schema = AUDIT_EVENT_METADATA_SCHEMAS[event];
    for (const name of ['note', 'raw', 'headers', 'body', 'query', 'error_description']) {
      expect(schema.safeParse({ ...validMetadata[event], [name]: 'x' }).success, name).toBe(false);
    }
  });

  it.each(SECRET_VALUES)('recognizes %s', (_label, value) => {
    expect(looksLikeSecret(value)).toBe(true);
  });

  it.each(SECRET_VALUES)('rejects %s in the free-text properties', (_label, value) => {
    const revoked = { ...validMetadata['admin.jwks_key_revoked'], reason: value };
    expect(() => parseAuditMetadata('admin.jwks_key_revoked', revoked)).toThrow();
  });

  it.each(SECRETS_FOUND_WITHIN_TEXT)('rejects %s surrounded by text', (label) => {
    const value = SECRET_VALUES.find(([candidate]) => candidate === label)?.[1] ?? '';
    const revoked = { ...validMetadata['admin.jwks_key_revoked'], reason: `leaked: ${value} !` };
    expect(value).not.toBe('');
    expect(() => parseAuditMetadata('admin.jwks_key_revoked', revoked)).toThrow();
  });

  it('rejects a secret hidden in a list', () => {
    const granted = {
      ...validMetadata['oidc.authorize_granted'],
      scopes: ['openid', OPAQUE_TOKEN],
    };
    expect(() => parseAuditMetadata('oidc.authorize_granted', granted)).toThrow();
    const failed = { ...validMetadata['oidc.backchannel_logout_failed'], errorCode: `x${JWT}` };
    expect(() => parseAuditMetadata('oidc.backchannel_logout_failed', failed)).toThrow();
  });

  it('keeps ordinary values', () => {
    for (const value of [
      'Suspected compromise of the signing host.',
      'Rotation planifiée du 25 décembre 2026',
      USER_ID,
      'key-2026-12',
      '/api/v1/admin/clients/019b54a8-2c3d-7e10-9a4b-8f12c3d4e5f7/rotate-secret',
    ]) {
      expect(looksLikeSecret(value), value).toBe(false);
    }
  });
});

describe('audit log entry returned by the API', () => {
  const entry = {
    id: USER_ID,
    eventType: 'auth.login_failed',
    outcome: 'failure',
    actorUserId: null,
    targetUserId: USER_ID,
    clientId: 'demo-app-1',
    sessionId: null,
    ipAddress: '203.0.113.7',
    userAgent: 'Mozilla/5.0',
    requestId: USER_ID,
    metadata: { reason: 'invalid_credentials' },
    createdAt: '2026-12-25T10:00:00.000Z',
  };

  it('carries the fields every event must have', () => {
    expect(AuditLogEntrySchema.parse(entry)).toEqual(entry);
    for (const field of ['id', 'eventType', 'outcome', 'requestId', 'createdAt', 'ipAddress']) {
      const { [field as keyof typeof entry]: _removed, ...rest } = entry;
      expect(AuditLogEntrySchema.safeParse(rest).success, field).toBe(false);
    }
  });

  it('rejects an unknown event or outcome', () => {
    expect(AuditLogEntrySchema.safeParse({ ...entry, eventType: 'auth.unknown' }).success).toBe(
      false,
    );
    expect(AuditLogEntrySchema.safeParse({ ...entry, outcome: 'error' }).success).toBe(false);
  });
});
