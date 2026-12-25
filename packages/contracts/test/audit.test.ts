import { describe, expect, expectTypeOf, it } from 'vitest';

import {
  AUTHORIZE_DENIED_ERRORS,
  AUTHORIZE_ERROR_OTHER,
  AUTHORIZE_ERRORS,
  AUDIT_EVENT_METADATA_SCHEMAS,
  AUDIT_EVENT_TYPES,
  AUDIT_METADATA_FORBIDDEN_KEYS,
  AUDIT_OUTCOMES,
  AUDIT_REDACTED,
  AUDIT_TRUNCATED,
  AuditLogEntrySchema,
  ClientIdSchema,
  KeyIdSchema,
  RevokeSigningKeyRequestSchema,
  SCOPES,
  isForbiddenAuditMetadataKey,
  looksLikeSecret,
  parseAuditMetadata,
  redactSecrets,
} from '../src/index.js';
import type {
  AuditEventMetadata,
  AuditEventType,
  AuthorizeDeniedError,
  StorableAuditMetadata,
} from '../src/index.js';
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
const BASIC_CREDENTIALS = base64url('demo-app-1:client-password');
const CLIENT_SECRET = ['ab', 'sec', OPAQUE_TOKEN].join('_');
const PASSWORD_HASH = `$${['argon2id', 'v=19', 'm=19456,t=2,p=1', 'c2FsdA', 'aGFzaA'].join('$')}`;
const RESUME_VALUE = base64url('resume');
const TOTP_SECRET = 'JBSWY3DPEHPK3PXP'.repeat(2);
const TOTP_URI = `otpauth://totp/AuthBase:ada@example.com?secret=${TOTP_SECRET}`;

const OPAQUE_LABEL = 'an opaque 256-bit token (code, refresh_token, code_verifier, session)';
const RECOVERY_CODE = 'A1B2C-D3E4F';
const TOTP_CODE = '204715';

/** Label, value, and the part of the value that must never be recorded. */
const SECRET_VALUES = [
  ['a JWT (id_token, access_token, logout_token)', JWT, JWT],
  ['an Authorization header', `Bearer ${OPAQUE_TOKEN}`, OPAQUE_TOKEN],
  ['a Basic Authorization header', `Basic ${BASIC_CREDENTIALS}`, BASIC_CREDENTIALS],
  [OPAQUE_LABEL, OPAQUE_TOKEN, OPAQUE_TOKEN],
  ['a SHA-256 hex digest', 'a'.repeat(64), 'a'.repeat(64)],
  ['a client secret', CLIENT_SECRET, OPAQUE_TOKEN],
  ['a password hash', PASSWORD_HASH, 'aGFzaA'],
  ['a TOTP provisioning URI', TOTP_URI, TOTP_SECRET],
  ['a TOTP secret', TOTP_SECRET, TOTP_SECRET],
  ['a TOTP code', TOTP_CODE, TOTP_CODE],
  ['a recovery code', RECOVERY_CODE, RECOVERY_CODE],
  ['a raw session cookie', `__Host-authbase_sid=${OPAQUE_TOKEN}; Path=/; HttpOnly`, OPAQUE_TOKEN],
  ['a raw resume cookie', `__Secure-authbase_resume=${RESUME_VALUE}.${RESUME_VALUE}`, RESUME_VALUE],
] as const;

/** The other shapes are only recognized when they are the whole value. */
const SECRETS_FOUND_WITHIN_TEXT = SECRET_VALUES.filter(
  ([label]) => !['a TOTP code', 'a recovery code'].includes(label),
);

/**
 * Properties that hold a public identifier AuthBase generates, and the shapes such an identifier
 * can have: there, and only there, they cannot be told from a secret.
 */
const IDENTIFIERS = ['kid'];
const SHARED_WITH_IDENTIFIERS: readonly string[] = [
  OPAQUE_LABEL,
  'a SHA-256 hex digest',
  'a TOTP secret',
  'a TOTP code',
  'a recovery code',
];

function grouped(value: string, size: number, separator: string): string {
  return (value.match(new RegExp(`.{${size}}`, 'g')) ?? []).join(separator);
}

/** The same text in fullwidth characters, as an input method can produce it. */
function fullwidth(value: string): string {
  return Array.from(value, (character) =>
    character >= '!' && character <= '~'
      ? String.fromCodePoint((character.codePointAt(0) ?? 0) + 0xfee0)
      : character,
  ).join('');
}

/** The same text with an invisible character in it, as a copy from a web page can carry. */
function withInvisible(value: string, invisible: string): string {
  return `${value.slice(0, 9)}${invisible}${value.slice(9)}`;
}

const JWT_PAYLOAD = JWT.split('.')[1] ?? '';
const LONG_JWT = [
  base64url(JSON.stringify({ alg: 'RS256', typ: 'at+jwt', kid: 'ab_k_20261225_a1B2c3D4e5F6' })),
  base64url(JSON.stringify({ sub: USER_ID, sid: USER_ID, scope: 'openid profile email' })),
  base64url(Uint8Array.from({ length: 64 }, (_, index) => (index * 91 + 5) % 256)),
].join('.');
const LONG_JWT_PAYLOAD = LONG_JWT.split('.')[1] ?? '';
/** `code_verifier` that uses the whole alphabet of RFC 7636, `.` and `~` included. */
const CODE_VERIFIER = `${OPAQUE_TOKEN.slice(0, 20)}.${OPAQUE_TOKEN.slice(20, 30)}~${OPAQUE_TOKEN.slice(30)}.x`;
const CLIENT_CREDENTIALS = Buffer.from(`ab_cli_0123456789abcdefghijklmn:${CLIENT_SECRET}`).toString(
  'base64',
);
const HASH_DIGEST = Buffer.from(
  Uint8Array.from({ length: 32 }, (_, index) => (index * 53 + 7) % 256),
)
  .toString('base64')
  .replace(/=+$/, '');
const LONG_PASSWORD_HASH = `$${['argon2id', 'v=19', 'm=65536,t=3,p=1', 'c2FsdHNhbHRzYWx0c2FsdA', HASH_DIGEST].join('$')}`;
const TOTP_LOWERCASE = TOTP_SECRET.toLowerCase();
const INTERACTION_UID = base64url('interaction-uid');

/**
 * Shape, writing, value, part that must never be recorded, and whether the writing is found
 * within a text. A secret stays usable in more writings than the one AuthBase produces: base32 is
 * case-insensitive and displayed in groups, a code is typed with or without its separator, a
 * credential travels percent-encoded or in a header, and a reader of the log sees through
 * fullwidth or invisible characters.
 */
const SECRET_WRITINGS: readonly (readonly [string, string, string, string, boolean])[] = [
  ['a JWT', 'with percent-encoded dots', LONG_JWT.replaceAll('.', '%2E'), LONG_JWT_PAYLOAD, true],
  ['a JWT', 'with spaces around its dots', LONG_JWT.replaceAll('.', ' . '), LONG_JWT_PAYLOAD, true],
  [
    'a JWT',
    'wrapped on several lines',
    grouped(LONG_JWT.slice(0, 256), 64, '\n'),
    LONG_JWT_PAYLOAD.slice(0, 40),
    true,
  ],
  ['a JWT', 'in fullwidth characters', fullwidth(JWT), fullwidth(JWT_PAYLOAD), true],
  ['a JWT', 'with a zero-width space', withInvisible(JWT, '\u200B'), JWT_PAYLOAD, true],
  ['a JWT', 'without its signature', `${JWT.split('.').slice(0, 2).join('.')}.`, JWT_PAYLOAD, true],

  [OPAQUE_LABEL, 'in uppercase hexadecimal', 'A1'.repeat(32), 'A1'.repeat(32), true],
  [OPAQUE_LABEL, 'with base64 padding', `${OPAQUE_TOKEN}=`, OPAQUE_TOKEN, true],
  [
    OPAQUE_LABEL,
    'after a percent-encoded character',
    `token%3D${OPAQUE_TOKEN}`,
    OPAQUE_TOKEN,
    true,
  ],
  [OPAQUE_LABEL, 'in fullwidth characters', fullwidth(OPAQUE_TOKEN), fullwidth(OPAQUE_TOKEN), true],
  [
    OPAQUE_LABEL,
    'with a zero-width space',
    withInvisible(OPAQUE_TOKEN, '\u200B'),
    OPAQUE_TOKEN.slice(9),
    true,
  ],
  [
    OPAQUE_LABEL,
    'with a soft hyphen',
    withInvisible(OPAQUE_TOKEN, '\u00AD'),
    OPAQUE_TOKEN.slice(9),
    true,
  ],
  [
    OPAQUE_LABEL,
    'as a code_verifier with . and ~',
    CODE_VERIFIER,
    CODE_VERIFIER.slice(0, 20),
    true,
  ],

  [
    'a client secret',
    'with its prefix in uppercase',
    CLIENT_SECRET.toUpperCase(),
    OPAQUE_TOKEN.toUpperCase(),
    true,
  ],
  [
    'a client secret',
    'in fullwidth characters',
    fullwidth(CLIENT_SECRET),
    fullwidth(OPAQUE_TOKEN),
    true,
  ],
  [
    'a client secret',
    'with a zero-width space',
    withInvisible(CLIENT_SECRET, '\u200B'),
    OPAQUE_TOKEN.slice(9),
    true,
  ],
  [
    'a client secret',
    'as Basic credentials without the scheme',
    CLIENT_CREDENTIALS,
    CLIENT_CREDENTIALS.slice(-40),
    true,
  ],

  [
    'an Authorization header',
    'with its scheme in lowercase',
    `basic ${CLIENT_CREDENTIALS}`,
    CLIENT_CREDENTIALS.slice(-40),
    true,
  ],
  [
    'an Authorization header',
    'with its scheme in uppercase',
    `BEARER ${LONG_JWT}`,
    LONG_JWT_PAYLOAD,
    true,
  ],
  [
    'an Authorization header',
    'with a tab',
    `Basic\t${CLIENT_CREDENTIALS}`,
    CLIENT_CREDENTIALS.slice(-40),
    true,
  ],
  [
    'an Authorization header',
    'as a header line, with a short value',
    `Authorization: Bearer ${INTERACTION_UID}`,
    INTERACTION_UID,
    true,
  ],
  [
    'an Authorization header',
    'as a JSON property',
    `"authorization":"Basic ${INTERACTION_UID}"`,
    INTERACTION_UID,
    true,
  ],

  ['a password hash', 'without its first $', LONG_PASSWORD_HASH.slice(1), HASH_DIGEST, true],
  ['a password hash', 'percent-encoded', encodeURIComponent(LONG_PASSWORD_HASH), HASH_DIGEST, true],
  [
    'a password hash',
    'with a fullwidth $',
    LONG_PASSWORD_HASH.replaceAll('$', '＄'),
    HASH_DIGEST,
    true,
  ],

  [
    'a TOTP provisioning URI',
    'with its scheme in uppercase',
    TOTP_URI.replace('otpauth', 'OTPAUTH'),
    TOTP_SECRET,
    true,
  ],
  [
    'a TOTP provisioning URI',
    'with its secret in lowercase',
    TOTP_URI.replace(TOTP_SECRET, TOTP_LOWERCASE),
    TOTP_LOWERCASE,
    true,
  ],
  ['a TOTP provisioning URI', 'percent-encoded', encodeURIComponent(TOTP_URI), TOTP_SECRET, true],
  [
    'a TOTP provisioning URI',
    'reduced to its query',
    `?secret=${TOTP_LOWERCASE}&issuer=AuthBase`,
    TOTP_LOWERCASE,
    true,
  ],

  [
    'a raw cookie',
    'with spaces around =',
    `authbase_interaction = ${INTERACTION_UID}`,
    INTERACTION_UID,
    true,
  ],
  [
    'a raw cookie',
    'as a JSON property',
    `{"__Host-authbase_interaction":"${INTERACTION_UID}"}`,
    INTERACTION_UID,
    true,
  ],
  [
    'a raw cookie',
    'as a name and a value',
    `__Host-authbase_interaction: ${INTERACTION_UID}`,
    INTERACTION_UID,
    true,
  ],
  [
    'a raw cookie',
    'with a percent-encoded =',
    `__Secure-authbase_resume%3D${INTERACTION_UID}`,
    INTERACTION_UID,
    true,
  ],
  [
    'a raw cookie',
    'as its signature cookie',
    `__Host-authbase_interaction.sig=${INTERACTION_UID}`,
    INTERACTION_UID,
    true,
  ],

  ['a TOTP secret', 'in lowercase', TOTP_LOWERCASE, TOTP_LOWERCASE, true],
  [
    'a TOTP secret',
    'in mixed case',
    `${TOTP_SECRET.slice(0, 16)}${TOTP_LOWERCASE.slice(16)}`,
    TOTP_LOWERCASE.slice(16),
    true,
  ],
  [
    'a TOTP secret',
    'in groups of four, with spaces',
    grouped(TOTP_LOWERCASE, 4, ' '),
    grouped(TOTP_LOWERCASE, 4, ' ').slice(5),
    true,
  ],
  [
    'a TOTP secret',
    'in groups of four, with hyphens',
    grouped(TOTP_SECRET, 4, '-'),
    grouped(TOTP_SECRET, 4, '-').slice(5),
    true,
  ],
  [
    'a TOTP secret',
    'in groups of four, with no-break spaces',
    grouped(TOTP_SECRET, 4, '\u00A0'),
    TOTP_SECRET.slice(4, 8),
    true,
  ],
  [
    'a TOTP secret',
    'in groups of eight',
    grouped(TOTP_LOWERCASE, 8, ' '),
    grouped(TOTP_LOWERCASE, 8, ' ').slice(9),
    true,
  ],
  ['a TOTP secret', 'with padding', `${TOTP_LOWERCASE}======`, TOTP_LOWERCASE, true],
  ['a TOTP secret', 'after an underscore', `totp_${TOTP_LOWERCASE}`, TOTP_LOWERCASE, true],
  ['a TOTP secret', 'after a hyphen', `x-${TOTP_SECRET}`, TOTP_SECRET, true],
  [
    'a TOTP secret',
    'after a percent-encoded character',
    `secret%3D${TOTP_SECRET}`,
    TOTP_SECRET,
    true,
  ],
  [
    'a TOTP secret',
    'in fullwidth characters',
    fullwidth(TOTP_SECRET),
    fullwidth(TOTP_SECRET),
    true,
  ],
  [
    'a TOTP secret',
    'with a zero-width space',
    withInvisible(TOTP_SECRET, '\u200B'),
    TOTP_SECRET.slice(9),
    true,
  ],

  ['a TOTP code', 'with a space in the middle', '204 715', '204 715', false],
  ['a TOTP code', 'with a hyphen in the middle', '204-715', '204-715', false],
  ['a TOTP code', 'between quotes', `"${TOTP_CODE}"`, TOTP_CODE, false],
  ['a TOTP code', 'after a slash', `/${TOTP_CODE}`, TOTP_CODE, false],
  ['a TOTP code', 'in fullwidth digits', fullwidth(TOTP_CODE), fullwidth(TOTP_CODE), false],

  [
    'a recovery code',
    'in lowercase',
    RECOVERY_CODE.toLowerCase(),
    RECOVERY_CODE.toLowerCase(),
    false,
  ],
  [
    'a recovery code',
    'without its hyphen',
    RECOVERY_CODE.replace('-', ''),
    RECOVERY_CODE.replace('-', ''),
    false,
  ],
  [
    'a recovery code',
    'with a space for the hyphen',
    RECOVERY_CODE.replace('-', ' '),
    RECOVERY_CODE.replace('-', ' '),
    false,
  ],
  ['a recovery code', 'between quotes', `'${RECOVERY_CODE}'`, RECOVERY_CODE, false],
  [
    'a recovery code',
    'in fullwidth characters',
    fullwidth(RECOVERY_CODE),
    fullwidth(RECOVERY_CODE),
    false,
  ],
  [
    'a recovery code',
    'with the letters Crockford reads as digits',
    'AOB2C-D3E4L',
    'AOB2C-D3E4L',
    false,
  ],
];

/** JWK thumbprint (RFC 7638): SHA-256 in base64url, the very length of an opaque token. */
const THUMBPRINT = base64url(Uint8Array.from({ length: 32 }, (_, index) => (index * 91 + 5) % 256));
const ALPHANUMERIC_43 = 'scope0123456789'.repeat(3).slice(0, 43);

/**
 * Properties whose value is chosen outside AuthBase: by whoever sends the request, or by the
 * relying party AuthBase calls. `withValue` builds the metadata of the event around a text.
 */
const OUTSIDE_VALUES: readonly (readonly [
  AuditEventType,
  string,
  (text: string) => Record<string, unknown>,
])[] = [
  [
    'oidc.authorize_granted',
    'scopes',
    (text) => ({ ...validMetadata['oidc.authorize_granted'], scopes: ['openid', text] }),
  ],
  [
    'oidc.authorize_granted',
    'prompt',
    (text) => ({ ...validMetadata['oidc.authorize_granted'], prompt: text }),
  ],
  ['oidc.authorize_denied', 'error', (text) => ({ error: text, scopes: ['openid'] })],
  ['oidc.authorize_denied', 'scopes', (text) => ({ error: 'invalid_scope', scopes: [text] })],
  ['oidc.code_exchanged', 'scopes', (text) => ({ scopes: [text], issuedRefreshToken: false })],
  ['oidc.token_refreshed', 'scopes', (text) => ({ familyId: USER_ID, scopes: [text] })],
  ['oidc.token_revoked', 'tokenTypeHint', (text) => ({ tokenTypeHint: text })],
  [
    'oidc.backchannel_logout_failed',
    'errorCode',
    (text) => ({ statusCode: 999, errorCode: text, attempt: 1 }),
  ],
  ['consent.granted', 'scopes', (text) => ({ scopes: [text], implicit: false })],
  [
    'consent.updated',
    'addedScopes',
    (text) => ({ scopes: ['openid', text], addedScopes: [text], implicit: false }),
  ],
  ['admin.access_denied', 'path', (text) => ({ path: text, reason: 'insufficient_role' })],
  [
    'admin.access_denied',
    'path segment',
    (text) => ({ path: `/api/v1/admin/clients/${text}`, reason: 'insufficient_role' }),
  ],
  [
    'admin.jwks_key_revoked',
    'reason',
    (text) => ({ ...validMetadata['admin.jwks_key_revoked'], reason: text }),
  ],
];

/** Texts a caller can send, beyond the secrets above. */
const HOSTILE_TEXTS = [
  '',
  ' ',
  ALPHANUMERIC_43,
  THUMBPRINT,
  'x'.repeat(10_000),
  `${'a'.repeat(600)} ${OPAQUE_TOKEN}`,
  `/admin?next=${OPAQUE_TOKEN}#${OPAQUE_TOKEN}`,
  'nul\u0000byte',
  'lone\uD800surrogate',
  `${'é'.repeat(495)}😀😀😀😀`,
  'quote " backslash \\ newline \n tab \t',
  '<script>alert(1)</script>',
  `x${JWT}`,
  `${JWT}.${JWT}`,
  'not_a_token_type',
];

/** What PostgreSQL `jsonb` refuses in a string: U+0000 and a surrogate without its pair. */
function isStorable(value: string): boolean {
  return !value.includes('\u0000') && !/\p{Cs}/u.test(value);
}

function strings(value: unknown): string[] {
  if (typeof value === 'string') {
    return [value];
  }
  if (typeof value === 'object' && value !== null) {
    return Object.values(value).flatMap(strings);
  }
  return [];
}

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
    ['auth.login_failed', { reason: 'locked' }],
    ['auth.account_locked', { failedAttempts: 10 }],
    ['oidc.authorize_denied', { scopes: ['openid'] }],
    ['account.recovery_codes_regenerated', { count: 8 }],
    ['account.mfa_enabled', { type: 'sms' }],
    ['account.profile_updated', { changedFields: ['role'] }],
    ['admin.access_denied', { path: '/admin', reason: 'not_an_admin' }],
    ['oidc.backchannel_logout_failed', { statusCode: 1000, errorCode: 'ETIMEDOUT', attempt: 1 }],
    ['admin.client_updated', { clientType: 'public', changedFields: ['clientSecret'] }],
    ['admin.client_secret_rotated', { gracePeriodHours: 25 }],
    ['admin.jwks_key_created', { kid: 'k1', algorithm: 'HS256', toStatus: 'next' }],
  ] as const)('%s rejects %j', (event, metadata) => {
    expect(() => parseAuditMetadata(event, metadata)).toThrow();
  });

  it('does not distinguish an unknown email from a wrong password (SEC-13)', () => {
    const reasons = AUDIT_EVENT_METADATA_SCHEMAS['auth.login_failed'].shape.reason.options;
    expect(reasons).toEqual(['invalid_credentials', 'inactive_status', 'account_locked']);
  });

  it('records a login attempt during a lockout as account_locked (A26)', () => {
    expect(parseAuditMetadata('auth.login_failed', { reason: 'account_locked' })).toEqual({
      reason: 'account_locked',
    });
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

  it.each(SECRET_VALUES)('recognizes and redacts %s', (_label, value, secret) => {
    expect(looksLikeSecret(value)).toBe(true);
    expect(redactSecrets(value)).toContain(AUDIT_REDACTED);
    expect(redactSecrets(value)).not.toContain(secret);
  });

  it.each(SECRETS_FOUND_WITHIN_TEXT)('redacts %s surrounded by text', (_label, value, secret) => {
    const redacted = redactSecrets(`leaked: ${value} !`);
    expect(redacted).not.toContain(secret);
    expect(redacted.startsWith(`leaked: ${AUDIT_REDACTED}`)).toBe(true);
    expect(redacted.endsWith(' !')).toBe(true);
  });

  it.each(SECRET_VALUES)(
    'never records %s, in any property of any event',
    (label, value, secret) => {
      const isFoundWithinText = SECRETS_FOUND_WITHIN_TEXT.some(([found]) => found === label);
      const candidates = [value, [value], ['openid', value]];
      for (const event of events) {
        const schema = AUDIT_EVENT_METADATA_SCHEMAS[event];
        for (const name of Object.keys(schema.shape)) {
          if (IDENTIFIERS.includes(name) && SHARED_WITH_IDENTIFIERS.includes(label)) {
            continue;
          }
          for (const candidate of isFoundWithinText
            ? [...candidates, `leaked: ${value} !`]
            : candidates) {
            const result = schema.safeParse({ ...validMetadata[event], [name]: candidate });
            const recorded = result.success ? JSON.stringify(result.data) : '';
            expect(recorded, `${event}.${name}`).not.toContain(secret);
          }
        }
      }
    },
  );

  it.each(SECRET_WRITINGS)('recognizes %s %s', (_shape, _writing, value, secret, withinText) => {
    expect(looksLikeSecret(value)).toBe(true);
    expect(redactSecrets(value)).not.toContain(secret);
    expect(redactSecrets(redactSecrets(value))).toBe(redactSecrets(value));
    if (withinText) {
      const redacted = redactSecrets(`leaked: ${value} !`);
      expect(redacted).not.toContain(secret);
      expect(redacted.startsWith('leaked: ')).toBe(true);
      expect(redacted.endsWith(' !')).toBe(true);
    }
  });

  it.each(SECRET_WRITINGS)(
    'never records %s %s, in any property of any event',
    (shape, _writing, value, secret, withinText) => {
      const candidates = [value, [value], ['openid', value]];
      for (const event of events) {
        const schema = AUDIT_EVENT_METADATA_SCHEMAS[event];
        for (const name of Object.keys(schema.shape)) {
          if (IDENTIFIERS.includes(name) && SHARED_WITH_IDENTIFIERS.includes(shape)) {
            continue;
          }
          for (const candidate of withinText ? [...candidates, `leaked: ${value} !`] : candidates) {
            const result = schema.safeParse({ ...validMetadata[event], [name]: candidate });
            const recorded = result.success ? JSON.stringify(result.data) : '';
            expect(recorded, `${event}.${name}`).not.toContain(secret);
          }
        }
      }
    },
  );

  it('redacts a lowercase TOTP secret sent as an unsupported scope', () => {
    const denied = { error: 'invalid_scope', scopes: ['openid', TOTP_LOWERCASE] };
    expect(parseAuditMetadata('oidc.authorize_denied', denied)).toEqual({
      error: 'invalid_scope',
      scopes: ['openid', AUDIT_REDACTED],
    });
  });

  it('redacts a run of 43 token characters or more as a whole, dots included', () => {
    expect(redactSecrets(`x${JWT}`)).toBe(AUDIT_REDACTED);
    expect(redactSecrets(`${JWT}.${OPAQUE_TOKEN}`)).toBe(AUDIT_REDACTED);
    expect(redactSecrets(`${OPAQUE_TOKEN}.${OPAQUE_TOKEN}`)).toBe(AUDIT_REDACTED);
    expect(redactSecrets(CODE_VERIFIER)).toBe(AUDIT_REDACTED);
    expect(redactSecrets(`${'a'.repeat(21)}.${'b'.repeat(21)}`)).toBe(AUDIT_REDACTED);
    expect(redactSecrets(`${'a'.repeat(21)}.${'b'.repeat(20)}`)).not.toContain(AUDIT_REDACTED);
  });

  it('keeps the dots that end a sentence, and a line made of punctuation', () => {
    expect(redactSecrets(`Thumbprint ${OPAQUE_TOKEN}.`)).toBe(`Thumbprint ${AUDIT_REDACTED}.`);
    expect(redactSecrets(`${OPAQUE_TOKEN}...`)).toBe(`${AUDIT_REDACTED}...`);
    expect(redactSecrets(`${OPAQUE_TOKEN.slice(0, 42)}.`)).toBe(AUDIT_REDACTED);
    for (const line of ['-'.repeat(60), '.'.repeat(60), '~'.repeat(60), '_'.repeat(60)]) {
      expect(redactSecrets(line)).toBe(line);
    }
  });

  it('redacts a JWT shorter than 43 characters, and a JWT in a public identifier', () => {
    const unsigned = `${base64url(JSON.stringify({ alg: 'none' }))}.${base64url('{}')}.`;
    expect(unsigned.length).toBeLessThan(43);
    expect(redactSecrets(`x${unsigned}`)).toBe(AUDIT_REDACTED);
    expect(redactSecrets(`see ${unsigned}`)).toBe(`see ${AUDIT_REDACTED}`);
    const created = { kid: `x${JWT}`, algorithm: 'RS256', toStatus: 'next' };
    expect(AUDIT_EVENT_METADATA_SCHEMAS['admin.jwks_key_created'].safeParse(created).success).toBe(
      false,
    );
  });

  it('returns the plain writing of a text only when it reveals a secret', () => {
    expect(redactSecrets(`ﬁnal ${fullwidth(CLIENT_SECRET)}`)).toBe(`final ${AUDIT_REDACTED}`);
    expect(redactSecrets(withInvisible(`see ${OPAQUE_TOKEN}`, '\u200B'))).toBe(
      `see ${AUDIT_REDACTED}`,
    );
    for (const value of [
      'ﬁnal rotation',
      'ｒｏｔａｔｉｏｎ',
      'soft\u00ADhyphen',
      '❤️ rotation',
      'x²',
    ]) {
      expect(redactSecrets(value)).toBe(value);
    }
    expect(redactSecrets(`ﬁnal ${CLIENT_SECRET}`)).toBe(`ﬁnal ${AUDIT_REDACTED}`);
  });

  /**
   * The plain writing can hide a secret as well as reveal one: a character that becomes a letter
   * or a digit, or an invisible one that disappears, glues what follows to a TOTP secret, which
   * then has 33 characters. A secret found in one writing stays redacted in the other.
   */
  it.each([
    ['a superscript digit', '\u00B2'],
    ['a fullwidth letter', 'ｘ'],
    ['a zero-width space and a letter', '\u200Bx'],
    ['a soft hyphen and a digit', '\u00AD7'],
  ])('redacts a secret as written even when %s hides it in the plain writing', (_label, glue) => {
    const hidden = `${TOTP_SECRET}${glue}`;
    expect(redactSecrets(hidden)).not.toContain(TOTP_SECRET);
    for (const revealedInPlainWriting of [
      fullwidth(CLIENT_SECRET),
      fullwidth(TOTP_LOWERCASE),
      withInvisible(OPAQUE_TOKEN, '\u200B'),
      fullwidth(LONG_JWT),
    ]) {
      for (const text of [
        `${hidden} ${revealedInPlainWriting}`,
        `${revealedInPlainWriting} ${hidden}`,
        `${Array.from(glue).reverse().join('')}${TOTP_SECRET} ${revealedInPlainWriting}`,
      ]) {
        const redacted = redactSecrets(text);
        expect(redacted).not.toContain(TOTP_SECRET);
        expect(redacted).not.toContain(OPAQUE_TOKEN.slice(9));
        expect(redacted).not.toContain(fullwidth(OPAQUE_TOKEN));
        expect(redacted).not.toContain(TOTP_LOWERCASE);
        expect(redacted).not.toContain(LONG_JWT_PAYLOAD);
        expect(redactSecrets(redacted)).toBe(redacted);
      }
    }
  });

  it('redacts with a secret the token characters glued to it', () => {
    expect(redactSecrets(`totp_${TOTP_LOWERCASE}`)).toBe(AUDIT_REDACTED);
    expect(redactSecrets(`${TOTP_SECRET}-v2`)).toBe(AUDIT_REDACTED);
    expect(redactSecrets(`(${TOTP_SECRET})...`)).toBe(`(${AUDIT_REDACTED})...`);
    expect(redactSecrets(`${TOTP_SECRET}======`)).toBe(`${AUDIT_REDACTED}======`);
    // A client secret cut by an invisible character: its end would have 41 characters.
    expect(redactSecrets(`see ${withInvisible(CLIENT_SECRET, '\u200B')}.`)).toBe(
      `see ${AUDIT_REDACTED}.`,
    );
  });

  it('keeps, by design, what it cannot tell from an ordinary text', () => {
    const standardBase64 = Buffer.from(
      Uint8Array.from({ length: 32 }, (_, index) => 248 + (index % 8)),
    ).toString('base64');
    for (const value of [
      `code ${TOTP_CODE} refused`,
      `code ${RECOVERY_CODE} used`,
      'ABCDEFGHJK',
      standardBase64,
      encodeURIComponent(encodeURIComponent(PASSWORD_HASH)),
      `${OPAQUE_TOKEN.slice(0, 21)} ${OPAQUE_TOKEN.slice(21)}`,
      'c0ffee'.repeat(7).slice(0, 40),
      `__HOST-AUTHBASE_INTERACTION=${INTERACTION_UID}`,
    ]) {
      expect(redactSecrets(value), value).toBe(value);
    }
  });

  it('keeps ordinary values', () => {
    for (const value of [
      'Suspected compromise of the signing host.',
      'Rotation planifiée du 25 décembre 2026',
      'Basic hygiene: the key is rotated every 90 days',
      'Bearer tokens signed by this key were exposed',
      'Ticket INC-204512, state-reset after the breach',
      USER_ID,
      'key-2026-12',
      '/api/v1/admin/clients/019b54a8-2c3d-7e10-9a4b-8f12c3d4e5f7/rotate-secret',
      '/.well-known/openid-configuration',
      '/admin/statements',
      '/admin/token-reset',
      'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
      'ECONNRESET',
      'statements',
      'write-email',
      '555-1234',
      'v1.2.3',
      'authorization: revoked by the security team',
      'AUTHBASE_ISSUER=https://auth.example.com was wrong',
      'the authbase_sid cookie was rotated',
      'argon2id is the algorithm of SEC-03',
      'https://www.googleapis.com/auth/admin.directory.user.readonly',
      'api://3f2a9c1b-7e4d-5a6f-8b9c-0d1e2f3a4b5c/access_as_user',
      // 32 and 40 hexadecimal characters: identifier without hyphens, digest of a commit.
      `trace ${'4bf92f35'.repeat(4)}`,
      `commit ${'3f2a9c1b7e'.repeat(4)}`,
      'ab_k_20261225_a1B2c3D4e5F6',
      'ab_cli_0123456789abcdefghijklmn',
      AUDIT_REDACTED,
      AUDIT_TRUNCATED,
    ]) {
      expect(looksLikeSecret(value), value).toBe(false);
      expect(redactSecrets(value)).toBe(value);
    }
  });

  it('redacts in a time proportional to the length of the text', () => {
    const units = [
      'eyJ',
      'eyJaaaaaaaa.',
      'basic ',
      'bearer  ',
      'authbase_a',
      'authbase_a ',
      'otpauth:/',
      'otpauth%3A%2F',
      '$argon',
      '%24argon2',
      'authorization: ',
      'abcd ',
      'abcdefgh-',
      '[REDACTE',
      'a[REDACTED]',
      '%FF%41',
      '%3',
      '.',
      '"',
      '\u200B',
      'ａ',
    ];
    const started = performance.now();
    for (const unit of units) {
      const text = unit.repeat(Math.ceil(200_000 / unit.length));
      redactSecrets(text);
      parseAuditMetadata('admin.access_denied', { path: `/${text}`, reason: 'mfa_required' });
    }
    expect(performance.now() - started).toBeLessThan(2000);
  });
});

describe('a value chosen outside AuthBase cannot keep an event out of the log', () => {
  const texts = [...SECRET_VALUES.map(([, value]) => value), ...HOSTILE_TEXTS];

  it.each(OUTSIDE_VALUES)('%s accepts any text as %s', (event, _property, withValue) => {
    for (const text of texts) {
      const result = AUDIT_EVENT_METADATA_SCHEMAS[event].safeParse(withValue(text));
      expect(result.success, JSON.stringify(text.slice(0, 80))).toBe(true);
    }
  });

  it.each(OUTSIDE_VALUES)('%s records a storable, bounded %s', (event, _property, withValue) => {
    for (const text of texts) {
      const recorded = parseAuditMetadata(event, withValue(text));
      for (const value of strings(recorded)) {
        expect(isStorable(value), JSON.stringify(value.slice(0, 80))).toBe(true);
        expect(value.length).toBeLessThanOrEqual(512);
      }
      expect(parseAuditMetadata(event, recorded)).toEqual(recorded);
    }
  });

  it('records an authorization refused for a scope of 43 alphanumeric characters', () => {
    const denied = { error: 'invalid_scope', scopes: ['openid', ALPHANUMERIC_43] };
    expect(parseAuditMetadata('oidc.authorize_denied', denied)).toEqual({
      error: 'invalid_scope',
      scopes: ['openid', AUDIT_REDACTED],
    });
  });

  it('records a denied access to a path with a segment of 43 characters', () => {
    const denied = { path: `/admin/${ALPHANUMERIC_43}/keys`, reason: 'insufficient_role' };
    expect(parseAuditMetadata('admin.access_denied', denied)).toEqual({
      path: `/admin/${AUDIT_REDACTED}/keys`,
      reason: 'insufficient_role',
    });
  });

  it('records requested scopes that are not supported, within bounds', () => {
    const parse = (scopes: string[]) =>
      parseAuditMetadata('oidc.authorize_denied', { error: 'invalid_scope', scopes }).scopes;
    expect(parse(['openid', 'unknown:scope', 'https://api.example.com/read'])).toEqual([
      'openid',
      'unknown:scope',
      'https://api.example.com/read',
    ]);
    expect(parse(['s'.repeat(129), 'caf\u00E9', 'a"b', '', '123456'])).toEqual(
      Array.from({ length: 5 }, () => AUDIT_REDACTED),
    );
    const many = Array.from({ length: 200 }, (_, index) => `scope:${index}`);
    expect(parse(many)).toEqual([...many.slice(0, 63), AUDIT_TRUNCATED]);
    expect(parse(many.slice(0, 64))).toEqual(many.slice(0, 64));
  });

  it('records the path of a denied access without its query string, within bounds', () => {
    const parse = (path: string) =>
      parseAuditMetadata('admin.access_denied', { path, reason: 'insufficient_role' }).path;
    expect(parse('/admin?token=abc')).toBe('/admin');
    expect(parse(`/admin/clients#${OPAQUE_TOKEN}`)).toBe('/admin/clients');
    expect(parse('/admin/with space')).toBe('/admin/with space');
    const long = parse(`/admin/${'segment/'.repeat(100)}`);
    expect(long).toHaveLength(512);
    expect(long.endsWith(AUDIT_TRUNCATED)).toBe(true);
    expect(isStorable(parse(`/${'é'.repeat(500)}😀😀😀😀😀😀`))).toBe(true);
  });

  it('redacts a secret that is a segment of the path, or that percent-encoding hides', () => {
    const parse = (path: string) =>
      parseAuditMetadata('admin.access_denied', { path, reason: 'insufficient_role' }).path;
    const redactedSegment = `/admin/${AUDIT_REDACTED}/keys`;
    for (const segment of [
      TOTP_CODE,
      RECOVERY_CODE,
      RECOVERY_CODE.toLowerCase(),
      RECOVERY_CODE.replace('-', ''),
      fullwidth(TOTP_CODE),
      TOTP_LOWERCASE,
      grouped(TOTP_LOWERCASE, 4, '-'),
      CODE_VERIFIER,
    ]) {
      expect(parse(`/admin/${segment}/keys`), segment).toBe(redactedSegment);
    }
    expect(parse(`/admin/${RECOVERY_CODE.replace('-', '%20')}/keys`)).toBe(redactedSegment);
    expect(parse(`/admin/${grouped(TOTP_SECRET, 4, '%20')}/keys`)).toBe(redactedSegment);
    // An escape that cannot be decoded does not protect the rest of the path.
    expect(parse(`/%zz/%FF/admin/${RECOVERY_CODE.replace('-', '%20')}/keys`)).toBe(
      `/%zz/%FF/admin/${AUDIT_REDACTED}/keys`,
    );
    expect(parse(`/admin/%FF%20${grouped(TOTP_SECRET, 4, '%20')}`)).toBe(
      `/admin/%FF ${AUDIT_REDACTED}`,
    );
    expect(parse(`/admin/${encodeURIComponent(TOTP_URI)}`)).toBe(`/admin/${AUDIT_REDACTED}`);
    expect(parse(`/admin/${encodeURIComponent(PASSWORD_HASH)}`)).toBe(`/admin/${AUDIT_REDACTED}`);
    expect(parse(`/admin/${fullwidth(CLIENT_SECRET)}/keys`)).toBe(redactedSegment);
    expect(parse(`/admin/${encodeURIComponent(fullwidth(CLIENT_SECRET))}/keys`)).toBe(
      redactedSegment,
    );
  });

  it('redacts a secret of the path as received even when decoding hides it', () => {
    const parse = (path: string) =>
      parseAuditMetadata('admin.access_denied', { path, reason: 'insufficient_role' }).path;
    // `%41` is a letter: decoded, the TOTP secret has 33 characters.
    const hidden = `${TOTP_SECRET}%41`;
    expect(parse(`/admin/${hidden}`)).not.toContain(TOTP_SECRET);
    for (const revealedByDecoding of [
      RECOVERY_CODE.replace('-', '%20'),
      grouped(TOTP_LOWERCASE, 4, '%20'),
      encodeURIComponent(fullwidth(CLIENT_SECRET)),
    ]) {
      for (const path of [
        `/admin/${hidden}/${revealedByDecoding}`,
        `/admin/${revealedByDecoding}/${hidden}`,
      ]) {
        const recorded = parse(path);
        expect(recorded, path).not.toContain(TOTP_SECRET);
        expect(recorded, path).not.toContain(TOTP_LOWERCASE.slice(0, 4));
        expect(recorded, path).not.toContain(RECOVERY_CODE.slice(0, 5));
        expect(recorded, path).not.toContain(OPAQUE_TOKEN.slice(0, 20));
      }
    }
  });

  it('records a path as received when decoding it reveals no secret', () => {
    const parse = (path: string) =>
      parseAuditMetadata('admin.access_denied', { path, reason: 'insufficient_role' }).path;
    for (const path of [
      '/admin/caf%C3%A9/keys',
      '/admin/a%2Fb',
      '/admin/100%',
      '/admin/%E0%A4%A',
      '/admin/%00',
      '/admin/statements',
      '/admin/token-reset',
      `/admin/users/${USER_ID}/sessions`,
      '/admin/jwks/ab_k_20261225_a1B2c3D4e5F6',
      '/.well-known/openid-configuration',
    ]) {
      expect(parse(path), path).toBe(path);
    }
  });

  it('records only the prompt values of OpenID Connect', () => {
    const parse = (prompt: string) =>
      parseAuditMetadata('oidc.authorize_granted', {
        ...validMetadata['oidc.authorize_granted'],
        prompt,
      }).prompt;
    expect(parse('login consent')).toBe('login consent');
    expect(parse(' none ')).toBe('none');
    expect(parse(`login ${CLIENT_SECRET}`)).toBe(`login ${AUDIT_REDACTED}`);
    expect(parse('a b c d e f g h')?.split(' ')).toHaveLength(4);
  });

  it('ignores a token type hint it does not know, as RFC 7009 allows', () => {
    expect(parseAuditMetadata('oidc.token_revoked', { tokenTypeHint: 'access_token' })).toEqual({
      tokenTypeHint: 'access_token',
    });
    for (const tokenTypeHint of ['id_token', OPAQUE_TOKEN, '']) {
      const recorded = parseAuditMetadata('oidc.token_revoked', { tokenTypeHint });
      expect(JSON.stringify(recorded)).toBe('{}');
    }
  });

  it('records what a relying party answers to a back-channel logout', () => {
    const parse = (errorCode: string, statusCode = 502) =>
      parseAuditMetadata('oidc.backchannel_logout_failed', { statusCode, errorCode, attempt: 2 });
    for (const errorCode of ['ETIMEDOUT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'HTTP_502']) {
      expect(parse(errorCode).errorCode).toBe(errorCode);
    }
    expect(parse('ERR_SSL_TLSV1_BAD_CERTIFICATE_STATUS_RESPONSE').errorCode).toBe(AUDIT_REDACTED);
    expect(parse('socket hang up').errorCode).toBe('socket hang up');
    const cut = parse('connect ECONNREFUSED '.repeat(10)).errorCode;
    expect(cut).toHaveLength(64);
    expect(cut.endsWith(AUDIT_TRUNCATED)).toBe(true);
    expect(parse(`x${JWT}`).errorCode).toBe(AUDIT_REDACTED);
    expect(parse(CLIENT_SECRET).errorCode).toBe(AUDIT_REDACTED);
    expect(parse('ECONNRESET', 999).statusCode).toBe(999);
    expect(
      parseAuditMetadata('oidc.backchannel_logout_sent', { statusCode: 299, attempt: 1 }),
    ).toEqual({ statusCode: 299, attempt: 1 });
  });

  it('cuts a free text after redacting it, never through a secret', () => {
    const parse = (reason: string) =>
      parseAuditMetadata('admin.jwks_key_revoked', {
        ...validMetadata['admin.jwks_key_revoked'],
        reason,
      }).reason;
    const cut = parse(`${'a '.repeat(240)}${OPAQUE_TOKEN} ${'b '.repeat(40)}`);
    expect(cut).toHaveLength(500);
    expect(cut?.endsWith(AUDIT_TRUNCATED)).toBe(true);
    expect(cut).not.toContain(OPAQUE_TOKEN.slice(0, 8));
    expect(parse(`Leaked by ${CLIENT_SECRET}, see ${JWT}.`)).toBe(
      `Leaked by ${AUDIT_REDACTED}, see ${AUDIT_REDACTED}.`,
    );
  });

  it('still throws for a defect of the calling code', () => {
    for (const [event, metadata] of [
      ['oidc.authorize_denied', { error: 'invalid_scope', scopes: 'openid profile' }],
      ['oidc.authorize_denied', { error: 400 }],
      ['oidc.authorize_denied', { error: 'invalid_scope', scopes: ['openid', 42] }],
      ['admin.access_denied', { reason: 'insufficient_role' }],
      ['admin.access_denied', { path: ['/admin'], reason: 'insufficient_role' }],
      ['admin.jwks_key_revoked', { ...validMetadata['admin.jwks_key_revoked'], reason: 42 }],
      ['admin.jwks_key_revoked', { ...validMetadata['admin.jwks_key_revoked'], kid: 'a b' }],
      ['oidc.backchannel_logout_failed', { errorCode: null, attempt: 1 }],
    ] as const) {
      expect(() => parseAuditMetadata(event, metadata), JSON.stringify(metadata)).toThrow();
    }
  });
});

describe('error code of a refused authorization (specification, sections 3.1 and 4.4)', () => {
  const recorded = (error: unknown) => parseAuditMetadata('oidc.authorize_denied', { error }).error;

  it('lists the fifteen codes /oauth/authorize answers with (ADR-0004, E8)', () => {
    expect([...AUTHORIZE_ERRORS].sort()).toEqual(
      [
        'invalid_request',
        'invalid_client',
        'invalid_redirect_uri',
        'access_denied',
        'unsupported_response_type',
        'unsupported_response_mode',
        'invalid_scope',
        'invalid_target',
        'login_required',
        'consent_required',
        'interaction_required',
        'request_not_supported',
        'request_uri_not_supported',
        'registration_not_supported',
        'server_error',
      ].sort(),
    );
    expect(new Set(AUTHORIZE_ERRORS).size).toBe(15);
    expect(AUTHORIZE_ERRORS).not.toContain('unauthorized_client');
  });

  it('closes the recorded list on these codes and the fallback value', () => {
    expect(AUTHORIZE_ERROR_OTHER).toBe('other');
    expect(AUTHORIZE_DENIED_ERRORS).toEqual([...AUTHORIZE_ERRORS, 'other']);
    const error = AUDIT_EVENT_METADATA_SCHEMAS['oidc.authorize_denied'].shape.error;
    expect(error.out.options).toEqual([...AUTHORIZE_DENIED_ERRORS]);
    const fallback: AuthorizeDeniedError = recorded('temporarily_unavailable');
    expect(fallback).toBe(AUTHORIZE_ERROR_OTHER);
  });

  it.each(AUTHORIZE_ERRORS)('keeps the code %s', (code) => {
    expect(recorded(code)).toBe(code);
    expect(
      parseAuditMetadata('oidc.authorize_denied', { error: code, scopes: ['openid'] }),
    ).toEqual({ error: code, scopes: ['openid'] });
  });

  it('keeps the fallback value when it is recorded again', () => {
    expect(recorded(AUTHORIZE_ERROR_OTHER)).toBe('other');
  });

  it.each([
    ['a code of another endpoint', 'unauthorized_client'],
    ['a code the list does not have', 'temporarily_unavailable'],
    ['a code in another case', 'Invalid_Request'],
    ['a code with spaces around it', ' invalid_request '],
    ['a code in fullwidth characters', fullwidth('invalid_request')],
    ['a code with an invisible character', withInvisible('invalid_request', '\u200B')],
    ['two codes', 'invalid_request invalid_scope'],
    ['an empty string', ''],
    ['a sentence', 'user entered the password hunter2'],
    ['the name of a property of Object.prototype', 'constructor'],
    ['a text of 10 000 characters', 'x'.repeat(10_000)],
    ['a text PostgreSQL refuses', 'nul\u0000byte lone\uD800surrogate'],
  ])('records %s as other', (_label, code) => {
    expect(recorded(code)).toBe('other');
  });

  it.each(SECRET_VALUES)('records %s as other, whole or within a code', (_label, value) => {
    expect(recorded(value)).toBe('other');
    expect(recorded(`invalid_request ${value}`)).toBe('other');
    expect(recorded(`invalid_request_${value}`)).toBe('other');
  });

  it.each([
    ['a number', 400],
    ['a boolean', true],
    ['null', null],
    ['a missing value', undefined],
    ['a list of codes', ['invalid_request']],
    ['an object', { error: 'invalid_request' }],
    ['a String object', Object('invalid_request') as unknown],
  ])('refuses %s, a defect of the calling code', (_label, error) => {
    expect(() => parseAuditMetadata('oidc.authorize_denied', { error })).toThrow();
  });

  it('records the seven codes of the engine the list of version 1.1.0 refused', () => {
    for (const code of [
      'invalid_client',
      'invalid_redirect_uri',
      'invalid_target',
      'unsupported_response_mode',
      'request_not_supported',
      'request_uri_not_supported',
      'registration_not_supported',
    ]) {
      expect(parseAuditMetadata('oidc.authorize_denied', { error: code })).toEqual({ error: code });
    }
  });
});

describe('metadata to store: the type of what parseAuditMetadata returns', () => {
  /**
   * Stands for the code that inserts into `audit_logs`. `NoInfer` keeps the event of the metadata
   * out of the inference of `Event`, which would otherwise widen to accept it.
   */
  function store<Event extends AuditEventType>(
    eventType: Event,
    metadata: NoInfer<StorableAuditMetadata<Event>>,
  ): { eventType: Event; metadata: AuditEventMetadata<Event> } {
    return { eventType, metadata };
  }

  it('is accepted by the code that stores, and read as the metadata of the event', () => {
    const argument = { error: 'invalid_scope', scopes: ['openid', ALPHANUMERIC_43] };
    const returned = parseAuditMetadata('oidc.authorize_denied', argument);
    expectTypeOf(returned).toEqualTypeOf<StorableAuditMetadata<'oidc.authorize_denied'>>();
    expectTypeOf(returned).toExtend<AuditEventMetadata<'oidc.authorize_denied'>>();
    expectTypeOf(returned).toExtend<StorableAuditMetadata>();
    expectTypeOf(returned.error).toEqualTypeOf<AuthorizeDeniedError>();
    expect(store('oidc.authorize_denied', returned).metadata).toEqual({
      error: 'invalid_scope',
      scopes: ['openid', AUDIT_REDACTED],
    });
  });

  it('refuses the object that was validated in place of the one that was returned', () => {
    const argument: AuditEventMetadata<'oidc.authorize_denied'> = {
      error: 'invalid_scope',
      scopes: ['openid', ALPHANUMERIC_43],
    };
    expectTypeOf(argument).not.toExtend<StorableAuditMetadata<'oidc.authorize_denied'>>();
    expectTypeOf(argument).not.toExtend<StorableAuditMetadata>();
    // @ts-expect-error The argument of parseAuditMetadata is not the object to store.
    const stored = store('oidc.authorize_denied', argument);
    expect(stored.metadata.scopes).toContain(ALPHANUMERIC_43);
  });

  it('refuses the metadata of another event, even of the same shape', () => {
    const verified = parseAuditMetadata('auth.email_verified', {});
    expectTypeOf(verified).not.toExtend<StorableAuditMetadata<'auth.password_reset_requested'>>();
    // @ts-expect-error The metadata was validated for another event.
    const stored = store('auth.password_reset_requested', verified);
    expect(stored.metadata).toEqual({});
  });

  it('adds nothing to the object that is stored', () => {
    for (const event of events) {
      const returned = parseAuditMetadata(event, validMetadata[event]);
      expect(Reflect.ownKeys(returned)).toEqual(Object.keys(validMetadata[event]));
      expect(JSON.parse(JSON.stringify(returned))).toEqual(validMetadata[event]);
    }
  });
});

describe('public identifiers are recorded as they are', () => {
  it('keeps a key identifier as long as an opaque token', () => {
    for (const kid of ['ab_k_20261225_a1B2c3D4e5F6', THUMBPRINT, 'a'.repeat(64), 'k'.repeat(128)]) {
      expect(KeyIdSchema.parse(kid)).toBe(kid);
      const created = { kid, algorithm: 'RS256', toStatus: 'next' } as const;
      expect(parseAuditMetadata('admin.jwks_key_created', created)).toEqual(created);
    }
  });

  it('keeps a key identifier shaped like a code, which only counts in a free text', () => {
    for (const kid of ['123456', 'A1B2C-D3E4F', TOTP_SECRET]) {
      const created = { kid, algorithm: 'ES256', toStatus: 'next' } as const;
      expect(parseAuditMetadata('admin.jwks_key_created', created)).toEqual(created);
    }
  });

  it('keeps every scope AuthBase supports', () => {
    const granted = { ...validMetadata['oidc.authorize_granted'], scopes: [...SCOPES] };
    expect(parseAuditMetadata('oidc.authorize_granted', granted)).toEqual(granted);
    const consent = { scopes: [...SCOPES], addedScopes: ['offline_access'], implicit: false };
    expect(parseAuditMetadata('consent.updated', consent)).toEqual(consent);
  });

  it('accepts a client identifier of any length up to 128', () => {
    for (const clientId of ['demo-app-1', THUMBPRINT, 'c'.repeat(128)]) {
      expect(ClientIdSchema.parse(clientId)).toBe(clientId);
    }
  });

  it('accepts a revocation reason that quotes a thumbprint, and records the key by its kid', () => {
    const reason = `Compromised key, thumbprint ${THUMBPRINT}.`;
    expect(RevokeSigningKeyRequestSchema.parse({ reason })).toEqual({ reason });
    const revoked = { ...validMetadata['admin.jwks_key_revoked'], kid: THUMBPRINT, reason };
    expect(parseAuditMetadata('admin.jwks_key_revoked', revoked)).toEqual({
      ...revoked,
      reason: `Compromised key, thumbprint ${AUDIT_REDACTED}.`,
    });
  });

  it('never refuses a revocation reason for its content', () => {
    for (const [, value] of SECRET_VALUES) {
      expect(RevokeSigningKeyRequestSchema.safeParse({ reason: value }).success).toBe(true);
    }
  });

  it('still redacts a client secret recorded as an identifier', () => {
    const created = { kid: CLIENT_SECRET, algorithm: 'RS256', toStatus: 'next' };
    expect(JSON.stringify(parseAuditMetadata('admin.jwks_key_created', created))).not.toContain(
      OPAQUE_TOKEN,
    );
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
