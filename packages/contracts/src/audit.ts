import { z } from 'zod';

import {
  AmrSchema,
  ClientIdSchema,
  ClientMutableFieldSchema,
  ClientTypeSchema,
  KeyIdSchema,
  SigningAlgorithmSchema,
  SigningKeyStatusSchema,
  TimestampSchema,
  UuidV7Schema,
} from './primitives.js';

export const AUDIT_OUTCOMES = ['success', 'failure', 'denied'] as const;
export const AuditOutcomeSchema = z.enum(AUDIT_OUTCOMES);
export type AuditOutcome = z.infer<typeof AuditOutcomeSchema>;

/**
 * Property names that must never appear in audit `metadata` (specification, section 4.4). Names
 * are compared case-insensitively and without `_` or `-`, so `refresh_token` and `refreshToken`
 * are the same name.
 */
export const AUDIT_METADATA_FORBIDDEN_KEYS = [
  'password',
  'currentPassword',
  'newPassword',
  'passwordHash',
  'clientSecret',
  'clientSecretHash',
  'authorizationCode',
  'code',
  'codeVerifier',
  'accessToken',
  'refreshToken',
  'idToken',
  'logoutToken',
  'token',
  'secret',
  'totpSecret',
  'recoveryCode',
  'recoveryCodes',
  'cookie',
  'setCookie',
  'authorization',
] as const;

function canonicalKey(key: string): string {
  return key.replaceAll(/[_-]/g, '').toLowerCase();
}

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(
  AUDIT_METADATA_FORBIDDEN_KEYS.map(canonicalKey),
);

export function isForbiddenAuditMetadataKey(key: string): boolean {
  return FORBIDDEN_KEYS.has(canonicalKey(key));
}

const SECRET_SHAPES: readonly RegExp[] = [
  // Compact JWS: id_token, access_token, logout_token.
  /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/,
  // Opaque token of 256 bits or more, base64url or hexadecimal.
  /(?:^|[^A-Za-z0-9_-])[A-Za-z0-9_-]{43,}(?:$|[^A-Za-z0-9_-])/,
  /ab_sec_/,
  /\$argon2/,
  /^\s*(?:bearer|basic)\s/i,
  /otpauth:\/\//i,
  // Recovery code, Crockford base32 `XXXXX-XXXXX`.
  /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/i,
  // TOTP secret (160 bits, base32) and TOTP code.
  /^[A-Z2-7]{32}$/,
  /^\d{6}$/,
];

/** Tells whether a string has the shape of a credential that AuthBase issues or stores. */
export function looksLikeSecret(value: string): boolean {
  return SECRET_SHAPES.some((shape) => shape.test(value));
}

function findSecretLikeValue(value: unknown, path: PropertyKey[]): PropertyKey[] | null {
  if (typeof value === 'string') {
    return looksLikeSecret(value) ? path : null;
  }
  if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) {
      const found = findSecretLikeValue(item, [...path, index]);
      if (found !== null) {
        return found;
      }
    }
    return null;
  }
  if (typeof value === 'object' && value !== null) {
    for (const [key, item] of Object.entries(value)) {
      const found = findSecretLikeValue(item, [...path, key]);
      if (found !== null) {
        return found;
      }
    }
  }
  return null;
}

/**
 * Builds the `metadata` schema of an audit event. Three barriers keep secrets out: the object is
 * strict, so only the listed properties are accepted; a listed property cannot bear a forbidden
 * name; and no string value may have the shape of a credential.
 */
function metadata<Shape extends z.core.$ZodLooseShape>(shape: Shape) {
  const forbidden = Object.keys(shape).filter(isForbiddenAuditMetadataKey);
  if (forbidden.length > 0) {
    throw new Error(`Audit metadata must not define: ${forbidden.join(', ')}`);
  }
  return z.strictObject(shape).check((ctx) => {
    const path = findSecretLikeValue(ctx.value, []);
    if (path !== null) {
      ctx.issues.push({
        code: 'custom',
        input: ctx.value,
        path,
        message: 'Audit metadata must not contain a secret.',
      });
    }
  });
}

const CountSchema = z.int().min(0);
const AttemptSchema = z.int().min(1);
const HttpStatusSchema = z.int().min(100).max(599);

/** `scope-token` of RFC 6749: requested scopes are recorded even when they are not supported. */
const ScopeTokenSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[\x21\x23-\x5B\x5D-\x7E]+$/);
const ScopeListSchema = z.array(ScopeTokenSchema).max(64);

const PromptSchema = z
  .string()
  .max(64)
  .regex(/^[a-z_]+(?: [a-z_]+)*$/);

/** Errors that `/oauth/authorize` can return (specification, section 3.1). */
export const AUTHORIZE_ERRORS = [
  'invalid_request',
  'unauthorized_client',
  'access_denied',
  'unsupported_response_type',
  'invalid_scope',
  'login_required',
  'consent_required',
  'interaction_required',
  'server_error',
] as const;

const MfaMethodSchema = z.enum(['totp', 'recovery_code']);
const SessionChangeReasonSchema = z.enum(['login', 'mfa_verified', 'password_changed']);

const sessionChange = metadata({ reason: SessionChangeReasonSchema });
const sessionRevocation = metadata({
  scope: z.enum(['others', 'all']).optional(),
  revokedCount: CountSchema.optional(),
});
const consentChange = metadata({
  scopes: ScopeListSchema,
  addedScopes: ScopeListSchema.optional(),
  implicit: z.boolean(),
});
const mfaFactorChange = metadata({ type: z.literal('totp') });
const clientChange = metadata({
  clientType: ClientTypeSchema,
  changedFields: z.array(ClientMutableFieldSchema).optional(),
  revokeActiveTokens: z.boolean().optional(),
});
const signingKeyChange = metadata({
  kid: KeyIdSchema,
  algorithm: SigningAlgorithmSchema,
  fromStatus: SigningKeyStatusSchema.optional(),
  toStatus: SigningKeyStatusSchema,
  reason: z.string().min(1).max(500).optional(),
});

/** `metadata` schema of every `audit_logs` event (specification, section 4.4). */
export const AUDIT_EVENT_METADATA_SCHEMAS = {
  'auth.register': metadata({ duplicateAttempt: z.boolean().optional() }),
  'auth.email_verified': metadata({}),
  'auth.login_success': metadata({
    amr: AmrSchema,
    rememberMe: z.boolean(),
    viaInteraction: z.boolean(),
  }),
  'auth.login_failed': metadata({
    reason: z.enum(['invalid_credentials', 'inactive_status']),
    failedAttempts: CountSchema.optional(),
  }),
  'auth.account_locked': metadata({
    failedAttempts: CountSchema,
    lockDurationSec: z.int().min(1),
  }),
  'auth.mfa_challenge_success': metadata({
    method: MfaMethodSchema,
    recoveryCodesRemaining: CountSchema.optional(),
  }),
  'auth.mfa_challenge_failed': metadata({
    method: MfaMethodSchema,
    attemptsOnChallenge: CountSchema,
  }),
  'auth.logout': metadata({ initiatedBy: z.enum(['portal', 'rp_logout']) }),
  'auth.password_reset_requested': metadata({}),
  'auth.password_reset_completed': metadata({
    revokedSessionsCount: CountSchema,
    revokedRefreshTokensCount: CountSchema,
  }),
  'auth.password_changed': metadata({ revokedOtherSessionsCount: CountSchema }),
  'oidc.authorize_granted': metadata({
    scopes: ScopeListSchema,
    prompt: PromptSchema.optional(),
    firstParty: z.boolean(),
    silent: z.boolean(),
  }),
  'oidc.authorize_denied': metadata({
    error: z.enum(AUTHORIZE_ERRORS),
    scopes: ScopeListSchema.optional(),
  }),
  'oidc.code_exchanged': metadata({
    scopes: ScopeListSchema,
    issuedRefreshToken: z.boolean(),
  }),
  'oidc.code_reuse_blocked': metadata({ revokedRelatedTokens: z.boolean() }),
  'oidc.token_refreshed': metadata({ familyId: UuidV7Schema, scopes: ScopeListSchema }),
  'oidc.refresh_reuse_detected': metadata({
    familyId: UuidV7Schema,
    revokedFamilyCount: CountSchema,
    sessionRevoked: z.boolean(),
  }),
  'oidc.token_revoked': metadata({
    tokenTypeHint: z.enum(['refresh_token', 'access_token']).optional(),
  }),
  'oidc.backchannel_logout_sent': metadata({
    statusCode: HttpStatusSchema,
    attempt: AttemptSchema,
  }),
  'oidc.backchannel_logout_failed': metadata({
    statusCode: HttpStatusSchema.optional(),
    errorCode: z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,31}$/),
    attempt: AttemptSchema,
  }),
  'session.created': sessionChange,
  'session.rotated': sessionChange,
  'session.revoked': sessionRevocation,
  'session.revoked_all': sessionRevocation,
  'consent.granted': consentChange,
  'consent.updated': consentChange,
  'consent.revoked': metadata({ revokedRefreshTokensCount: CountSchema }),
  'account.profile_updated': metadata({
    changedFields: z.array(z.enum(['name', 'avatarUrl', 'email'])),
  }),
  'account.mfa_enabled': mfaFactorChange,
  'account.mfa_disabled': mfaFactorChange,
  'account.recovery_codes_regenerated': metadata({ count: z.literal(10) }),
  'admin.access_denied': metadata({
    path: z
      .string()
      .max(512)
      .regex(/^\/[^?#\s]*$/),
    reason: z.enum(['insufficient_role', 'inactive_status', 'mfa_required']),
  }),
  'admin.client_created': clientChange,
  'admin.client_updated': clientChange,
  'admin.client_disabled': clientChange,
  'admin.client_deleted': clientChange,
  'admin.client_secret_rotated': metadata({ gracePeriodHours: z.int().min(0).max(24) }),
  'admin.jwks_key_created': signingKeyChange,
  'admin.jwks_key_activated': signingKeyChange,
  'admin.jwks_key_revoked': signingKeyChange,
} as const;

export type AuditEventType = keyof typeof AUDIT_EVENT_METADATA_SCHEMAS;
export type AuditEventMetadata<Event extends AuditEventType = AuditEventType> = z.infer<
  (typeof AUDIT_EVENT_METADATA_SCHEMAS)[Event]
>;

export const AUDIT_EVENT_TYPES = Object.keys(AUDIT_EVENT_METADATA_SCHEMAS) as [
  AuditEventType,
  ...AuditEventType[],
];
export const AuditEventTypeSchema = z.enum(AUDIT_EVENT_TYPES);

/** Validates the `metadata` of an event before it is written; throws a `ZodError` otherwise. */
export function parseAuditMetadata<Event extends AuditEventType>(
  eventType: Event,
  value: unknown,
): AuditEventMetadata<Event> {
  return AUDIT_EVENT_METADATA_SCHEMAS[eventType].parse(value) as AuditEventMetadata<Event>;
}

/**
 * Audit event as returned by the API. `clientId` is the public OAuth `client_id`, like everywhere
 * else in the API. `metadata` is not narrowed per event so that past events stay readable.
 */
export const AuditLogEntrySchema = z
  .object({
    id: UuidV7Schema,
    eventType: AuditEventTypeSchema,
    outcome: AuditOutcomeSchema,
    actorUserId: UuidV7Schema.nullable(),
    targetUserId: UuidV7Schema.nullable(),
    clientId: ClientIdSchema.nullable(),
    sessionId: UuidV7Schema.nullable(),
    ipAddress: z.string().nullable(),
    userAgent: z.string().nullable(),
    requestId: z.string().min(1),
    metadata: z.record(z.string(), z.unknown()),
    createdAt: TimestampSchema,
  })
  .meta({ id: 'AuditLogEntry' });
export type AuditLogEntry = z.infer<typeof AuditLogEntrySchema>;
