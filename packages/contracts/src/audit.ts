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
import { SCOPES } from './scopes.js';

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

/** Written in place of a value, or of the part of a value, that must not be recorded. */
export const AUDIT_REDACTED = '[REDACTED]';
/** Ends a value that was cut to its maximum length, or a list cut to its maximum size. */
export const AUDIT_TRUNCATED = '[TRUNCATED]';

/**
 * Shortest base64url encoding of 256 bits: the size of every opaque token AuthBase issues, and
 * the minimum length of a `code_verifier` (RFC 7636).
 */
const OPAQUE_TOKEN_MIN_LENGTH = 43;

/**
 * Credential formats that no public value shares. Each pattern covers the whole credential, so
 * that replacing the match removes it. None of them can backtrack over more than its own match.
 * Where a credential travels in a URL, its delimiters are also recognized percent-encoded.
 */
const CREDENTIAL_FORMATS: readonly RegExp[] = [
  /otpauth(?::\/\/|%3A%2F%2F)\S*/gi,
  // Password hash, PHC string, even when its first `$` was lost.
  /(?:\$|%24)?argon2(?:id|i|d)(?:\$|%24)\S*/gi,
  // Raw AuthBase cookie, with or without a prefix: session, interaction, CSRF, resume, and their
  // signature. As in a `Cookie` header, or as a name and a value in a dump of the cookies.
  /(?:__Host-|__Secure-)?authbase_[a-z]+(?:\.sig)?["']?\s*(?:[=:]|%3D)\s*["']?[^;\s"']*/g,
  // `Authorization` value: alone, whatever its length; after the header name; within a text.
  /^\s*(?:bearer|basic)\s+\S+\s*$/i,
  /\bauthorization["']?\s*[:=]\s*["']?(?:bearer|basic)\s+[^\s"']+/gi,
  /\b(?:bearer|basic)\s+[A-Za-z0-9+/_.~=-]{20,}/gi,
  // Client secret.
  /ab_sec_[A-Za-z0-9_-]*/gi,
];

/**
 * Shapes an ordinary word or number can share: they only count when they are the whole value, and
 * never in a public identifier. A code is recognized however it is typed: in any case, with a
 * space for the hyphen, or in one piece.
 */
const WHOLE_VALUE_SHAPES: readonly RegExp[] = [
  // Recovery code, Crockford base32 `XXXXX-XXXXX`.
  /^[0-9A-HJKMNP-TV-Z]{5}[\s-][0-9A-HJKMNP-TV-Z]{5}$/i,
  // The same in one piece, or with the letters Crockford base32 reads as digits (`O`, `I`, `L`):
  // only with a digit, which 98 % of the codes have and few words do.
  /^(?=[A-Z\s-]*\d)[0-9A-TV-Z]{5}[\s-]?[0-9A-TV-Z]{5}$/i,
  // TOTP code, as typed or as an authenticator application displays it (`123 456`).
  /^\d{3}[\s-]?\d{3}$/,
];

/**
 * TOTP secret: 160 bits in base32, which is case-insensitive. Alone between two characters that
 * are neither letters nor digits, or as an authenticator application displays it: in groups of
 * four or of eight, separated by a space or a hyphen. The first group captures what precedes,
 * which may be a percent-encoded character.
 */
const TOTP_SECRET =
  /(^|[^A-Za-z0-9]|%[0-9A-Fa-f]{2})(?:[A-Za-z2-7]{32}|(?:[A-Za-z2-7]{4}[\s-]){7}[A-Za-z2-7]{4}|(?:[A-Za-z2-7]{8}[\s-]){3}[A-Za-z2-7]{8})(?![A-Za-z0-9])/g;

/** Characters of a `code_verifier` (RFC 7636), which include those of base64url and of a JWT. */
const TOKEN_RUN = /[A-Za-z0-9_.~-]+/g;
const JWT_HEADER_START = 'eyJ';
const JWT_HEADER_MIN_LENGTH = JWT_HEADER_START.length + 8;

/** Redacts a compact JWS (`id_token`, `access_token`, `logout_token`) in a run of characters. */
function redactJwt(run: string): string {
  const segments = run.split('.');
  const kept: string[] = [];
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index] ?? '';
    const start = segment.indexOf(JWT_HEADER_START);
    const isJwt =
      start !== -1 &&
      segment.length - start >= JWT_HEADER_MIN_LENGTH &&
      (segments[index + 1] ?? '') !== '' &&
      segments[index + 2] !== undefined;
    if (isJwt) {
      kept.push(`${segment.slice(0, start)}${AUDIT_REDACTED}`);
      index += 2;
    } else {
      kept.push(segment);
    }
  }
  return kept.join('.');
}

/**
 * Redacts a run of token characters. When `opaqueTokens` is set, a run of 43 characters or more
 * is redacted as a whole: it may be an opaque token of 256 bits or more, in base64url or in
 * hexadecimal, a `code_verifier`, or a JWT. A JWK thumbprint has that length too: the two cannot
 * be told apart. A shorter run, or a public identifier, is only searched for a JWT.
 */
function redactTokenRun(run: string, opaqueTokens: boolean): string {
  if (!opaqueTokens || run.length < OPAQUE_TOKEN_MIN_LENGTH || !/[A-Za-z0-9]/.test(run)) {
    return redactJwt(run);
  }
  // The dots that end a sentence are kept, unless the run is only long enough with them.
  let start = 0;
  let end = run.length;
  while (start < end && run[start] === '.') {
    start += 1;
  }
  while (end > start && run[end - 1] === '.') {
    end -= 1;
  }
  if (end - start < OPAQUE_TOKEN_MIN_LENGTH) {
    return AUDIT_REDACTED;
  }
  return `${run.slice(0, start)}${AUDIT_REDACTED}${run.slice(end)}`;
}

function isLetterOrDigit(character: string | undefined): boolean {
  return character !== undefined && /^[A-Za-z0-9]$/.test(character);
}

/** Tells whether a value, once the punctuation and the spaces around it are set aside, is a code. */
function isWholeValueSecret(value: string): boolean {
  let start = 0;
  let end = value.length;
  while (start < end && !isLetterOrDigit(value[start])) {
    start += 1;
  }
  while (end > start && !isLetterOrDigit(value[end - 1])) {
    end -= 1;
  }
  const whole = value.slice(start, end);
  return WHOLE_VALUE_SHAPES.some((shape) => shape.test(whole));
}

const GLUED_TO_REDACTED = /(?:[A-Za-z0-9_.~-]|\[REDACTED\])+/g;
const TOKEN_PUNCTUATION = '._~-';

/**
 * Redacts the token characters glued to a redacted secret: they may be the rest of it, which a
 * pattern left out or which only touches it once the text is read in another writing. The
 * punctuation at both ends is kept.
 */
function redactGlued(text: string): string {
  if (!text.includes(AUDIT_REDACTED)) {
    return text;
  }
  return text.replace(GLUED_TO_REDACTED, (group) => {
    if (!group.includes(AUDIT_REDACTED)) {
      return group;
    }
    let start = 0;
    let end = group.length;
    while (start < end && TOKEN_PUNCTUATION.includes(group.charAt(start))) {
      start += 1;
    }
    while (end > start && TOKEN_PUNCTUATION.includes(group.charAt(end - 1))) {
      end -= 1;
    }
    return `${group.slice(0, start)}${AUDIT_REDACTED}${group.slice(end)}`;
  });
}

function redactAsWritten(value: string, ambiguousShapes: boolean): string {
  if (ambiguousShapes && isWholeValueSecret(value)) {
    return AUDIT_REDACTED;
  }
  let redacted = value;
  for (const format of CREDENTIAL_FORMATS) {
    redacted = redacted.replace(format, AUDIT_REDACTED);
  }
  if (ambiguousShapes) {
    redacted = redacted.replace(TOTP_SECRET, `$1${AUDIT_REDACTED}`);
  }
  redacted = redacted.replace(TOKEN_RUN, (run) => redactTokenRun(run, ambiguousShapes));
  return redactGlued(redacted);
}

const INVISIBLE = /\p{Default_Ignorable_Code_Point}/gu;

/**
 * Plain writing of a text: compatibility characters (fullwidth letters, ligatures, no-break
 * spaces) become the characters they stand for, and invisible ones (zero-width space, soft
 * hyphen) are removed. A secret written with them reads the same to whoever opens the log.
 */
function plainWriting(value: string): string {
  return value.normalize('NFKC').replace(INVISIBLE, '');
}

/**
 * Redacts a text in two readings, `read` then `read` again on `rewrite` of the result, so that a
 * secret found in either one is redacted: a second writing can hide a secret the first shows, by
 * gluing a character to it, as well as reveal one. The result keeps the first writing unless
 * the second reveals a secret.
 */
function redactInBothWritings(
  value: string,
  rewrite: (text: string) => string,
  read: (text: string) => string,
): string {
  const redacted = read(value);
  const rewritten = rewrite(redacted);
  if (rewritten === redacted) {
    return redacted;
  }
  const redactedRewritten = read(rewritten);
  return redactedRewritten === rewritten ? redacted : redactedRewritten;
}

/** Redacts a text as it is written, then in its plain writing. */
function redact(value: string, ambiguousShapes: boolean): string {
  return redactInBothWritings(value, plainWriting, (text) =>
    redactAsWritten(text, ambiguousShapes),
  );
}

/**
 * Replaces by `AUDIT_REDACTED` every part of a text that has the shape of a credential AuthBase
 * issues, stores or receives: JWT, opaque token of 256 bits or more, `code_verifier`, `ab_sec_`
 * secret, Argon2 hash, `Authorization` value, AuthBase cookie, `otpauth://` URI, TOTP secret and,
 * when they are the whole value, TOTP code and recovery code. The rest of the text is returned
 * unchanged. A shape is recognized in the writings that keep the secret usable, not only in the
 * one AuthBase produces: see the README.
 */
export function redactSecrets(value: string): string {
  return redact(value, true);
}

/** Tells whether `redactSecrets` would change a value. */
export function looksLikeSecret(value: string): boolean {
  return redactSecrets(value) !== value;
}

const UNSTORABLE = /\p{Cs}/gu;

/** PostgreSQL `jsonb` stores neither U+0000 nor a lone surrogate: an insert would fail. */
function storable(value: string): string {
  return value.replaceAll('\u0000', '\uFFFD').replace(UNSTORABLE, '\uFFFD');
}

function truncate(value: string, maxLength: number): string {
  if (value.length <= maxLength) {
    return value;
  }
  return `${storable(value.slice(0, maxLength - AUDIT_TRUNCATED.length))}${AUDIT_TRUNCATED}`;
}

/**
 * Text chosen outside AuthBase, by a caller or by a relying party. Every string is accepted:
 * what looks like a secret is redacted, then the text is cut to `maxLength`.
 */
function recordedText(maxLength: number) {
  return z.string().overwrite((value) => truncate(redactSecrets(storable(value)), maxLength));
}

function redactStrings(value: unknown, ambiguousShapes: boolean): unknown {
  if (typeof value === 'string') {
    return redact(storable(value), ambiguousShapes);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactStrings(item, ambiguousShapes));
  }
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, redactStrings(item, ambiguousShapes)]),
    );
  }
  return value;
}

interface MetadataOptions<Shape> {
  /**
   * Properties that hold a public identifier AuthBase generates, such as `kid`. An identifier may
   * be as long as an opaque token, so only the credential formats that no identifier shares are
   * redacted in it. The server must fill such a property from its own data.
   */
  readonly identifiers?: readonly (keyof Shape)[];
}

/**
 * Builds the `metadata` schema of an audit event. Three barriers keep secrets out: the object is
 * strict, so only the listed properties are accepted; a listed property cannot bear a forbidden
 * name; and every string that is recorded has been through the redaction. The content of a
 * string never fails the validation: a refusal would let whoever chooses that string keep the
 * event out of the log.
 */
function metadata<Shape extends z.core.$ZodLooseShape>(
  shape: Shape,
  options: MetadataOptions<Shape> = {},
) {
  const forbidden = Object.keys(shape).filter(isForbiddenAuditMetadataKey);
  if (forbidden.length > 0) {
    throw new Error(`Audit metadata must not define: ${forbidden.join(', ')}`);
  }
  const identifiers = new Set<PropertyKey>(options.identifiers);
  return z.strictObject(shape).overwrite((value) => {
    const entries = Object.entries(value)
      .filter(([, item]) => item !== undefined)
      .map(([key, item]) => [key, redactStrings(item, !identifiers.has(key))]);
    return Object.fromEntries(entries) as typeof value;
  });
}

const CountSchema = z.int().min(0);
const AttemptSchema = z.int().min(1);
/** Status a relying party answered with: any three digits, not only the registered classes. */
const HttpStatusSchema = z.int().min(0).max(999);

const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const SCOPE_MAX_LENGTH = 128;
const SCOPE_LIST_MAX_SIZE = 64;
const PUBLIC_SCOPES: ReadonlySet<string> = new Set(SCOPES);

function recordedScope(scope: string): string {
  if (PUBLIC_SCOPES.has(scope)) {
    return scope;
  }
  const isRecordable =
    scope.length <= SCOPE_MAX_LENGTH && SCOPE_TOKEN.test(scope) && !looksLikeSecret(scope);
  return isRecordable ? scope : AUDIT_REDACTED;
}

/**
 * Scopes of an authorization request, recorded even when AuthBase does not support them, which
 * makes each of them a text the caller chooses. A scope of `SCOPES` is kept as it is. Any other
 * one is kept only if it is a `scope-token` of RFC 6749 of 128 characters at most that does not
 * look like a secret, and is replaced by `AUDIT_REDACTED` otherwise. A list longer than 64 ends
 * with `AUDIT_TRUNCATED`.
 */
const ScopeListSchema = z.array(z.string()).overwrite((scopes) => {
  if (scopes.length <= SCOPE_LIST_MAX_SIZE) {
    return scopes.map(recordedScope);
  }
  return [...scopes.slice(0, SCOPE_LIST_MAX_SIZE - 1).map(recordedScope), AUDIT_TRUNCATED];
});

/** Values of the `prompt` parameter (OpenID Connect Core, section 3.1.2.1). */
const PROMPT_VALUES: ReadonlySet<string> = new Set(['none', 'login', 'consent', 'select_account']);

/**
 * `prompt` of the authorization request, a space-delimited list. A value outside OpenID Connect
 * Core is replaced by `AUDIT_REDACTED`, and at most one entry per defined value is kept.
 */
const PromptSchema = z.string().overwrite((prompt) =>
  prompt
    .split(/\s+/)
    .filter((value) => value !== '')
    .slice(0, PROMPT_VALUES.size)
    .map((value) => (PROMPT_VALUES.has(value) ? value : AUDIT_REDACTED))
    .join(' '),
);

/** `token_type_hint` of `/oauth/revoke`: RFC 7009 lets a server ignore a hint it does not know. */
const TokenTypeHintSchema = z.enum(['refresh_token', 'access_token']).optional().catch(undefined);

const PATH_MAX_LENGTH = 512;

const PERCENT_ESCAPES = /(?:%[0-9A-Fa-f]{2})+/g;
const ASCII_PERCENT_ESCAPE = /%[0-7][0-9A-Fa-f]/g;

/**
 * Decodes what can be decoded: an escape that is not valid UTF-8 stays as it is, and does not
 * keep the ASCII escapes around it from being decoded.
 */
function percentDecoded(path: string): string {
  return path.replace(PERCENT_ESCAPES, (escapes) => {
    try {
      return decodeURIComponent(escapes);
    } catch {
      return escapes.replace(ASCII_PERCENT_ESCAPE, (escape) => decodeURIComponent(escape));
    }
  });
}

/**
 * A path segment is a value of its own: the shapes that are only recognized as a whole value are
 * recognized there too.
 */
function redactPath(path: string): string {
  const segments = path
    .split('/')
    .map((segment) => (isWholeValueSecret(plainWriting(segment)) ? AUDIT_REDACTED : segment));
  return redactSecrets(segments.join('/'));
}

/**
 * Path of the refused request. The query string and the fragment are never recorded. The path is
 * redacted as received, then percent-decoded; when decoding reveals a secret, the decoded path is
 * what is recorded, redacted.
 */
const RequestPathSchema = z.string().overwrite((path) => {
  const end = path.search(/[?#]/);
  const received = storable(end === -1 ? path : path.slice(0, end));
  const recorded = redactInBothWritings(
    received,
    (text) => storable(percentDecoded(text)),
    redactPath,
  );
  return truncate(recorded, PATH_MAX_LENGTH);
});

const ERROR_CODE_MAX_LENGTH = 64;

/**
 * Code of the error met when calling a relying party, such as `ETIMEDOUT`. How the relying party
 * fails decides it, so it is recorded like a free text. A code of 43 characters or more has the
 * length of an opaque token and is redacted.
 */
const ErrorCodeSchema = recordedText(ERROR_CODE_MAX_LENGTH);

/**
 * `error` codes `/oauth/authorize` answers with, on the `/error` page or in the redirection to the
 * client (specification, section 3.1). They are those of the OIDC engine, which AuthBase does not
 * rewrite; the list is checked again at each upgrade of the engine (ADR-0004, E8).
 */
export const AUTHORIZE_ERRORS = [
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
] as const;
export type AuthorizeError = (typeof AUTHORIZE_ERRORS)[number];

/** What `oidc.authorize_denied` records in place of a code that is not in `AUTHORIZE_ERRORS`. */
export const AUTHORIZE_ERROR_OTHER = 'other';

/** Values of `error` in the `metadata` of `oidc.authorize_denied`, once recorded. */
export const AUTHORIZE_DENIED_ERRORS = [...AUTHORIZE_ERRORS, AUTHORIZE_ERROR_OTHER] as const;
export type AuthorizeDeniedError = (typeof AUTHORIZE_DENIED_ERRORS)[number];

const KNOWN_AUTHORIZE_ERRORS: ReadonlySet<string> = new Set(AUTHORIZE_ERRORS);

/**
 * `error` code of the authorization response that was sent. The list is closed once recorded, and
 * the recording never fails on a string: the caller chooses the request, hence the code, and a
 * code the list does not have must not keep the event out of the log. Such a code, whatever it
 * holds, is recorded `other`. A value that is not a string is a defect of the calling code
 * (ADR-0004, E9).
 */
const AuthorizeDeniedErrorSchema = z
  .string()
  .overwrite((code) => (KNOWN_AUTHORIZE_ERRORS.has(code) ? code : AUTHORIZE_ERROR_OTHER))
  .pipe(z.enum(AUTHORIZE_DENIED_ERRORS));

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
const REASON_MAX_LENGTH = 500;

const signingKeyChange = metadata(
  {
    kid: KeyIdSchema,
    algorithm: SigningAlgorithmSchema,
    fromStatus: SigningKeyStatusSchema.optional(),
    toStatus: SigningKeyStatusSchema,
    reason: recordedText(REASON_MAX_LENGTH).optional(),
  },
  { identifiers: ['kid'] },
);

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
    reason: z.enum(['invalid_credentials', 'inactive_status', 'account_locked']),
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
    error: AuthorizeDeniedErrorSchema,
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
  'oidc.token_revoked': metadata({ tokenTypeHint: TokenTypeHintSchema }),
  'oidc.backchannel_logout_sent': metadata({
    statusCode: HttpStatusSchema,
    attempt: AttemptSchema,
  }),
  'oidc.backchannel_logout_failed': metadata({
    statusCode: HttpStatusSchema.optional(),
    errorCode: ErrorCodeSchema,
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
    path: RequestPathSchema,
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

declare const storableAuditMetadata: unique symbol;

/**
 * `metadata` of an event once `parseAuditMetadata` has validated and redacted it. No other
 * function yields this type: code that writes into `audit_logs` asks for it, so that passing the
 * object that was validated, in place of the one that was returned, does not compile. The mark
 * exists for the compiler only and is not a property of the object.
 *
 * The type also names the event the metadata was validated for. A function generic over the
 * event declares its parameter `NoInfer<StorableAuditMetadata<Event>>`: without `NoInfer`,
 * TypeScript widens `Event` until the metadata of another event is accepted.
 */
export type StorableAuditMetadata<Event extends AuditEventType = AuditEventType> =
  AuditEventMetadata<Event> & { readonly [storableAuditMetadata]: Event };

/**
 * Validates the `metadata` of an event and returns what must be written: the properties that carry
 * a text chosen outside AuthBase come back redacted and cut, so the argument itself must never be
 * stored. Throws a `ZodError` for a defect of the calling code only: unknown property, wrong type,
 * value outside a closed list.
 */
export function parseAuditMetadata<Event extends AuditEventType>(
  eventType: Event,
  value: unknown,
): StorableAuditMetadata<Event> {
  return AUDIT_EVENT_METADATA_SCHEMAS[eventType].parse(value) as StorableAuditMetadata<Event>;
}

/**
 * Audit event as returned by the API. `clientId` is the public OAuth `client_id`, like everywhere
 * else in the API and as the `client_id` column of `audit_logs` stores it: the one of a client
 * registered when the event occurred, which may have been deleted since, and `null` otherwise
 * (specification, section 5.2). `metadata` is not narrowed per event so that past events stay
 * readable.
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
