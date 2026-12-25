import { z } from 'zod';

/** Version of the normative specification these contracts implement. */
export const SPEC_VERSION = '1.2.0';

export const UuidV7Schema = z.uuidv7();

/** ISO-8601 UTC timestamp, as produced by `Date.prototype.toISOString()`. */
export const TimestampSchema = z.iso.datetime();

/** ISO-8601 timestamp accepted in filters; an explicit offset is allowed. */
export const TimestampFilterSchema = z.iso.datetime({ offset: true });

export const USER_ROLES = ['user', 'admin'] as const;
export const UserRoleSchema = z.enum(USER_ROLES);
export type UserRole = z.infer<typeof UserRoleSchema>;

/** Authentication Methods References (RFC 8176) emitted by AuthBase. */
export const AMR_VALUES = ['pwd', 'otp', 'hwk', 'user'] as const;
export const AmrValueSchema = z.enum(AMR_VALUES);
export const AmrSchema = z.array(AmrValueSchema).min(1);
export type Amr = z.infer<typeof AmrSchema>;

export const ACR_VALUES = ['urn:authbase:loa:1', 'urn:authbase:loa:2'] as const;
export const AcrSchema = z.enum(ACR_VALUES);
export type Acr = z.infer<typeof AcrSchema>;

export const SIGNING_ALGORITHMS = ['RS256', 'ES256'] as const;
export const SigningAlgorithmSchema = z.enum(SIGNING_ALGORITHMS);
export type SigningAlgorithm = z.infer<typeof SigningAlgorithmSchema>;

export const SIGNING_KEY_STATUSES = ['next', 'active', 'verify_only', 'revoked'] as const;
export const SigningKeyStatusSchema = z.enum(SIGNING_KEY_STATUSES);
export type SigningKeyStatus = z.infer<typeof SigningKeyStatusSchema>;

export const CLIENT_TYPES = ['confidential', 'public'] as const;
export const ClientTypeSchema = z.enum(CLIENT_TYPES);
export type ClientType = z.infer<typeof ClientTypeSchema>;

export const CLIENT_STATUSES = ['active', 'disabled'] as const;
export const ClientStatusSchema = z.enum(CLIENT_STATUSES);
export type ClientStatus = z.infer<typeof ClientStatusSchema>;

export const GRANT_TYPES = ['authorization_code', 'refresh_token'] as const;
export const GrantTypeSchema = z.enum(GRANT_TYPES);
export type GrantType = z.infer<typeof GrantTypeSchema>;

/** Properties of an OAuth client that an administrator can change after creation. */
export const CLIENT_MUTABLE_FIELDS = [
  'name',
  'description',
  'logoUrl',
  'isFirstParty',
  'requireConsent',
  'redirectUris',
  'postLogoutRedirectUris',
  'backchannelLogoutUri',
  'allowedScopes',
  'grantTypes',
  'status',
] as const;
export const ClientMutableFieldSchema = z.enum(CLIENT_MUTABLE_FIELDS);

const URL_SAFE_IDENTIFIER = /^[A-Za-z0-9_-]+$/;

/**
 * Public OAuth `client_id`. Generated identifiers follow `GENERATED_CLIENT_ID_PATTERN`; seeded
 * development clients (`demo-app-1`, `demo-app-2`) do not, so the schema only constrains the
 * alphabet.
 */
export const ClientIdSchema = z.string().min(1).max(128).regex(URL_SAFE_IDENTIFIER);
export const GENERATED_CLIENT_ID_PATTERN = /^ab_cli_[0-9A-Za-z]{24}$/;
export const GENERATED_CLIENT_SECRET_PATTERN = /^ab_sec_[A-Za-z0-9_-]{43}$/;

/** `kid` of a signing key (`ab_k_<YYYYMMDD>_<12 chars>`). */
export const KeyIdSchema = z.string().min(1).max(128).regex(URL_SAFE_IDENTIFIER);

/** `uid` of an OIDC interaction, issued by the OIDC engine. */
export const InteractionUidSchema = z.string().min(1).max(128).regex(URL_SAFE_IDENTIFIER);

export const NAME_MAX_LENGTH = 100;

/** Display name of a user or of an OAuth client: 1 to 100 characters once trimmed. */
export const NameSchema = z.string().trim().min(1).max(NAME_MAX_LENGTH);

/**
 * Cookie names mandated by `SEC-06`; the `insecure` set is the HTTP-only development fallback.
 * `resume` is the cookie the OIDC engine reads when the browser returns to
 * `/oauth/authorize/<uid>`. Its `Path` is that very path, which the `__Host-` prefix forbids: it
 * is the only cookie outside that prefix (specification, section 3.4; ADR-0001, E3). The engine
 * does not compare its value with that path: before it hands the request over, the server checks
 * that the interaction cookie and every occurrence of the resume cookie equal `<uid>` (ADR-0004,
 * E10).
 */
export const COOKIE_NAMES = {
  secure: {
    session: '__Host-authbase_sid',
    interaction: '__Host-authbase_interaction',
    csrf: '__Host-authbase_csrf',
    resume: '__Secure-authbase_resume',
  },
  insecure: {
    session: 'authbase_sid',
    interaction: 'authbase_interaction',
    csrf: 'authbase_csrf',
    resume: 'authbase_resume',
  },
} as const;

export const CSRF_HEADER_NAME = 'X-CSRF-Token';
export const REQUEST_ID_HEADER_NAME = 'X-Request-Id';
