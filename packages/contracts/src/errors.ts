import { z } from 'zod';

import { PasswordPolicyViolationSchema } from './validation/password.js';
import { INVALID_REDIRECT_URI_ISSUE } from './validation/uri.js';

/** Canonical error codes of `/api/v1/*` and their HTTP status (specification, section 4.2). */
export const API_ERROR_STATUS = {
  VALIDATION_ERROR: 400,
  INVALID_REDIRECT_URI: 400,
  TOKEN_INVALID_OR_EXPIRED: 400,
  CURRENT_PASSWORD_INVALID: 400,
  UNAUTHORIZED: 401,
  INVALID_CREDENTIALS: 401,
  MFA_INVALID_CODE: 401,
  FORBIDDEN: 403,
  CSRF_INVALID: 403,
  EMAIL_NOT_VERIFIED: 403,
  CLIENT_DISABLED: 403,
  INTERACTION_NOT_FOUND: 404,
  CLIENT_NOT_FOUND: 404,
  SESSION_NOT_FOUND: 404,
  CONSENT_NOT_FOUND: 404,
  CLIENT_ID_CONFLICT: 409,
  KEY_ROTATION_CONFLICT: 409,
  INTERACTION_EXPIRED: 410,
  PASSWORD_POLICY_VIOLATION: 422,
  ACCOUNT_LOCKED: 423,
  RATE_LIMITED: 429,
  INTERNAL_ERROR: 500,
  SERVICE_UNAVAILABLE: 503,
} as const;

export type ApiErrorCode = keyof typeof API_ERROR_STATUS;
export type ApiErrorStatus<Code extends ApiErrorCode = ApiErrorCode> =
  (typeof API_ERROR_STATUS)[Code];

export const API_ERROR_CODES = Object.keys(API_ERROR_STATUS) as [ApiErrorCode, ...ApiErrorCode[]];
export const ApiErrorCodeSchema = z.enum(API_ERROR_CODES);

/**
 * `details` of `VALIDATION_ERROR` and `INVALID_REDIRECT_URI`. A key of `fieldErrors` is the path
 * of the offending value joined with dots (`email`, `redirectUris.1`); issues that concern the
 * object as a whole, such as an unknown property, are listed in `formErrors`.
 */
export const ValidationErrorDetailsSchema = z
  .object({
    fieldErrors: z.record(z.string(), z.array(z.string())),
    formErrors: z.array(z.string()).optional(),
  })
  .meta({ id: 'ValidationErrorDetails' });
export type ValidationErrorDetails = z.infer<typeof ValidationErrorDetailsSchema>;

export const PasswordPolicyViolationDetailsSchema = z
  .object({ violations: z.array(PasswordPolicyViolationSchema).min(1) })
  .meta({ id: 'PasswordPolicyViolationDetails' });
export type PasswordPolicyViolationDetails = z.infer<typeof PasswordPolicyViolationDetailsSchema>;

export const AccountLockedDetailsSchema = z
  .object({ retryAfterSec: z.int().min(0) })
  .meta({ id: 'AccountLockedDetails' });
export type AccountLockedDetails = z.infer<typeof AccountLockedDetailsSchema>;

/** Error codes whose `details` are mandatory and have a fixed shape. */
export const API_ERROR_DETAILS_SCHEMAS = {
  VALIDATION_ERROR: ValidationErrorDetailsSchema,
  INVALID_REDIRECT_URI: ValidationErrorDetailsSchema,
  PASSWORD_POLICY_VIOLATION: PasswordPolicyViolationDetailsSchema,
  ACCOUNT_LOCKED: AccountLockedDetailsSchema,
} as const satisfies Partial<Record<ApiErrorCode, z.ZodType>>;

function detailsSchemaFor(code: ApiErrorCode): z.ZodType | undefined {
  const schemas: Partial<Record<ApiErrorCode, z.ZodType>> = API_ERROR_DETAILS_SCHEMAS;
  return schemas[code];
}

/**
 * Body of every error response of `/api/v1/*`. `details` is mandatory for the codes listed in
 * `API_ERROR_DETAILS_SCHEMAS` and optional for the others.
 */
export const ApiErrorSchema = z
  .object({
    code: ApiErrorCodeSchema,
    message: z.string().min(1),
    details: z.record(z.string(), z.unknown()).optional(),
    requestId: z.string().min(1),
  })
  .check((ctx) => {
    const result = detailsSchemaFor(ctx.value.code)?.safeParse(ctx.value.details);
    if (result === undefined || result.success) {
      return;
    }
    for (const issue of result.error.issues) {
      ctx.issues.push({
        code: 'custom',
        input: ctx.value.details,
        path: ['details', ...issue.path],
        message: issue.message,
      });
    }
  })
  .meta({
    id: 'ApiError',
    description:
      '`details` is a `ValidationErrorDetails` for `VALIDATION_ERROR` and `INVALID_REDIRECT_URI`, ' +
      'a `PasswordPolicyViolationDetails` for `PASSWORD_POLICY_VIOLATION` and an ' +
      '`AccountLockedDetails` for `ACCOUNT_LOCKED`. It is optional for every other code.',
  });
export type ApiError = z.infer<typeof ApiErrorSchema>;

type ValidationIssue = z.core.$ZodIssue;

function isRedirectUriIssue(issue: ValidationIssue): boolean {
  if (issue.code !== 'custom') {
    return false;
  }
  const params: Record<string, unknown> | undefined = issue.params;
  return params?.['apiErrorCode'] === INVALID_REDIRECT_URI_ISSUE;
}

/**
 * Error code of a request that failed schema validation: `INVALID_REDIRECT_URI` when every issue
 * is a redirect URI violation (`SEC-08`), `VALIDATION_ERROR` otherwise.
 */
export function validationErrorCode(
  issues: readonly ValidationIssue[],
): 'VALIDATION_ERROR' | 'INVALID_REDIRECT_URI' {
  return issues.length > 0 && issues.every(isRedirectUriIssue)
    ? 'INVALID_REDIRECT_URI'
    : 'VALIDATION_ERROR';
}

/** Builds the `details` of a `VALIDATION_ERROR` or `INVALID_REDIRECT_URI` from Zod issues. */
export function toValidationErrorDetails(
  issues: readonly ValidationIssue[],
): ValidationErrorDetails {
  const fieldErrors = new Map<string, string[]>();
  const formErrors: string[] = [];
  for (const issue of issues) {
    if (issue.path.length === 0) {
      formErrors.push(issue.message);
      continue;
    }
    const field = issue.path.map(String).join('.');
    fieldErrors.set(field, [...(fieldErrors.get(field) ?? []), issue.message]);
  }
  return {
    fieldErrors: Object.fromEntries(fieldErrors),
    ...(formErrors.length > 0 ? { formErrors } : {}),
  };
}
