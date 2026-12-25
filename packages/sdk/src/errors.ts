export const AUTHBASE_ERROR_CODES = [
  'INVALID_CONFIG',
  'INVALID_REDIRECT_URI',
  'INVALID_SCOPE',
  'UNSUPPORTED_RESPONSE_MODE',
  'DISCOVERY_FAILED',
  'INVALID_DISCOVERY',
  'ISSUER_MISMATCH',
  'AUTHORIZATION_ERROR',
  'INVALID_STATE',
  'INVALID_CALLBACK',
  'TOKEN_REQUEST_FAILED',
  'INVALID_TOKEN_RESPONSE',
  'INVALID_ID_TOKEN',
  'INVALID_ACCESS_TOKEN',
  'INVALID_LOGOUT_TOKEN',
  'INVALID_NONCE',
  'USERINFO_FAILED',
  'REVOCATION_FAILED',
  'INVALID_SESSION',
  'INVALID_TRANSACTION',
] as const;

export type AuthBaseErrorCode = (typeof AUTHBASE_ERROR_CODES)[number];

/**
 * The only error this package throws on purpose. Messages never include tokens, secrets, codes or
 * cookie values.
 */
export class AuthBaseError extends Error {
  readonly code: AuthBaseErrorCode;
  readonly oauthError?: string;

  constructor(code: AuthBaseErrorCode, message: string, oauthError?: string) {
    super(message);
    this.name = 'AuthBaseError';
    this.code = code;
    if (oauthError !== undefined) {
      this.oauthError = oauthError;
    }
  }
}
