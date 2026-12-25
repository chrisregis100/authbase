export type CryptoErrorCode =
  | 'INVALID_ARGUMENT'
  | 'HASHING_FAILED'
  | 'INVALID_PASSWORD_HASH'
  | 'INVALID_ENVELOPE'
  | 'UNKNOWN_KEY_VERSION'
  | 'DECRYPTION_FAILED'
  | 'INVALID_CODE_VERIFIER'
  | 'INVALID_SIGNING_KEY';

/**
 * The only error this package throws on purpose. Messages are static descriptions: they never
 * contain an input value, and no `cause` is attached, because errors of the underlying libraries
 * can quote the data they failed on.
 */
export class CryptoError extends Error {
  readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode, message: string) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}
