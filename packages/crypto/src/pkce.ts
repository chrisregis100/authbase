import { createHash } from 'node:crypto';

import { decodeBase64Url } from './encoding.js';
import { CryptoError } from './errors.js';
import { constantTimeEqual } from './tokens.js';

// RFC 7636 section 4.1: 43 to 128 characters from the unreserved set.
const CODE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;
const SHA256_LENGTH_BYTES = 32;

/**
 * Whether `codeVerifier` is a string of the RFC 7636 form. The type is checked because a request
 * parser can deliver something else, such as an array for `code_verifier[]=...`, which the
 * pattern would convert to a string and accept.
 */
export function isValidCodeVerifier(codeVerifier: string): boolean {
  return typeof codeVerifier === 'string' && CODE_VERIFIER_PATTERN.test(codeVerifier);
}

/** Whether `codeChallenge` is a string, the unpadded base64url encoding of a SHA-256 digest. */
export function isValidS256CodeChallenge(codeChallenge: string): boolean {
  return (
    typeof codeChallenge === 'string' &&
    decodeBase64Url(codeChallenge)?.byteLength === SHA256_LENGTH_BYTES
  );
}

/** `BASE64URL(SHA256(ASCII(code_verifier)))`. Throws `INVALID_CODE_VERIFIER` on a bad verifier. */
export function computeS256CodeChallenge(codeVerifier: string): string {
  if (!isValidCodeVerifier(codeVerifier)) {
    throw new CryptoError(
      'INVALID_CODE_VERIFIER',
      'code_verifier must be 43 to 128 characters of [A-Za-z0-9-._~]',
    );
  }
  return createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
}

/**
 * Whether `codeVerifier` is the preimage of the stored `S256` challenge. A malformed verifier or
 * challenge, including one that is not a string, yields `false`: this function does not throw.
 * There is no `plain` method (`SEC-01`).
 */
export function verifyS256CodeChallenge(codeVerifier: string, codeChallenge: string): boolean {
  if (!isValidCodeVerifier(codeVerifier) || !isValidS256CodeChallenge(codeChallenge)) {
    return false;
  }
  return constantTimeEqual(computeS256CodeChallenge(codeVerifier), codeChallenge);
}
