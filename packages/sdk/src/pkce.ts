import { createHash } from 'node:crypto';

import { CODE_VERIFIER_PATTERN } from './constants.js';
import { AuthBaseError } from './errors.js';
import { generateRandomBase64Url } from './random.js';
import { constantTimeEqual } from './timing.js';
import type { PkcePair } from './types.js';

const SHA256_LENGTH_BYTES = 32;

export function isValidCodeVerifier(codeVerifier: string): boolean {
  return typeof codeVerifier === 'string' && CODE_VERIFIER_PATTERN.test(codeVerifier);
}

export function isValidS256CodeChallenge(codeChallenge: string): boolean {
  if (typeof codeChallenge !== 'string') {
    return false;
  }
  try {
    return Buffer.from(codeChallenge, 'base64url').byteLength === SHA256_LENGTH_BYTES;
  } catch {
    return false;
  }
}

/** RFC 7636 `code_verifier`: 32 random bytes, encoded as unpadded base64url (43 characters). */
export function generateCodeVerifier(): string {
  return generateRandomBase64Url();
}

/** `BASE64URL(SHA256(ASCII(code_verifier)))`. */
export function computeS256CodeChallenge(codeVerifier: string): string {
  if (!isValidCodeVerifier(codeVerifier)) {
    throw new AuthBaseError(
      'INVALID_CONFIG',
      'code_verifier must be 43 to 128 characters of [A-Za-z0-9-._~]',
    );
  }
  return createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
}

export function generateCodeChallenge(codeVerifier: string): string {
  return computeS256CodeChallenge(codeVerifier);
}

export function createPkcePair(): PkcePair {
  const codeVerifier = generateCodeVerifier();
  return {
    codeVerifier,
    codeChallenge: computeS256CodeChallenge(codeVerifier),
    codeChallengeMethod: 'S256',
  };
}

/** Whether `codeVerifier` is the S256 preimage of `codeChallenge`. Never throws. */
export function verifyS256CodeChallenge(codeVerifier: string, codeChallenge: string): boolean {
  if (!isValidCodeVerifier(codeVerifier) || !isValidS256CodeChallenge(codeChallenge)) {
    return false;
  }
  return constantTimeEqual(computeS256CodeChallenge(codeVerifier), codeChallenge);
}

/** Alias matching the assignment wording for PKCE verifier helpers. */
export function verifyPkce(codeVerifier: string, codeChallenge: string): boolean {
  return verifyS256CodeChallenge(codeVerifier, codeChallenge);
}
