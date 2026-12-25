import { randomBytes } from 'node:crypto';

import { RANDOM_BYTES_256 } from './constants.js';

/** 256-bit cryptographically random `base64url` value (`state`, `nonce`, `code_verifier`). */
export function generateRandomBase64Url(byteLength: number = RANDOM_BYTES_256): string {
  return randomBytes(byteLength).toString('base64url');
}

export function generateState(): string {
  return generateRandomBase64Url();
}

export function generateNonce(): string {
  return generateRandomBase64Url();
}
