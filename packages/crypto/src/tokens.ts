import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { isUint8Array } from 'node:util/types';

import { BASE62_ALPHABET, randomString } from './encoding.js';
import { CryptoError } from './errors.js';

const TOKEN_LENGTH_BYTES = 32;
const PEPPER_MIN_LENGTH_BYTES = 32;

// Crockford Base32: no I, L, O or U.
const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export const RECOVERY_CODE_COUNT = 10;

/**
 * Opaque token with 256 bits of entropy (43 base64url characters): session identifiers,
 * authorization codes, refresh tokens, verification tokens, CSRF tokens.
 */
export function generateOpaqueToken(): string {
  return randomBytes(TOKEN_LENGTH_BYTES).toString('base64url');
}

/**
 * Storage form of an opaque token (`SEC-05`): lowercase hex SHA-256 of its UTF-8 bytes.
 *
 * An empty token is hashed like any other: `hashOpaqueToken('')` is the well-known digest of the
 * empty string. The caller must refuse an empty or missing token before hashing it or looking it
 * up.
 */
export function hashOpaqueToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

/**
 * Compares two values without revealing where they differ. Both are hashed first so that
 * `timingSafeEqual` always receives buffers of the same length; values of different lengths
 * compare as `false` instead of throwing.
 *
 * Two empty values are equal: `constantTimeEqual('', '')` is `true`. A check that defaults a
 * missing header, cookie or field to `''` on both sides would therefore pass with neither
 * present. The caller must refuse an empty or missing value before comparing.
 */
export function constantTimeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  const digestA = createHash('sha256').update(a).digest();
  const digestB = createHash('sha256').update(b).digest();
  return timingSafeEqual(digestA, digestB);
}

/**
 * Storage form of a `client_secret` (`SEC-05`): lowercase hex HMAC-SHA-256 of the whole secret,
 * `ab_sec_` prefix included, keyed with the decoded bytes of `CLIENT_SECRET_PEPPER` (at least 32).
 */
export function hashClientSecret(clientSecret: string, pepper: Uint8Array): string {
  // The pepper comes from configuration, which is untyped at run time. A string has no
  // `byteLength`, so the length check alone would accept `''` as the HMAC key. `isUint8Array`
  // rather than `instanceof`, which is false for an array created in another realm.
  if (!isUint8Array(pepper) || pepper.byteLength < PEPPER_MIN_LENGTH_BYTES) {
    throw new CryptoError(
      'INVALID_ARGUMENT',
      `Client secret pepper must be a Uint8Array of at least ${PEPPER_MIN_LENGTH_BYTES} bytes`,
    );
  }
  return createHmac('sha256', pepper).update(clientSecret, 'utf8').digest('hex');
}

/** Whether `clientSecret` has the stored hash. Throws on a pepper `hashClientSecret` refuses. */
export function verifyClientSecret(
  clientSecret: string,
  clientSecretHash: string,
  pepper: Uint8Array,
): boolean {
  return constantTimeEqual(hashClientSecret(clientSecret, pepper), clientSecretHash);
}

/** `ab_cli_<24 base62 characters>` */
export function generateClientId(): string {
  return `ab_cli_${randomString(BASE62_ALPHABET, 24)}`;
}

/** `ab_sec_<43 base64url characters>`, 256 bits of entropy. */
export function generateClientSecret(): string {
  return `ab_sec_${randomBytes(TOKEN_LENGTH_BYTES).toString('base64url')}`;
}

/** `ab_k_<YYYYMMDD>_<12 base62 characters>`, with the UTC date of `now`. */
export function generateKid(now: Date = new Date()): string {
  if (Number.isNaN(now.getTime())) {
    throw new CryptoError('INVALID_ARGUMENT', 'now must be a valid date');
  }
  const date = now.toISOString().slice(0, 10).replaceAll('-', '');
  return `ab_k_${date}_${randomString(BASE62_ALPHABET, 12)}`;
}

/**
 * Ten distinct recovery codes, `XXXXX-XXXXX` in Crockford Base32 (50 bits each). The returned
 * string, uppercase with its hyphen, is the form to hash with `hashOpaqueToken`.
 */
export function generateRecoveryCodes(): string[] {
  const codes = new Set<string>();
  while (codes.size < RECOVERY_CODE_COUNT) {
    const characters = randomString(CROCKFORD_ALPHABET, 10);
    codes.add(`${characters.slice(0, 5)}-${characters.slice(5)}`);
  }
  return [...codes];
}
