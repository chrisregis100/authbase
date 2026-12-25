import { randomBytes } from 'node:crypto';

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

export const BASE62_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

/**
 * Strict base64url decoding. `Buffer.from(value, 'base64url')` skips invalid characters and accepts
 * padding and non-zero trailing bits, so several strings decode to the same bytes; this returns
 * `undefined` for everything except the one canonical, unpadded encoding.
 */
export function decodeBase64Url(value: string): Buffer | undefined {
  if (!BASE64URL_PATTERN.test(value)) {
    return undefined;
  }
  const decoded = Buffer.from(value, 'base64url');
  return decoded.toString('base64url') === value ? decoded : undefined;
}

/**
 * Uniform random string over `alphabet`. Bytes at or above the largest multiple of the alphabet
 * size are discarded instead of reduced, which would favour the first characters of the alphabet.
 */
export function randomString(alphabet: string, length: number): string {
  const limit = 256 - (256 % alphabet.length);
  const characters: string[] = [];
  while (characters.length < length) {
    for (const byte of randomBytes(length - characters.length)) {
      if (byte < limit) {
        characters.push(alphabet.charAt(byte % alphabet.length));
      }
    }
  }
  return characters.join('');
}
