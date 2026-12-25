import { createSecretKey, randomBytes } from 'node:crypto';
import { runInNewContext } from 'node:vm';

import { describe, expect, it } from 'vitest';

import {
  RECOVERY_CODE_COUNT,
  constantTimeEqual,
  generateClientId,
  generateClientSecret,
  generateKid,
  generateOpaqueToken,
  generateRecoveryCodes,
  hashClientSecret,
  hashOpaqueToken,
  verifyClientSecret,
} from '../src/index.js';

import { thrownBy, untyped } from './helpers.js';

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const pepper = randomBytes(32);

describe('generateOpaqueToken', () => {
  it('returns 256 bits of randomness as 43 base64url characters', () => {
    const token = generateOpaqueToken();

    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(token, 'base64url')).toHaveLength(32);
  });

  it('does not repeat', () => {
    const tokens = new Set(Array.from({ length: 2000 }, () => generateOpaqueToken()));

    expect(tokens.size).toBe(2000);
  });
});

describe('hashOpaqueToken', () => {
  it('matches the SHA-256 test vector of FIPS 180-2 for "abc"', () => {
    expect(hashOpaqueToken('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('returns 64 lowercase hex characters and is deterministic', () => {
    const token = generateOpaqueToken();

    expect(hashOpaqueToken(token)).toMatch(/^[0-9a-f]{64}$/);
    expect(hashOpaqueToken(token)).toBe(hashOpaqueToken(token));
    expect(hashOpaqueToken(token)).not.toBe(hashOpaqueToken(generateOpaqueToken()));
  });
});

describe('constantTimeEqual', () => {
  it('accepts equal values', () => {
    const token = generateOpaqueToken();

    expect(constantTimeEqual(token, token.slice())).toBe(true);
    expect(constantTimeEqual('', '')).toBe(true);
    expect(constantTimeEqual(Buffer.from('abc'), new Uint8Array([0x61, 0x62, 0x63]))).toBe(true);
    expect(constantTimeEqual('abc', Buffer.from('abc'))).toBe(true);
  });

  it('rejects different values of the same length', () => {
    expect(constantTimeEqual('abcdef', 'abcdeg')).toBe(false);
    expect(constantTimeEqual('abcdef', 'bbcdef')).toBe(false);
    expect(constantTimeEqual(hashOpaqueToken('a'), hashOpaqueToken('b'))).toBe(false);
  });

  it('rejects values of different lengths without throwing', () => {
    expect(constantTimeEqual('abc', 'abcd')).toBe(false);
    expect(constantTimeEqual('abcd', 'abc')).toBe(false);
    expect(constantTimeEqual('', 'a')).toBe(false);
    expect(constantTimeEqual(new Uint8Array(32), new Uint8Array(31))).toBe(false);
    expect(constantTimeEqual(hashOpaqueToken('a'), hashOpaqueToken('a').slice(0, 63))).toBe(false);
  });
});

describe('hashClientSecret', () => {
  it('matches HMAC-SHA-256 test case 6 of RFC 4231', () => {
    const key = Buffer.alloc(131, 0xaa);
    const data = 'Test Using Larger Than Block-Size Key - Hash Key First';

    expect(hashClientSecret(data, key)).toBe(
      '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54',
    );
  });

  it('depends on both the secret and the pepper', () => {
    const secret = generateClientSecret();
    const digest = hashClientSecret(secret, pepper);

    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    expect(hashClientSecret(secret, pepper)).toBe(digest);
    expect(hashClientSecret(secret, randomBytes(32))).not.toBe(digest);
    expect(hashClientSecret(generateClientSecret(), pepper)).not.toBe(digest);
    expect(digest).not.toBe(hashOpaqueToken(secret));
  });

  it.each([0, 16, 31])('rejects a pepper of %d bytes', (length) => {
    const secret = generateClientSecret();
    const error = thrownBy(() => hashClientSecret(secret, randomBytes(length)));

    expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
    expect((error as Error).message).not.toContain(secret);
  });
});

describe('verifyClientSecret', () => {
  const secret = generateClientSecret();
  const digest = hashClientSecret(secret, pepper);

  it('accepts the secret that was hashed', () => {
    expect(verifyClientSecret(secret, digest, pepper)).toBe(true);
  });

  it('rejects another secret, another pepper and a malformed stored hash', () => {
    expect(verifyClientSecret(generateClientSecret(), digest, pepper)).toBe(false);
    expect(verifyClientSecret(secret.slice(0, -1), digest, pepper)).toBe(false);
    expect(verifyClientSecret('', digest, pepper)).toBe(false);
    expect(verifyClientSecret(secret, digest, randomBytes(32))).toBe(false);
    expect(verifyClientSecret(secret, digest.slice(0, 32), pepper)).toBe(false);
    expect(verifyClientSecret(secret, '', pepper)).toBe(false);
    expect(verifyClientSecret(secret, hashOpaqueToken(secret), pepper)).toBe(false);
  });

  it('rejects a pepper that is too short', () => {
    expect(thrownBy(() => verifyClientSecret(secret, digest, randomBytes(8)))).toMatchObject({
      code: 'INVALID_ARGUMENT',
    });
  });
});

describe('client secret pepper read from untyped configuration', () => {
  const secret = generateClientSecret();
  const digest = hashClientSecret(secret, pepper);

  it.each([
    ['an empty string', ''],
    ['a string of one character', 'x'],
    ['a string of 32 characters', 'p'.repeat(32)],
    ['a string of 64 hexadecimal characters', 'ab'.repeat(32)],
    ['undefined', undefined],
    ['null', null],
    ['an array of 32 numbers', Array.from({ length: 32 }, () => 7)],
    ['an object with a byteLength', { byteLength: 64 }],
    ['an ArrayBuffer of 32 bytes', new ArrayBuffer(32)],
    ['a Uint16Array of 32 bytes', new Uint16Array(16)],
    ['a KeyObject', createSecretKey(randomBytes(32))],
  ])('is refused when it is %s', (_label, value) => {
    const notAPepper: Uint8Array = untyped(value);

    for (const error of [
      thrownBy(() => hashClientSecret(secret, notAPepper)),
      thrownBy(() => verifyClientSecret(secret, digest, notAPepper)),
    ]) {
      expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
      expect((error as Error).message).toBe(
        'Client secret pepper must be a Uint8Array of at least 32 bytes',
      );
    }
  });

  it('is accepted as a Uint8Array, a Buffer or a Uint8Array of another realm', () => {
    const bytes = new Uint8Array(32).fill(7);
    const expected = hashClientSecret(secret, bytes);
    const fromAnotherRealm: Uint8Array = untyped(runInNewContext('new Uint8Array(32).fill(7)'));

    expect(fromAnotherRealm instanceof Uint8Array).toBe(false);
    expect(hashClientSecret(secret, Buffer.alloc(32, 7))).toBe(expected);
    expect(hashClientSecret(secret, fromAnotherRealm)).toBe(expected);
    expect(verifyClientSecret(secret, expected, fromAnotherRealm)).toBe(true);
  });
});

describe('generateClientId', () => {
  it('follows ab_cli_<24 base62 characters>', () => {
    expect(generateClientId()).toMatch(/^ab_cli_[0-9A-Za-z]{24}$/);
  });

  it('does not repeat', () => {
    const ids = new Set(Array.from({ length: 2000 }, () => generateClientId()));

    expect(ids.size).toBe(2000);
  });

  it('draws every base62 character with the same frequency', () => {
    // 248 000 characters, 4 000 expected per symbol (standard deviation about 63). Reducing random
    // bytes modulo 62 would bring the first eight symbols to about 4 840.
    const counts = new Map<string, number>();
    for (let index = 0; index < 10_334; index += 1) {
      for (const character of generateClientId().slice('ab_cli_'.length)) {
        counts.set(character, (counts.get(character) ?? 0) + 1);
      }
    }

    expect([...counts.keys()].sort()).toEqual(BASE62.split('').sort());
    for (const count of counts.values()) {
      expect(count).toBeGreaterThan(3500);
      expect(count).toBeLessThan(4500);
    }
  });
});

describe('generateClientSecret', () => {
  it('follows ab_sec_<43 base64url characters> with 256 bits of randomness', () => {
    const secret = generateClientSecret();

    expect(secret).toMatch(/^ab_sec_[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(secret.slice('ab_sec_'.length), 'base64url')).toHaveLength(32);
  });

  it('does not repeat', () => {
    const secrets = new Set(Array.from({ length: 2000 }, () => generateClientSecret()));

    expect(secrets.size).toBe(2000);
  });
});

describe('generateKid', () => {
  it('follows ab_k_<YYYYMMDD>_<12 base62 characters>', () => {
    expect(generateKid(new Date('2026-12-25T08:16:00Z'))).toMatch(
      /^ab_k_20261225_[0-9A-Za-z]{12}$/,
    );
    expect(generateKid()).toMatch(/^ab_k_\d{8}_[0-9A-Za-z]{12}$/);
  });

  it('uses the UTC date', () => {
    expect(generateKid(new Date('2026-12-31T23:30:00-02:00'))).toMatch(/^ab_k_20270101_/);
    expect(generateKid(new Date('2027-01-01T00:30:00+02:00'))).toMatch(/^ab_k_20261231_/);
  });

  it('does not repeat within a day', () => {
    const now = new Date('2026-12-25T00:00:00Z');
    const kids = new Set(Array.from({ length: 2000 }, () => generateKid(now)));

    expect(kids.size).toBe(2000);
  });

  it('rejects an invalid date', () => {
    expect(thrownBy(() => generateKid(new Date('not a date')))).toMatchObject({
      name: 'CryptoError',
      code: 'INVALID_ARGUMENT',
    });
  });
});

describe('generateRecoveryCodes', () => {
  it('returns ten distinct XXXXX-XXXXX codes in Crockford Base32', () => {
    const codes = generateRecoveryCodes();

    expect(RECOVERY_CODE_COUNT).toBe(10);
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    for (const code of codes) {
      expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
    }
  });

  it('never uses the ambiguous letters I, L, O and U, and uses all 32 symbols', () => {
    const characters = new Set(
      Array.from({ length: 300 }, () => generateRecoveryCodes())
        .flat()
        .join('')
        .replaceAll('-', ''),
    );

    expect([...characters].sort().join('')).toBe('0123456789ABCDEFGHJKMNPQRSTVWXYZ');
  });

  it('returns different codes on every call', () => {
    const first = generateRecoveryCodes();
    const second = generateRecoveryCodes();

    expect(first.filter((code) => second.includes(code))).toEqual([]);
  });
});
