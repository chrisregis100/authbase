import { describe, expect, it } from 'vitest';

import {
  ARGON2_DEFAULT_MEMORY_COST_KIB,
  ARGON2_MAX_MEMORY_COST_KIB,
  ARGON2_MIN_MEMORY_COST_KIB,
  createDummyPasswordHash,
  hashPassword,
  passwordHashNeedsRehash,
  verifyPassword,
} from '../src/index.js';

import { thrownBy, untyped } from './helpers.js';

const FAST = { memoryCostKiB: ARGON2_MIN_MEMORY_COST_KIB };
const PASSWORD = 'correct horse battery staple';

// Computed with the reference C implementation (argon2 20190702):
//   printf '%s' 'correct horse battery staple' | argon2 'fixed-test-salt!' -id -m 16 -t 3 -p 1 -l 32
//   printf '%s' 'correct horse battery staple' | argon2 'fixed-test-salt!' -id -k 19456 -t 3 -p 1 -l 32
const REFERENCE_HASH_64_MIB =
  '$argon2id$v=19$m=65536,t=3,p=1$Zml4ZWQtdGVzdC1zYWx0IQ$QazzSNRgU9/U12s1q2+awIllShNtRA6Z7975bS/IeFU';
const REFERENCE_HASH_19_MIB =
  '$argon2id$v=19$m=19456,t=3,p=1$Zml4ZWQtdGVzdC1zYWx0IQ$DkW4mARAY+/xxCf0FK6bhb3owKW5Lx6iJC/7NxhpcOU';

// The stored form of "café office 1234" is its NFKC form in UTF-8, with é as U+00E9:
//   printf 'caf\xc3\xa9 office 1234' | argon2 'fixed-test-salt!' -id -k 19456 -t 3 -p 1 -l 32
// argon2-cffi 25.1.0 gives the same hash for the same bytes.
const REFERENCE_HASH_NFKC =
  '$argon2id$v=19$m=19456,t=3,p=1$Zml4ZWQtdGVzdC1zYWx0IQ$4NsftFV6LBAhkNk877JsyR3X3+nKym85IWjUiH3nGaQ';

const PHC_PATTERN = /^\$argon2id\$v=19\$m=(\d+),t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/;

async function rejectionOf(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => undefined,
    (reason: unknown) => reason,
  );
}

describe('hashPassword', () => {
  it('produces an Argon2id PHC string with the SEC-03 parameters', async () => {
    const passwordHash = await hashPassword(PASSWORD);

    expect(passwordHash).toMatch(PHC_PATTERN);
    expect(passwordHash.startsWith('$argon2id$v=19$m=65536,t=3,p=1$')).toBe(true);
    expect(ARGON2_DEFAULT_MEMORY_COST_KIB).toBe(65536);
  });

  it('honours a memory cost within the allowed bounds', async () => {
    expect(await hashPassword(PASSWORD, FAST)).toMatch(/^\$argon2id\$v=19\$m=19456,t=3,p=1\$/);
    expect(ARGON2_MIN_MEMORY_COST_KIB).toBe(19456);
    expect(ARGON2_MAX_MEMORY_COST_KIB).toBe(262144);
  });

  it.each([19455, 262145, 0, -65536, 65536.5, Number.NaN, Number.POSITIVE_INFINITY])(
    'rejects the memory cost %d',
    async (memoryCostKiB) => {
      await expect(hashPassword(PASSWORD, { memoryCostKiB })).rejects.toMatchObject({
        name: 'CryptoError',
        code: 'INVALID_ARGUMENT',
      });
    },
  );

  it('uses a fresh salt for every hash', async () => {
    const first = await hashPassword(PASSWORD, FAST);
    const second = await hashPassword(PASSWORD, FAST);

    expect(first).not.toBe(second);
    expect(first.split('$')[4]).not.toBe(second.split('$')[4]);
  });
});

describe('verifyPassword', () => {
  it('accepts the right password and rejects a wrong one', async () => {
    const passwordHash = await hashPassword(PASSWORD, FAST);

    await expect(verifyPassword(PASSWORD, passwordHash)).resolves.toBe(true);
    await expect(verifyPassword('correct horse battery stapl', passwordHash)).resolves.toBe(false);
    await expect(verifyPassword('', passwordHash)).resolves.toBe(false);
  });

  it('verifies hashes computed by the Argon2 reference implementation', async () => {
    await expect(verifyPassword(PASSWORD, REFERENCE_HASH_64_MIB)).resolves.toBe(true);
    await expect(verifyPassword(PASSWORD, REFERENCE_HASH_19_MIB)).resolves.toBe(true);
    await expect(verifyPassword(`${PASSWORD}!`, REFERENCE_HASH_64_MIB)).resolves.toBe(false);
  });

  it('treats composed and decomposed forms of a passphrase as the same password', async () => {
    const composed = 'caf\u00e9 cr\u00e8me br\u00fbl\u00e9e';
    const decomposed = composed.normalize('NFD');
    expect(decomposed).not.toBe(composed);

    const passwordHash = await hashPassword(composed, FAST);

    await expect(verifyPassword(decomposed, passwordHash)).resolves.toBe(true);
  });

  it('treats full-width characters as their ASCII counterparts (NFKC, not NFC)', async () => {
    const fullWidth = 'ｐａｓｓｗｏｒｄ１２３４';
    const ascii = 'password1234';
    expect(fullWidth).not.toBe(ascii);
    expect(fullWidth.normalize('NFC')).toBe(fullWidth);
    expect(fullWidth.normalize('NFKC')).toBe(ascii);

    await expect(verifyPassword(ascii, await hashPassword(fullWidth, FAST))).resolves.toBe(true);
    await expect(verifyPassword(fullWidth, await hashPassword(ascii, FAST))).resolves.toBe(true);
  });

  it('treats the ligature U+FB03 as the letters "ffi" (NFKC, not NFC)', async () => {
    const ligature = 'o\uFB03ce-passphrase-1';
    const letters = 'office-passphrase-1';
    expect(ligature.normalize('NFC')).toBe(ligature);
    expect(ligature.normalize('NFKC')).toBe(letters);

    await expect(verifyPassword(letters, await hashPassword(ligature, FAST))).resolves.toBe(true);
    await expect(verifyPassword(ligature, await hashPassword(letters, FAST))).resolves.toBe(true);
  });

  it('hashes the composed NFKC form, so hashes already stored keep verifying', async () => {
    const stored = 'caf\u00e9 office 1234';
    const typed = 'cafe\u0301 o\uFB03ce \uFF11\uFF12\uFF13\uFF14';
    expect(typed.normalize('NFKC')).toBe(stored);
    expect(typed.normalize('NFKD')).not.toBe(stored);

    await expect(verifyPassword(stored, REFERENCE_HASH_NFKC)).resolves.toBe(true);
    await expect(verifyPassword(typed, REFERENCE_HASH_NFKC)).resolves.toBe(true);
    await expect(verifyPassword('cafe office 1234', REFERENCE_HASH_NFKC)).resolves.toBe(false);
  });

  it('neither trims nor truncates the password', async () => {
    const long = 'x'.repeat(127);
    const padded = await hashPassword(' padded passphrase ', FAST);
    const longHash = await hashPassword(`${long}a`, FAST);

    await expect(verifyPassword('padded passphrase', padded)).resolves.toBe(false);
    await expect(verifyPassword(' padded passphrase ', padded)).resolves.toBe(true);
    await expect(verifyPassword(`${long}b`, longHash)).resolves.toBe(false);
    await expect(verifyPassword(long, longHash)).resolves.toBe(false);
  });

  it.each([
    ['an empty string', ''],
    ['an arbitrary string', 'not-a-hash'],
    ['a SHA-256 digest', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
    ['Argon2i', REFERENCE_HASH_64_MIB.replace('$argon2id$', '$argon2i$')],
    ['Argon2d', REFERENCE_HASH_64_MIB.replace('$argon2id$', '$argon2d$')],
    ['Argon2 version 16', REFERENCE_HASH_64_MIB.replace('v=19', 'v=16')],
    ['a memory cost below the floor', REFERENCE_HASH_64_MIB.replace('m=65536', 'm=19455')],
    ['a memory cost above the ceiling', REFERENCE_HASH_64_MIB.replace('m=65536', 'm=262145')],
    ['a time cost other than 3', REFERENCE_HASH_64_MIB.replace('t=3', 't=2')],
    ['a parallelism other than 1', REFERENCE_HASH_64_MIB.replace('p=1', 'p=4')],
    ['a short salt', REFERENCE_HASH_64_MIB.replace('Zml4ZWQtdGVzdC1zYWx0IQ', 'c2hvcnRzYWx0')],
    ['a truncated digest', REFERENCE_HASH_64_MIB.slice(0, -22)],
  ])('refuses a stored hash that is %s', async (_label, passwordHash) => {
    const error: unknown = await verifyPassword(PASSWORD, passwordHash).catch(
      (reason: unknown) => reason,
    );

    expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_PASSWORD_HASH' });
    expect(error).not.toHaveProperty('cause');
    expect((error as Error).message).not.toContain(PASSWORD);
    if (passwordHash.length > 0) {
      expect((error as Error).message).not.toContain(passwordHash);
    }
  });
});

describe('a password that is not a string', () => {
  const notPasswords: [string, unknown][] = [
    ['an array holding the password', [PASSWORD]],
    ['an array of two strings', [PASSWORD, PASSWORD]],
    ['a String object', Object(PASSWORD)],
    ['an object whose toString returns the password', { toString: () => PASSWORD }],
    ['the bytes of the password', Buffer.from(PASSWORD, 'utf8')],
    ['a number', 12345678],
    ['true', true],
    ['an object', {}],
    ['undefined', undefined],
    ['null', null],
  ];

  it.each(notPasswords)('is an invalid argument of hashPassword: %s', async (_label, value) => {
    const error = await rejectionOf(hashPassword(untyped(value), FAST));

    expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
    expect((error as Error).message).toBe('Password must be a string');
  });

  it.each(notPasswords)(
    'is an invalid argument of verifyPassword, not an invalid stored hash: %s',
    async (_label, value) => {
      const error = await rejectionOf(verifyPassword(untyped(value), REFERENCE_HASH_19_MIB));

      expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
      expect((error as Error).message).toBe('Password must be a string');
    },
  );

  it('is reported before the stored hash is read, even an invalid one', async () => {
    await expect(
      rejectionOf(verifyPassword(untyped([PASSWORD]), 'not-a-hash')),
    ).resolves.toMatchObject({ code: 'INVALID_ARGUMENT' });
    await expect(
      rejectionOf(verifyPassword(untyped(undefined), untyped(undefined))),
    ).resolves.toMatchObject({ code: 'INVALID_ARGUMENT' });
  });

  it('leaves INVALID_PASSWORD_HASH to the stored hash', async () => {
    for (const storedHash of ['', 'not-a-hash']) {
      await expect(rejectionOf(verifyPassword(PASSWORD, storedHash))).resolves.toMatchObject({
        name: 'CryptoError',
        code: 'INVALID_PASSWORD_HASH',
      });
    }
    await expect(verifyPassword('', REFERENCE_HASH_19_MIB)).resolves.toBe(false);
  });
});

describe('a password hash that is not a string', () => {
  const notHashes: [string, unknown][] = [
    ['undefined, as for an account that was not found', undefined],
    ['null', null],
    ['a number', 5],
    ['an array holding a valid hash', [REFERENCE_HASH_19_MIB]],
    ['a String object', Object(REFERENCE_HASH_19_MIB)],
    ['the bytes of a valid hash', Buffer.from(REFERENCE_HASH_19_MIB, 'utf8')],
    ['an object', {}],
    ['true', true],
  ];

  it.each(notHashes)(
    'is reported by verifyPassword as INVALID_ARGUMENT, not as a stored hash: %s',
    async (_label, value) => {
      const passwordHash: string = untyped(value);

      for (const password of [PASSWORD, 'wrong password']) {
        const error = await rejectionOf(verifyPassword(password, passwordHash));

        expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
        expect((error as Error).message).toBe('Password hash must be a string');
      }
    },
  );

  it.each(notHashes)(
    'is reported by passwordHashNeedsRehash as INVALID_ARGUMENT, not as a stored hash: %s',
    (_label, value) => {
      const passwordHash: string = untyped(value);

      for (const options of [{}, FAST]) {
        const error = thrownBy(() => passwordHashNeedsRehash(passwordHash, options));

        expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
        expect((error as Error).message).toBe('Password hash must be a string');
      }
    },
  );

  it('is reported after a password that is not a string', async () => {
    const error = await rejectionOf(verifyPassword(untyped(undefined), untyped(undefined)));

    expect(error).toMatchObject({ code: 'INVALID_ARGUMENT' });
    expect((error as Error).message).toBe('Password must be a string');
  });

  it('leaves INVALID_PASSWORD_HASH to a string that is not a hash', () => {
    for (const storedHash of ['', 'not-a-hash', 'undefined', 'null']) {
      expect(thrownBy(() => passwordHashNeedsRehash(storedHash))).toMatchObject({
        name: 'CryptoError',
        code: 'INVALID_PASSWORD_HASH',
      });
    }
  });
});

describe('createDummyPasswordHash', () => {
  it('has the parameters of a real hash, so verifying against it costs the same', async () => {
    const dummyHash = await createDummyPasswordHash(FAST);
    const realHash = await hashPassword(PASSWORD, FAST);

    expect(dummyHash).toMatch(PHC_PATTERN);
    expect(dummyHash.split('$').slice(0, 4)).toEqual(realHash.split('$').slice(0, 4));
  });

  it('never matches a submitted password', async () => {
    const dummyHash = await createDummyPasswordHash(FAST);

    await expect(verifyPassword(PASSWORD, dummyHash)).resolves.toBe(false);
    await expect(verifyPassword('', dummyHash)).resolves.toBe(false);
  });

  it('differs between calls and defaults to the default memory cost', async () => {
    const first = await createDummyPasswordHash();
    const second = await createDummyPasswordHash();

    expect(first).not.toBe(second);
    expect(first).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=1\$/);
  });

  it('rejects a memory cost outside the bounds', async () => {
    await expect(createDummyPasswordHash({ memoryCostKiB: 1024 })).rejects.toMatchObject({
      code: 'INVALID_ARGUMENT',
    });
  });
});

describe('passwordHashNeedsRehash', () => {
  it('compares the stored memory cost with the configured one', () => {
    expect(passwordHashNeedsRehash(REFERENCE_HASH_64_MIB)).toBe(false);
    expect(passwordHashNeedsRehash(REFERENCE_HASH_19_MIB)).toBe(true);
    expect(passwordHashNeedsRehash(REFERENCE_HASH_19_MIB, FAST)).toBe(false);
    expect(passwordHashNeedsRehash(REFERENCE_HASH_64_MIB, FAST)).toBe(true);
  });

  it('throws on a stored hash it cannot read and on an invalid configuration', () => {
    expect(thrownBy(() => passwordHashNeedsRehash('not-a-hash'))).toMatchObject({
      code: 'INVALID_PASSWORD_HASH',
    });
    expect(
      thrownBy(() => passwordHashNeedsRehash(REFERENCE_HASH_64_MIB, { memoryCostKiB: 1 })),
    ).toMatchObject({ code: 'INVALID_ARGUMENT' });
  });
});
