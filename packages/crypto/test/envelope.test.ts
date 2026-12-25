import { createSecretKey, generateKeyPairSync, randomBytes, webcrypto } from 'node:crypto';
import { inspect } from 'node:util';

import { describe, expect, it } from 'vitest';

import {
  createMasterKeyring,
  decryptAtRest,
  encryptAtRest,
  mfaTotpAad,
  signingKeyAad,
} from '../src/index.js';
import type { MasterKeyring } from '../src/index.js';

import { flipBit, thrownBy, untyped } from './helpers.js';

const ENVELOPE_PATTERN = /^v1:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{22}:[A-Za-z0-9_-]+$/;
const AAD = signingKeyAad('ab_k_20261225_testKid0001');
const PLAINTEXT = 'fake plaintext used only by the tests';

const keyV1 = randomBytes(32);
const keyV2 = randomBytes(32);
const keyring = createMasterKeyring({ activeVersion: 1, keys: new Map([[1, keyV1]]) });
const rotatedKeyring = createMasterKeyring({
  activeVersion: 2,
  keys: new Map([
    [1, keyV1],
    [2, keyV2],
  ]),
});

function replacePart(envelope: string, index: number, replace: (part: string) => string): string {
  const parts = envelope.split(':');
  parts[index] = replace(parts[index] ?? '');
  return parts.join(':');
}

function decryptError(envelope: string, aad = AAD, ring: MasterKeyring = keyring): unknown {
  return thrownBy(() => decryptAtRest(envelope, aad, ring));
}

describe('createMasterKeyring', () => {
  it.each([0, 16, 31, 33, 64])('rejects a master key of %d bytes', (length) => {
    const error = thrownBy(() =>
      createMasterKeyring({ activeVersion: 1, keys: new Map([[1, randomBytes(length)]]) }),
    );

    expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
  });

  it.each([
    ['an empty string', ''],
    ['a string of 32 characters', 'k'.repeat(32)],
    ['a string of 64 hexadecimal characters', 'ab'.repeat(32)],
    ['an array of 32 numbers', Array.from({ length: 32 }, () => 7)],
    ['a KeyObject', createSecretKey(randomBytes(32))],
  ])('rejects a master key that is %s', (_label, value) => {
    const error = thrownBy(() =>
      createMasterKeyring({ activeVersion: 1, keys: new Map([[1, untyped(value)]]) }),
    );

    expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
  });

  it.each([0, -1, 1.5, 2_147_483_648, Number.NaN])('rejects the key version %d', (version) => {
    const error = thrownBy(() =>
      createMasterKeyring({ activeVersion: version, keys: new Map([[version, keyV1]]) }),
    );

    expect(error).toMatchObject({ code: 'INVALID_ARGUMENT' });
  });

  it('requires a key for the active version', () => {
    expect(
      thrownBy(() => createMasterKeyring({ activeVersion: 2, keys: new Map([[1, keyV1]]) })),
    ).toMatchObject({ code: 'UNKNOWN_KEY_VERSION' });
    expect(
      thrownBy(() => createMasterKeyring({ activeVersion: 1, keys: new Map() })),
    ).toMatchObject({ code: 'UNKNOWN_KEY_VERSION' });
  });

  it('does not reveal key material when logged or serialized', () => {
    const printed = `${inspect(rotatedKeyring, { depth: null, showHidden: true })} ${JSON.stringify(rotatedKeyring)}`;

    for (const key of [keyV1, keyV2]) {
      expect(printed).not.toContain(key.toString('hex'));
      expect(printed).not.toContain(key.toString('hex').slice(0, 8));
      expect(printed).not.toContain(key.toString('base64'));
      expect(printed).not.toContain(key.toString('base64url'));
    }
  });

  it('is unaffected by later changes to the caller buffer', () => {
    const key = randomBytes(32);
    const ring = createMasterKeyring({ activeVersion: 1, keys: new Map([[1, key]]) });
    const { envelope } = encryptAtRest(PLAINTEXT, AAD, ring);

    key.fill(0);

    expect(decryptAtRest(envelope, AAD, ring).toString('utf8')).toBe(PLAINTEXT);
  });
});

describe('encryptAtRest', () => {
  it('produces the canonical SEC-04 envelope', () => {
    const { envelope, keyVersion } = encryptAtRest(PLAINTEXT, AAD, keyring);
    const [version, iv, authTag, ciphertext] = envelope.split(':');

    expect(envelope).toMatch(ENVELOPE_PATTERN);
    expect(keyVersion).toBe(1);
    expect(version).toBe('v1');
    expect(Buffer.from(iv ?? '', 'base64url')).toHaveLength(12);
    expect(Buffer.from(authTag ?? '', 'base64url')).toHaveLength(16);
    expect(Buffer.from(ciphertext ?? '', 'base64url')).toHaveLength(Buffer.byteLength(PLAINTEXT));
    expect(envelope).not.toContain(Buffer.from(PLAINTEXT).toString('base64url'));
  });

  it('round-trips text and binary plaintexts', () => {
    const text = 'secret with accents: \u00e9\u00e8\u00e0 and emoji \u{1f511}';
    const binary = randomBytes(257);

    expect(decryptAtRest(encryptAtRest(text, AAD, keyring).envelope, AAD, keyring)).toEqual(
      Buffer.from(text, 'utf8'),
    );
    expect(decryptAtRest(encryptAtRest(binary, AAD, keyring).envelope, AAD, keyring)).toEqual(
      binary,
    );
  });

  it('uses a fresh IV for every encryption', () => {
    const envelopes = Array.from(
      { length: 200 },
      () => encryptAtRest(PLAINTEXT, AAD, keyring).envelope,
    );

    expect(new Set(envelopes.map((envelope) => envelope.split(':')[1])).size).toBe(200);
    expect(new Set(envelopes.map((envelope) => envelope.split(':')[3])).size).toBe(200);
  });

  it('rejects an empty plaintext and an empty AAD', () => {
    expect(thrownBy(() => encryptAtRest('', AAD, keyring))).toMatchObject({
      code: 'INVALID_ARGUMENT',
    });
    expect(thrownBy(() => encryptAtRest(new Uint8Array(0), AAD, keyring))).toMatchObject({
      code: 'INVALID_ARGUMENT',
    });
    expect(thrownBy(() => encryptAtRest(PLAINTEXT, '', keyring))).toMatchObject({
      code: 'INVALID_ARGUMENT',
    });
  });

  it('interoperates with an independent AES-256-GCM API (WebCrypto)', async () => {
    const key = await webcrypto.subtle.importKey('raw', keyV1, 'AES-GCM', false, [
      'encrypt',
      'decrypt',
    ]);
    const additionalData = Buffer.from(AAD, 'utf8');

    const [, iv, authTag, ciphertext] = encryptAtRest(PLAINTEXT, AAD, keyring).envelope.split(':');
    const decrypted = await webcrypto.subtle.decrypt(
      { name: 'AES-GCM', iv: Buffer.from(iv ?? '', 'base64url'), additionalData, tagLength: 128 },
      key,
      Buffer.concat([
        Buffer.from(ciphertext ?? '', 'base64url'),
        Buffer.from(authTag ?? '', 'base64url'),
      ]),
    );
    expect(Buffer.from(decrypted).toString('utf8')).toBe(PLAINTEXT);

    const foreignIv = randomBytes(12);
    const sealed = Buffer.from(
      await webcrypto.subtle.encrypt(
        { name: 'AES-GCM', iv: foreignIv, additionalData, tagLength: 128 },
        key,
        Buffer.from(PLAINTEXT, 'utf8'),
      ),
    );
    const foreignEnvelope = [
      'v1',
      foreignIv.toString('base64url'),
      sealed.subarray(sealed.length - 16).toString('base64url'),
      sealed.subarray(0, sealed.length - 16).toString('base64url'),
    ].join(':');
    expect(decryptAtRest(foreignEnvelope, AAD, keyring).toString('utf8')).toBe(PLAINTEXT);
  });
});

describe('decryptAtRest', () => {
  const { envelope } = encryptAtRest(PLAINTEXT, AAD, keyring);

  it.each([
    ['IV', 1],
    ['authentication tag', 2],
    ['ciphertext', 3],
  ])('fails when the %s is altered', (_label, index) => {
    const error = decryptError(replacePart(envelope, index, flipBit));

    expect(error).toMatchObject({ name: 'CryptoError', code: 'DECRYPTION_FAILED' });
    expect(error).not.toHaveProperty('cause');
  });

  it('fails when the ciphertext is truncated or extended', () => {
    const truncated = replacePart(envelope, 3, (part) =>
      Buffer.from(part, 'base64url').subarray(1).toString('base64url'),
    );
    const extended = replacePart(envelope, 3, (part) =>
      Buffer.concat([Buffer.from(part, 'base64url'), Buffer.from([0])]).toString('base64url'),
    );

    expect(decryptError(truncated)).toMatchObject({ code: 'DECRYPTION_FAILED' });
    expect(decryptError(extended)).toMatchObject({ code: 'DECRYPTION_FAILED' });
  });

  it('fails with another AAD', () => {
    expect(decryptError(envelope, `${AAD}x`)).toMatchObject({ code: 'DECRYPTION_FAILED' });
    expect(decryptError(envelope, AAD.toUpperCase())).toMatchObject({ code: 'DECRYPTION_FAILED' });
    expect(decryptError(envelope, '')).toMatchObject({ code: 'INVALID_ARGUMENT' });
  });

  it('refuses a ciphertext moved to another record', () => {
    const kidA = 'ab_k_20261225_AAAAAAAAAAAA';
    const kidB = 'ab_k_20261225_BBBBBBBBBBBB';
    const factorId = '0193fe4c-7b1a-7c3e-9d2f-5a6b7c8d9e0f';
    const forKeyA = encryptAtRest(PLAINTEXT, signingKeyAad(kidA), keyring).envelope;
    const forFactor = encryptAtRest(PLAINTEXT, mfaTotpAad(factorId), keyring).envelope;

    expect(decryptAtRest(forKeyA, signingKeyAad(kidA), keyring).toString('utf8')).toBe(PLAINTEXT);
    expect(decryptError(forKeyA, signingKeyAad(kidB))).toMatchObject({ code: 'DECRYPTION_FAILED' });
    expect(decryptError(forKeyA, mfaTotpAad(factorId))).toMatchObject({
      code: 'DECRYPTION_FAILED',
    });
    expect(decryptError(forFactor, mfaTotpAad(factorId.replace(/f$/, 'e')))).toMatchObject({
      code: 'DECRYPTION_FAILED',
    });
  });

  it('fails with a different master key under the same version', () => {
    const otherRing = createMasterKeyring({ activeVersion: 1, keys: new Map([[1, keyV2]]) });

    expect(decryptError(envelope, AAD, otherRing)).toMatchObject({ code: 'DECRYPTION_FAILED' });
  });

  it('reports a key version missing from the keyring', () => {
    const v2Envelope = encryptAtRest(PLAINTEXT, AAD, rotatedKeyring).envelope;
    const error = decryptError(v2Envelope);

    expect(error).toMatchObject({ name: 'CryptoError', code: 'UNKNOWN_KEY_VERSION' });
    expect(decryptError(envelope.replace(/^v1:/, 'v7:'))).toMatchObject({
      code: 'UNKNOWN_KEY_VERSION',
    });
  });

  it('fails when the version prefix is switched to another known key', () => {
    expect(decryptError(envelope.replace(/^v1:/, 'v2:'), AAD, rotatedKeyring)).toMatchObject({
      code: 'DECRYPTION_FAILED',
    });
  });

  it.each([
    ['an empty string', ''],
    ['a lone version', 'v1'],
    ['a missing part', envelope.split(':').slice(0, 3).join(':')],
    ['an extra part', `${envelope}:AAAA`],
    ['a missing version prefix', envelope.replace(/^v1:/, '1:')],
    ['an uppercase version prefix', envelope.replace(/^v1:/, 'V1:')],
    ['version zero', envelope.replace(/^v1:/, 'v0:')],
    ['a version with a leading zero', envelope.replace(/^v1:/, 'v01:')],
    ['a negative version', envelope.replace(/^v1:/, 'v-1:')],
    ['a version beyond the integer column', envelope.replace(/^v1:/, 'v2147483648:')],
    ['an 11-byte IV', replacePart(envelope, 1, () => randomBytes(11).toString('base64url'))],
    ['a 13-byte IV', replacePart(envelope, 1, () => randomBytes(13).toString('base64url'))],
    ['an empty IV', replacePart(envelope, 1, () => '')],
    [
      'a tag truncated to 12 bytes',
      replacePart(envelope, 2, (part) =>
        Buffer.from(part, 'base64url').subarray(0, 12).toString('base64url'),
      ),
    ],
    [
      'a tag truncated to 4 bytes',
      replacePart(envelope, 2, (part) =>
        Buffer.from(part, 'base64url').subarray(0, 4).toString('base64url'),
      ),
    ],
    ['a 17-byte tag', replacePart(envelope, 2, () => randomBytes(17).toString('base64url'))],
    ['an empty ciphertext', replacePart(envelope, 3, () => '')],
    ['base64 padding', replacePart(envelope, 2, (part) => `${part}==`)],
    [
      'standard base64 instead of base64url',
      replacePart(envelope, 1, () => Buffer.alloc(12, 0xff).toString('base64')),
    ],
    ['non-canonical trailing bits', replacePart(envelope, 2, (part) => `${part.slice(0, -1)}B`)],
    ['a trailing newline', `${envelope}\n`],
    ['a leading space', ` ${envelope}`],
    ['another separator', envelope.replaceAll(':', '.')],
  ])('rejects an envelope with %s', (_label, malformed) => {
    const error = decryptError(malformed, AAD, rotatedKeyring);

    expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ENVELOPE' });
  });

  it('keeps inputs out of error messages', () => {
    const errors = [
      decryptError(replacePart(envelope, 3, flipBit)),
      decryptError(envelope, `${AAD}x`),
      decryptError(`${envelope}:AAAA`),
      decryptError(envelope.replace(/^v1:/, 'v7:')),
    ];

    for (const error of errors) {
      const message = (error as Error).message;
      for (const part of envelope.split(':').slice(1)) {
        expect(message).not.toContain(part);
      }
      expect(message).not.toContain(AAD);
      expect(message).not.toContain(PLAINTEXT);
    }
  });
});

describe('master key rotation', () => {
  it('decrypts old envelopes and encrypts new ones with the active version', () => {
    const oldEnvelope = encryptAtRest(PLAINTEXT, AAD, keyring);
    const newEnvelope = encryptAtRest(PLAINTEXT, AAD, rotatedKeyring);

    expect(oldEnvelope.keyVersion).toBe(1);
    expect(newEnvelope.keyVersion).toBe(2);
    expect(newEnvelope.envelope.startsWith('v2:')).toBe(true);
    expect(decryptAtRest(oldEnvelope.envelope, AAD, rotatedKeyring).toString('utf8')).toBe(
      PLAINTEXT,
    );
    expect(decryptAtRest(newEnvelope.envelope, AAD, rotatedKeyring).toString('utf8')).toBe(
      PLAINTEXT,
    );
  });

  it('re-encrypts a record under the new version', () => {
    const oldEnvelope = encryptAtRest(PLAINTEXT, AAD, keyring).envelope;

    const reencrypted = encryptAtRest(
      decryptAtRest(oldEnvelope, AAD, rotatedKeyring),
      AAD,
      rotatedKeyring,
    );
    const withoutOldKey = createMasterKeyring({ activeVersion: 2, keys: new Map([[2, keyV2]]) });

    expect(reencrypted.keyVersion).toBe(2);
    expect(decryptAtRest(reencrypted.envelope, AAD, withoutOldKey).toString('utf8')).toBe(
      PLAINTEXT,
    );
    expect(decryptError(oldEnvelope, AAD, withoutOldKey)).toMatchObject({
      code: 'UNKNOWN_KEY_VERSION',
    });
  });
});

describe('a keyring that createMasterKeyring did not build', () => {
  const { envelope } = encryptAtRest(PLAINTEXT, AAD, keyring);

  function handBuilt(activeVersion: unknown, key: unknown): MasterKeyring {
    return untyped({ activeVersion, keys: new Map([[activeVersion, key]]) });
  }

  it.each([
    ['a string of 32 characters', 'k'.repeat(32)],
    ['a raw 32-byte buffer', keyV1],
    ['a 16-byte secret KeyObject', createSecretKey(randomBytes(16))],
    ['a 64-byte secret KeyObject', createSecretKey(randomBytes(64))],
    ['a private KeyObject', generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey],
    ['an object that looks like a 32-byte KeyObject', { type: 'secret', symmetricKeySize: 32 }],
  ])('is refused when its key is %s', (_label, key) => {
    const ring = handBuilt(1, key);

    for (const error of [
      thrownBy(() => encryptAtRest(PLAINTEXT, AAD, ring)),
      thrownBy(() => decryptAtRest(envelope, AAD, ring)),
    ]) {
      expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
      expect((error as Error).message).toBe(
        'Master keyring must be built with createMasterKeyring',
      );
    }
  });

  it.each([0, 1.5, '1', 2_147_483_648])(
    'is refused when its active version is %j, which is not a key version',
    (activeVersion) => {
      const ring = handBuilt(activeVersion, createSecretKey(keyV1));

      expect(thrownBy(() => encryptAtRest(PLAINTEXT, AAD, ring))).toMatchObject({
        name: 'CryptoError',
        code: 'INVALID_ARGUMENT',
      });
    },
  );

  it('is accepted when it holds what createMasterKeyring would have stored', () => {
    const ring = handBuilt(1, createSecretKey(keyV1));

    expect(decryptAtRest(envelope, AAD, ring).toString('utf8')).toBe(PLAINTEXT);
    expect(
      decryptAtRest(encryptAtRest(PLAINTEXT, AAD, ring).envelope, AAD, keyring).toString('utf8'),
    ).toBe(PLAINTEXT);
  });
});

describe('AAD builders', () => {
  it('build the context strings of SEC-04', () => {
    expect(signingKeyAad('ab_k_20261225_AAAAAAAAAAAA')).toBe(
      'signing_key:ab_k_20261225_AAAAAAAAAAAA',
    );
    expect(mfaTotpAad('0193fe4c-7b1a-7c3e-9d2f-5a6b7c8d9e0f')).toBe(
      'mfa_totp:0193fe4c-7b1a-7c3e-9d2f-5a6b7c8d9e0f',
    );
  });

  it('reject an empty identifier', () => {
    expect(thrownBy(() => signingKeyAad(''))).toMatchObject({ code: 'INVALID_ARGUMENT' });
    expect(thrownBy(() => mfaTotpAad(''))).toMatchObject({ code: 'INVALID_ARGUMENT' });
  });

  it.each([
    ['an object', { id: '0193fe4c-7b1a-7c3e-9d2f-5a6b7c8d9e0f' }],
    ['a number', 42],
    ['an array', ['0193fe4c-7b1a-7c3e-9d2f-5a6b7c8d9e0f']],
    ['undefined', undefined],
    ['null', null],
  ])('reject an identifier that is %s instead of coercing it', (_label, value) => {
    const identifier: string = untyped(value);

    expect(thrownBy(() => signingKeyAad(identifier))).toMatchObject({
      name: 'CryptoError',
      code: 'INVALID_ARGUMENT',
    });
    expect(thrownBy(() => mfaTotpAad(identifier))).toMatchObject({
      name: 'CryptoError',
      code: 'INVALID_ARGUMENT',
    });
  });
});

describe('an AAD that is not a string', () => {
  it.each([
    ['an array of one string', [AAD]],
    ['the bytes of the string', Buffer.from(AAD, 'utf8')],
    ['an object', { aad: AAD }],
    ['undefined', undefined],
  ])('is refused when it is %s', (_label, value) => {
    const aad: string = untyped(value);
    const { envelope } = encryptAtRest(PLAINTEXT, AAD, keyring);

    for (const error of [
      thrownBy(() => encryptAtRest(PLAINTEXT, aad, keyring)),
      thrownBy(() => decryptAtRest(envelope, aad, keyring)),
    ]) {
      expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_ARGUMENT' });
    }
  });
});
