import { createHash, randomBytes } from 'node:crypto';

import { SignJWT, importJWK, jwtVerify } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  SIGNING_ALGORITHMS,
  computeJwkThumbprint,
  createMasterKeyring,
  decryptAtRest,
  encryptAtRest,
  generateSigningKey,
  parsePrivateSigningJwk,
  signingKeyAad,
  toPublicSigningJwk,
} from '../src/index.js';
import type { GeneratedSigningKey, PrivateSigningJwk, PublicSigningJwk } from '../src/index.js';

import { flipBit, thrownBy } from './helpers.js';

const PRIVATE_PARAMETERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];
const ISSUER = 'https://auth.authbase.test';
const NOW = new Date('2026-12-25T08:16:00Z');

const keyring = createMasterKeyring({ activeVersion: 1, keys: new Map([[1, randomBytes(32)]]) });

let rsaKey: GeneratedSigningKey;
let otherRsaKey: GeneratedSigningKey;
let ecKey: GeneratedSigningKey;
let otherEcKey: GeneratedSigningKey;

beforeAll(async () => {
  [rsaKey, otherRsaKey, ecKey, otherEcKey] = await Promise.all([
    generateSigningKey('RS256', { now: NOW, rsaModulusLength: 2048 }),
    generateSigningKey('RS256', { now: NOW, rsaModulusLength: 2048 }),
    generateSigningKey('ES256', { now: NOW }),
    generateSigningKey('ES256', { now: NOW }),
  ]);
});

function rsaModulus(): Buffer {
  if (rsaKey.publicJwk.kty !== 'RSA') {
    throw new Error('expected an RSA key');
  }
  return Buffer.from(rsaKey.publicJwk.n, 'base64url');
}

function withModulus(modulus: Buffer): unknown {
  return { ...rsaKey.publicJwk, n: modulus.toString('base64url') };
}

function withLeadingZero(base64Url: string): string {
  return Buffer.concat([Buffer.alloc(1), Buffer.from(base64Url, 'base64url')]).toString(
    'base64url',
  );
}

async function signToken(privateJwk: PrivateSigningJwk): Promise<string> {
  return new SignJWT({ sid: '0193fe4c-7b1a-7c3e-9d2f-5a6b7c8d9e0f' })
    .setProtectedHeader({ alg: privateJwk.alg, typ: 'JWT', kid: privateJwk.kid })
    .setIssuer(ISSUER)
    .setSubject('0193fe4c-7b1a-7c3e-9d2f-000000000001')
    .setIssuedAt()
    .setExpirationTime('15m')
    .sign(await importJWK(privateJwk, privateJwk.alg));
}

async function verifyToken(token: string, publicJwk: PublicSigningJwk) {
  return jwtVerify(token, await importJWK(publicJwk, publicJwk.alg), {
    issuer: ISSUER,
    algorithms: [publicJwk.alg],
  });
}

function rfc7638Thumbprint(jwk: PublicSigningJwk): string {
  const canonical =
    jwk.kty === 'RSA'
      ? `{"e":"${jwk.e}","kty":"RSA","n":"${jwk.n}"}`
      : `{"crv":"${jwk.crv}","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`;
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

describe('generateSigningKey', () => {
  it('supports exactly RS256 and ES256', () => {
    expect(SIGNING_ALGORITHMS).toEqual(['RS256', 'ES256']);
  });

  it('generates an RS256 key', () => {
    expect(rsaKey.algorithm).toBe('RS256');
    expect(rsaKey.kid).toMatch(/^ab_k_20261225_[0-9A-Za-z]{12}$/);
    expect(Object.keys(rsaKey.publicJwk).sort()).toEqual(['alg', 'e', 'kid', 'kty', 'n', 'use']);
    expect(rsaKey.publicJwk).toMatchObject({
      kty: 'RSA',
      alg: 'RS256',
      use: 'sig',
      kid: rsaKey.kid,
      e: 'AQAB',
    });
  });

  it('generates an ES256 key on P-256', () => {
    expect(ecKey.algorithm).toBe('ES256');
    expect(ecKey.kid).toMatch(/^ab_k_20261225_[0-9A-Za-z]{12}$/);
    expect(Object.keys(ecKey.publicJwk).sort()).toEqual([
      'alg',
      'crv',
      'kid',
      'kty',
      'use',
      'x',
      'y',
    ]);
    expect(ecKey.publicJwk).toMatchObject({
      kty: 'EC',
      crv: 'P-256',
      alg: 'ES256',
      use: 'sig',
      kid: ecKey.kid,
    });
  });

  it('uses a 3072-bit modulus for RS256 by default', async () => {
    const { publicJwk } = await generateSigningKey('RS256');
    if (publicJwk.kty !== 'RSA' || rsaKey.publicJwk.kty !== 'RSA') {
      throw new Error('expected RSA keys');
    }

    expect(Buffer.from(publicJwk.n, 'base64url')).toHaveLength(384);
    expect(Buffer.from(rsaKey.publicJwk.n, 'base64url')).toHaveLength(256);
  }, 120_000);

  it('gives every key its own kid and key material', () => {
    expect(ecKey.kid).not.toBe(otherEcKey.kid);
    expect(ecKey.thumbprint).not.toBe(otherEcKey.thumbprint);
    expect(ecKey.serializedPrivateJwk).not.toBe(otherEcKey.serializedPrivateJwk);
  });

  it('rejects other algorithms and weak RSA moduli', async () => {
    await expect(generateSigningKey('HS256' as never)).rejects.toMatchObject({
      name: 'CryptoError',
      code: 'INVALID_ARGUMENT',
    });
    await expect(generateSigningKey('EdDSA' as never)).rejects.toMatchObject({
      code: 'INVALID_ARGUMENT',
    });
    await expect(
      generateSigningKey('RS256', { rsaModulusLength: 1024 as never }),
    ).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });
  });
});

describe('public JWK', () => {
  it('carries no private parameter', () => {
    for (const key of [rsaKey, ecKey]) {
      const serialized = JSON.stringify(key.publicJwk);
      const privateJwk = parsePrivateSigningJwk(key.serializedPrivateJwk);

      for (const parameter of PRIVATE_PARAMETERS) {
        expect(key.publicJwk).not.toHaveProperty(parameter);
      }
      expect(serialized).not.toContain(privateJwk.d);
      if (privateJwk.kty === 'RSA') {
        for (const secret of [
          privateJwk.p,
          privateJwk.q,
          privateJwk.dp,
          privateJwk.dq,
          privateJwk.qi,
        ]) {
          expect(serialized).not.toContain(secret);
        }
      }
    }
  });

  it('is what toPublicSigningJwk derives from the private JWK', () => {
    for (const key of [rsaKey, ecKey]) {
      const privateJwk = parsePrivateSigningJwk(key.serializedPrivateJwk);

      expect(toPublicSigningJwk(privateJwk)).toEqual(key.publicJwk);
      expect(toPublicSigningJwk(key.publicJwk)).toEqual(key.publicJwk);
    }
  });

  it('drops every member that is not a public parameter', () => {
    const polluted = {
      ...parsePrivateSigningJwk(rsaKey.serializedPrivateJwk),
      oth: [{ r: 'AQAB', d: 'AQAB', t: 'AQAB' }],
      k: 'c3ltbWV0cmljLWtleQ',
      key_ops: ['sign'],
      x5c: ['AAAA'],
      custom: 'value',
    };

    expect(toPublicSigningJwk(polluted)).toEqual(rsaKey.publicJwk);
    expect(Object.keys(toPublicSigningJwk(polluted)).sort()).toEqual([
      'alg',
      'e',
      'kid',
      'kty',
      'n',
      'use',
    ]);
  });

  it.each([
    ['null', null],
    ['a string', 'jwk'],
    ['an array', []],
    ['a JWK without kid', { kty: 'EC', alg: 'ES256', use: 'sig', crv: 'P-256' }],
    ['an encryption key', () => ({ ...ecKey.publicJwk, use: 'enc' })],
    ['a JWK without use', () => ({ ...ecKey.publicJwk, use: undefined })],
    ['a symmetric key', { kty: 'oct', alg: 'HS256', use: 'sig', kid: 'k', k: 'c2VjcmV0' }],
    ['an RSA key declared ES256', () => ({ ...rsaKey.publicJwk, alg: 'ES256' })],
    ['an RSA key declared PS256', () => ({ ...rsaKey.publicJwk, alg: 'PS256' })],
    ['an EC key declared RS256', () => ({ ...ecKey.publicJwk, alg: 'RS256' })],
    ['an EC key on P-384', () => ({ ...ecKey.publicJwk, crv: 'P-384' })],
    ['an EC key without y', () => ({ ...ecKey.publicJwk, y: undefined })],
    ['an EC coordinate of the wrong size', () => ({ ...ecKey.publicJwk, x: 'AQAB' })],
    [
      'an EC point that is not on P-256',
      () => ({
        ...ecKey.publicJwk,
        y: flipBit(ecKey.publicJwk.kty === 'EC' ? ecKey.publicJwk.y : ''),
      }),
    ],
    [
      'the EC point (0, 0)',
      () => {
        const zero = Buffer.alloc(32).toString('base64url');
        return { ...ecKey.publicJwk, x: zero, y: zero };
      },
    ],
    [
      'an EC x coordinate taken from another key',
      () => ({ ...ecKey.publicJwk, x: (otherEcKey.publicJwk as { x: string }).x }),
    ],
    [
      'a 1024-bit RSA modulus',
      () => ({ ...rsaKey.publicJwk, n: Buffer.alloc(128, 0xc3).toString('base64url') }),
    ],
    [
      'a 2047-bit RSA modulus',
      () => ({
        ...rsaKey.publicJwk,
        n: Buffer.concat([Buffer.from([0x7f]), Buffer.alloc(255, 0xff)]).toString('base64url'),
      }),
    ],
    [
      'a zero-padded RSA modulus',
      () => ({
        ...rsaKey.publicJwk,
        n: Buffer.concat([Buffer.alloc(128), Buffer.alloc(128, 0xc3)]).toString('base64url'),
      }),
    ],
    [
      'a 2048-bit RSA modulus with a leading zero octet',
      () => withModulus(Buffer.concat([Buffer.alloc(1), rsaModulus()])),
    ],
    [
      'an even RSA modulus',
      () => {
        const modulus = rsaModulus();
        modulus[modulus.length - 1] = (modulus[modulus.length - 1] ?? 0) & 0xfe;
        return withModulus(modulus);
      },
    ],
    [
      'a 2049-bit RSA modulus',
      () => withModulus(Buffer.concat([Buffer.from([0x01]), Buffer.alloc(256, 0xff)])),
    ],
    ['a 2056-bit RSA modulus', () => withModulus(Buffer.alloc(257, 0xff))],
    [
      'a 3071-bit RSA modulus',
      () => withModulus(Buffer.concat([Buffer.from([0x7f]), Buffer.alloc(383, 0xff)])),
    ],
    ['an 8192-bit RSA modulus', () => withModulus(Buffer.alloc(1024, 0xff))],
    ['a modulus that is not base64url', () => ({ ...rsaKey.publicJwk, n: 'not base64url!' })],
    ['a numeric exponent', () => ({ ...rsaKey.publicJwk, e: 65537 })],
    ['a missing RSA exponent', () => ({ ...rsaKey.publicJwk, e: undefined })],
    ['an RSA exponent of one', () => ({ ...rsaKey.publicJwk, e: 'AQ' })],
    ['an RSA exponent of two', () => ({ ...rsaKey.publicJwk, e: 'Ag' })],
    ['an RSA exponent of three', () => ({ ...rsaKey.publicJwk, e: 'Aw' })],
    ['an even RSA exponent (65536)', () => ({ ...rsaKey.publicJwk, e: 'AQAA' })],
    ['an odd RSA exponent other than 65537 (65539)', () => ({ ...rsaKey.publicJwk, e: 'AQAD' })],
    ['a 33-bit RSA exponent (2^32 + 1)', () => ({ ...rsaKey.publicJwk, e: 'AQAAAAE' })],
    ['a zero-padded RSA exponent', () => ({ ...rsaKey.publicJwk, e: 'AAEAAQ' })],
    ['a padded base64 RSA exponent', () => ({ ...rsaKey.publicJwk, e: 'AQAB==' })],
    [
      'an RSA exponent equal to the modulus',
      () => {
        const n = Buffer.concat([Buffer.from([0x80]), Buffer.alloc(255)]).toString('base64url');
        return { ...rsaKey.publicJwk, n, e: n };
      },
    ],
  ])('refuses %s', (_label, input) => {
    const jwk: unknown = typeof input === 'function' ? input() : input;

    expect(thrownBy(() => toPublicSigningJwk(jwk))).toMatchObject({
      name: 'CryptoError',
      code: 'INVALID_SIGNING_KEY',
    });
  });
});

describe('computeJwkThumbprint', () => {
  it('matches the example of RFC 7638 section 3.1', async () => {
    const jwk = toPublicSigningJwk({
      kty: 'RSA',
      n: [
        '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt',
        'VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6',
        '4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD',
        'W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9',
        '1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINH',
        'aQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
      ].join(''),
      e: 'AQAB',
      alg: 'RS256',
      kid: '2011-04-29',
      use: 'sig',
    });

    await expect(computeJwkThumbprint(jwk)).resolves.toBe(
      'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs',
    );
  });

  it('is the SHA-256 of the canonical JSON of the required public members', async () => {
    for (const key of [rsaKey, ecKey]) {
      expect(key.thumbprint).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(key.thumbprint).toBe(rfc7638Thumbprint(key.publicJwk));
      await expect(computeJwkThumbprint(key.publicJwk)).resolves.toBe(key.thumbprint);
    }
  });

  it('does not depend on kid', async () => {
    const renamed = { ...ecKey.publicJwk, kid: 'ab_k_20270101_renamedKid00' };

    await expect(computeJwkThumbprint(renamed)).resolves.toBe(ecKey.thumbprint);
  });
});

describe('private key serialization', () => {
  it('reloads into a key that signs tokens the public JWK verifies', async () => {
    for (const key of [rsaKey, ecKey]) {
      const privateJwk = parsePrivateSigningJwk(key.serializedPrivateJwk);
      const token = await signToken(privateJwk);
      const { protectedHeader, payload } = await verifyToken(token, key.publicJwk);

      expect(privateJwk).toMatchObject({ kid: key.kid, alg: key.algorithm, use: 'sig' });
      expect(protectedHeader).toEqual({ alg: key.algorithm, typ: 'JWT', kid: key.kid });
      expect(payload.iss).toBe(ISSUER);
    }
  });

  it('produces signatures that another key does not verify', async () => {
    const token = await signToken(parsePrivateSigningJwk(ecKey.serializedPrivateJwk));

    await expect(verifyToken(token, otherEcKey.publicJwk)).rejects.toThrow();
    await expect(verifyToken(token, rsaKey.publicJwk)).rejects.toThrow();
  });

  it('survives encryption at rest bound to its kid', async () => {
    for (const key of [rsaKey, ecKey]) {
      const { envelope, keyVersion } = encryptAtRest(
        key.serializedPrivateJwk,
        signingKeyAad(key.kid),
        keyring,
      );
      const decrypted = decryptAtRest(envelope, signingKeyAad(key.kid), keyring).toString('utf8');
      const token = await signToken(parsePrivateSigningJwk(decrypted));

      expect(keyVersion).toBe(1);
      expect(decrypted).toBe(key.serializedPrivateJwk);
      await expect(verifyToken(token, key.publicJwk)).resolves.toBeDefined();
    }
  });

  it('cannot be decrypted under the kid of another key', () => {
    const { envelope } = encryptAtRest(
      ecKey.serializedPrivateJwk,
      signingKeyAad(ecKey.kid),
      keyring,
    );

    expect(
      thrownBy(() => decryptAtRest(envelope, signingKeyAad(otherEcKey.kid), keyring)),
    ).toMatchObject({ code: 'DECRYPTION_FAILED' });
  });

  it('refuses a public JWK, truncated JSON and non-objects', () => {
    const inputs = [
      JSON.stringify(ecKey.publicJwk),
      JSON.stringify(rsaKey.publicJwk),
      JSON.stringify({ ...parsePrivateSigningJwk(rsaKey.serializedPrivateJwk), qi: undefined }),
      JSON.stringify({ ...parsePrivateSigningJwk(ecKey.serializedPrivateJwk), d: 'AQAB' }),
      ecKey.serializedPrivateJwk.slice(0, -1),
      'null',
      '[]',
      '',
    ];

    for (const input of inputs) {
      expect(thrownBy(() => parsePrivateSigningJwk(input))).toMatchObject({
        name: 'CryptoError',
        code: 'INVALID_SIGNING_KEY',
      });
    }
  });

  it.each(['d', 'p', 'q', 'dp', 'dq', 'qi'] as const)(
    'refuses an RSA private parameter %s with a leading zero octet',
    (name) => {
      const privateJwk = parsePrivateSigningJwk(rsaKey.serializedPrivateJwk);
      if (privateJwk.kty !== 'RSA') {
        throw new Error('expected an RSA key');
      }
      const padded = { ...privateJwk, [name]: withLeadingZero(privateJwk[name]) };

      expect(thrownBy(() => parsePrivateSigningJwk(JSON.stringify(padded)))).toMatchObject({
        name: 'CryptoError',
        code: 'INVALID_SIGNING_KEY',
      });
    },
  );

  it.each([
    [
      'RSA private parameters of another key',
      () => ({ ...parsePrivateSigningJwk(otherRsaKey.serializedPrivateJwk), ...rsaKey.publicJwk }),
    ],
    [
      'an RSA modulus of another key',
      () => ({
        ...parsePrivateSigningJwk(rsaKey.serializedPrivateJwk),
        n: (otherRsaKey.publicJwk as { n: string }).n,
      }),
    ],
    [
      'RSA private parameters all equal to one',
      () => ({ ...rsaKey.publicJwk, d: 'AQ', p: 'AQ', q: 'AQ', dp: 'AQ', dq: 'AQ', qi: 'AQ' }),
    ],
    [
      'an even RSA prime factor, which OpenSSL refuses to sign with',
      () => {
        const privateJwk = parsePrivateSigningJwk(rsaKey.serializedPrivateJwk);
        const factor = Buffer.from(privateJwk.kty === 'RSA' ? privateJwk.p : '', 'base64url');
        factor[factor.length - 1] = (factor[factor.length - 1] ?? 0) & 0xfe;
        return { ...privateJwk, p: factor.toString('base64url') };
      },
    ],
    [
      'an RSA private exponent longer than the modulus',
      () => ({
        ...parsePrivateSigningJwk(rsaKey.serializedPrivateJwk),
        d: Buffer.alloc(300, 0xff).toString('base64url'),
      }),
    ],
    [
      'an EC private key of another key',
      () => ({ ...ecKey.publicJwk, d: parsePrivateSigningJwk(otherEcKey.serializedPrivateJwk).d }),
    ],
    [
      'an EC public point of another key',
      () => ({ ...parsePrivateSigningJwk(ecKey.serializedPrivateJwk), ...otherEcKey.publicJwk }),
    ],
    [
      'an EC private key of zero',
      () => ({ ...ecKey.publicJwk, d: Buffer.alloc(32).toString('base64url') }),
    ],
    [
      'an EC private key above the group order',
      () => ({ ...ecKey.publicJwk, d: Buffer.alloc(32, 0xff).toString('base64url') }),
    ],
  ])('refuses %s', (_label, build) => {
    const serialized = JSON.stringify(build());
    const error = thrownBy(() => parsePrivateSigningJwk(serialized));

    expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_SIGNING_KEY' });
    expect(error).not.toHaveProperty('cause');
    expect((error as Error).message).toBe(
      'Invalid signing JWK: private parameters do not match the public key',
    );
  });

  it('never quotes key material in its errors', () => {
    const privateJwk = parsePrivateSigningJwk(ecKey.serializedPrivateJwk);
    if (privateJwk.kty !== 'EC') {
      throw new Error('expected an EC key');
    }
    const truncated = ecKey.serializedPrivateJwk.slice(0, -1);
    const errors = [
      thrownBy(() => parsePrivateSigningJwk(truncated)),
      thrownBy(() => parsePrivateSigningJwk(`${privateJwk.d}${ecKey.serializedPrivateJwk}`)),
      thrownBy(() => parsePrivateSigningJwk(JSON.stringify({ ...privateJwk, alg: 'RS256' }))),
      thrownBy(() => toPublicSigningJwk({ ...privateJwk, x: `${privateJwk.d}!` })),
    ];

    for (const error of errors) {
      expect(error).toMatchObject({ code: 'INVALID_SIGNING_KEY' });
      expect(error).not.toHaveProperty('cause');
      expect((error as Error).message).not.toContain(privateJwk.d);
      expect((error as Error).message).not.toContain(privateJwk.d.slice(0, 8));
      expect((error as Error).message).not.toContain(privateJwk.x);
    }
  });
});
