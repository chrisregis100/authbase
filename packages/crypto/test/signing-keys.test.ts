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

import { thrownBy } from './helpers.js';

const PRIVATE_PARAMETERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];
const ISSUER = 'https://auth.authbase.test';
const NOW = new Date('2026-12-25T08:16:00Z');

const keyring = createMasterKeyring({ activeVersion: 1, keys: new Map([[1, randomBytes(32)]]) });

let rsaKey: GeneratedSigningKey;
let ecKey: GeneratedSigningKey;
let otherEcKey: GeneratedSigningKey;

beforeAll(async () => {
  [rsaKey, ecKey, otherEcKey] = await Promise.all([
    generateSigningKey('RS256', { now: NOW, rsaModulusLength: 2048 }),
    generateSigningKey('ES256', { now: NOW }),
    generateSigningKey('ES256', { now: NOW }),
  ]);
});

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
    ['a modulus that is not base64url', () => ({ ...rsaKey.publicJwk, n: 'not base64url!' })],
    ['a numeric exponent', () => ({ ...rsaKey.publicJwk, e: 65537 })],
    ['an RSA exponent of one', () => ({ ...rsaKey.publicJwk, e: 'AQ' })],
    ['an even RSA exponent', () => ({ ...rsaKey.publicJwk, e: 'Ag' })],
    ['a zero-padded RSA exponent', () => ({ ...rsaKey.publicJwk, e: 'AAEAAQ' })],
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
