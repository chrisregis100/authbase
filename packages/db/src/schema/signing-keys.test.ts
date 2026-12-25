import { describe, expect, it } from 'vitest';

import type { NewSigningKey, PublicJwk } from './signing-keys.js';

// The assertions of this file are made by the type checker (`pnpm typecheck`):
// a `@ts-expect-error` line that stops being an error fails the build.

// Structural copies of `PublicSigningJwk` and `PrivateSigningJwk` of
// @authbase/crypto. The schema types stay independent of that package; the
// development seed is what imports it.
interface CryptoRsaPublicJwk {
  readonly kty: 'RSA';
  readonly kid: string;
  readonly alg: 'RS256';
  readonly use: 'sig';
  readonly n: string;
  readonly e: string;
}

interface CryptoEcPublicJwk {
  readonly kty: 'EC';
  readonly kid: string;
  readonly alg: 'ES256';
  readonly use: 'sig';
  readonly crv: 'P-256';
  readonly x: string;
  readonly y: string;
}

interface CryptoRsaPrivateJwk extends CryptoRsaPublicJwk {
  readonly d: string;
  readonly p: string;
  readonly q: string;
  readonly dp: string;
  readonly dq: string;
  readonly qi: string;
}

interface CryptoEcPrivateJwk extends CryptoEcPublicJwk {
  readonly d: string;
}

type CryptoPublicJwk = CryptoRsaPublicJwk | CryptoEcPublicJwk;

const ecPublic: CryptoEcPublicJwk = {
  kty: 'EC',
  kid: 'ab_k_20261225_typeCheckOnly',
  alg: 'ES256',
  use: 'sig',
  crv: 'P-256',
  x: 'x',
  y: 'y',
};
const ecPrivate: CryptoEcPrivateJwk = { ...ecPublic, d: 'd' };
const rsaPublic: CryptoRsaPublicJwk = {
  kty: 'RSA',
  kid: 'ab_k_20261225_typeCheckOnly',
  alg: 'RS256',
  use: 'sig',
  n: 'n',
  e: 'AQAB',
};
const rsaPrivate: CryptoRsaPrivateJwk = {
  ...rsaPublic,
  d: 'd',
  p: 'p',
  q: 'q',
  dp: 'dp',
  dq: 'dq',
  qi: 'qi',
};

describe('PublicJwk, the type of signing_keys.public_jwk', () => {
  it('accepts the public JWK of @authbase/crypto and is accepted where one is expected', () => {
    const fromCrypto: CryptoPublicJwk[] = [ecPublic, rsaPublic];
    const stored: PublicJwk[] = fromCrypto;
    const read: CryptoPublicJwk[] = stored;

    expect(read).toHaveLength(2);
  });

  it('refuses a private JWK, which has every member of a public one', () => {
    // @ts-expect-error -- `d` is a private member
    const ec: PublicJwk = ecPrivate;
    // @ts-expect-error -- `d`, `p`, `q`, `dp`, `dq` and `qi` are private members
    const rsa: PublicJwk = rsaPrivate;
    const row: NewSigningKey = {
      kid: ecPrivate.kid,
      // @ts-expect-error -- nor in the values of an insert
      publicJwk: ecPrivate,
      privateKeyEncrypted: 'never inserted',
    };

    expect([ec, rsa, row]).toHaveLength(3);
  });

  it('refuses what is not a JWK object with exactly the known members', () => {
    // @ts-expect-error -- a serialised JWK
    const serialized: PublicJwk = JSON.stringify(ecPublic);
    // @ts-expect-error -- a JWK set or an array
    const array: PublicJwk = [ecPublic];
    // @ts-expect-error -- an unknown member in a literal
    const extra: PublicJwk = { ...ecPublic, key_ops: ['verify'] };
    // @ts-expect-error -- a symmetric key
    const symmetric: PublicJwk = { kty: 'oct', kid: 'k', alg: 'HS256', use: 'sig', k: 'secret' };
    // @ts-expect-error -- an algorithm that does not match the key type
    const mismatched: PublicJwk = { ...ecPublic, alg: 'RS256' };
    const open: Record<string, unknown> = { ...ecPublic };
    // @ts-expect-error -- the open type the column had before
    const fromOpen: PublicJwk = open;

    expect([serialized, array, extra, symmetric, mismatched, fromOpen]).toHaveLength(6);
  });
});
