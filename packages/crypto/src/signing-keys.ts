import { calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose';

import { decodeBase64Url } from './encoding.js';
import { CryptoError } from './errors.js';
import { generateKid } from './tokens.js';

export const SIGNING_ALGORITHMS = ['RS256', 'ES256'] as const;
export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];

const RSA_MODULUS_LENGTHS = [2048, 3072, 4096] as const;
export type RsaModulusLength = (typeof RSA_MODULUS_LENGTHS)[number];

const RSA_DEFAULT_MODULUS_LENGTH = 3072;
const RSA_MIN_MODULUS_LENGTH_BYTES = 256;
const P256_COORDINATE_LENGTH_BYTES = 32;

export interface RsaPublicSigningJwk {
  readonly kty: 'RSA';
  readonly kid: string;
  readonly alg: 'RS256';
  readonly use: 'sig';
  readonly n: string;
  readonly e: string;
}

export interface EcPublicSigningJwk {
  readonly kty: 'EC';
  readonly kid: string;
  readonly alg: 'ES256';
  readonly use: 'sig';
  readonly crv: 'P-256';
  readonly x: string;
  readonly y: string;
}

export type PublicSigningJwk = RsaPublicSigningJwk | EcPublicSigningJwk;

export interface RsaPrivateSigningJwk extends RsaPublicSigningJwk {
  readonly d: string;
  readonly p: string;
  readonly q: string;
  readonly dp: string;
  readonly dq: string;
  readonly qi: string;
}

export interface EcPrivateSigningJwk extends EcPublicSigningJwk {
  readonly d: string;
}

export type PrivateSigningJwk = RsaPrivateSigningJwk | EcPrivateSigningJwk;

export interface GenerateSigningKeyOptions {
  /** Clock for the date part of the `kid`. Defaults to the current time. */
  readonly now?: Date;
  /** RSA modulus size in bits for `RS256`. Defaults to 3072. */
  readonly rsaModulusLength?: RsaModulusLength;
}

export interface GeneratedSigningKey {
  readonly kid: string;
  readonly algorithm: SigningAlgorithm;
  /** Value for `signing_keys.public_jwk`. */
  readonly publicJwk: PublicSigningJwk;
  /** RFC 7638 SHA-256 thumbprint of `publicJwk`, base64url. */
  readonly thumbprint: string;
  /**
   * Secret. JSON of the private JWK: encrypt it with `encryptAtRest` and `signingKeyAad(kid)`,
   * then read it back with `parsePrivateSigningJwk`.
   */
  readonly serializedPrivateJwk: string;
}

function invalidSigningKey(reason: string): CryptoError {
  return new CryptoError('INVALID_SIGNING_KEY', `Invalid signing JWK: ${reason}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readParameter(jwk: Record<string, unknown>, name: string, byteLength?: number): string {
  const value = jwk[name];
  const decoded = typeof value === 'string' ? decodeBase64Url(value) : undefined;
  if (
    typeof value !== 'string' ||
    decoded === undefined ||
    (byteLength !== undefined && decoded.byteLength !== byteLength)
  ) {
    throw invalidSigningKey(`parameter "${name}" is missing or malformed`);
  }
  return value;
}

function readRsaUnsignedInteger(jwk: Record<string, unknown>, name: string) {
  const value = readParameter(jwk, name);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.byteLength === 0 || bytes[0] === 0) {
    throw invalidSigningKey(`parameter "${name}" is not a minimally encoded unsigned integer`);
  }
  return { value, bytes };
}

/**
 * Returns the public JWK of a signing key, given its public or private JWK. The result is built
 * from the public parameters only, so no private parameter, known or not, can pass through.
 */
export function toPublicSigningJwk(jwk: unknown): PublicSigningJwk {
  if (!isRecord(jwk)) {
    throw invalidSigningKey('not an object');
  }
  const { kid, kty, alg } = jwk;
  if (typeof kid !== 'string' || kid.length === 0) {
    throw invalidSigningKey('"kid" is missing');
  }
  if (jwk.use !== 'sig') {
    throw invalidSigningKey('"use" must be "sig"');
  }
  if (kty === 'RSA' && alg === 'RS256') {
    const { value: n, bytes: modulus } = readRsaUnsignedInteger(jwk, 'n');
    if (
      modulus.byteLength < RSA_MIN_MODULUS_LENGTH_BYTES ||
      (modulus.byteLength === RSA_MIN_MODULUS_LENGTH_BYTES && modulus.readUInt8(0) < 0x80)
    ) {
      throw invalidSigningKey('RSA modulus is shorter than 2048 bits');
    }
    const { value: e, bytes: exponent } = readRsaUnsignedInteger(jwk, 'e');
    const isExponentAtLeastThree = exponent.byteLength > 1 || exponent.readUInt8(0) >= 3;
    const isExponentOdd = exponent.readUInt8(exponent.byteLength - 1) % 2 === 1;
    const isExponentLessThanModulus =
      exponent.byteLength < modulus.byteLength ||
      (exponent.byteLength === modulus.byteLength && Buffer.compare(exponent, modulus) < 0);
    if (!isExponentAtLeastThree || !isExponentOdd || !isExponentLessThanModulus) {
      throw invalidSigningKey('RSA public exponent is invalid');
    }
    return { kty, kid, alg, use: 'sig', n, e };
  }
  if (kty === 'EC' && alg === 'ES256' && jwk.crv === 'P-256') {
    return {
      kty,
      kid,
      alg,
      use: 'sig',
      crv: 'P-256',
      x: readParameter(jwk, 'x', P256_COORDINATE_LENGTH_BYTES),
      y: readParameter(jwk, 'y', P256_COORDINATE_LENGTH_BYTES),
    };
  }
  throw invalidSigningKey('"kty", "alg" and "crv" must describe an RS256 or ES256 (P-256) key');
}

function toPrivateSigningJwk(jwk: unknown): PrivateSigningJwk {
  const publicJwk = toPublicSigningJwk(jwk);
  const source = jwk as Record<string, unknown>;
  if (publicJwk.kty === 'EC') {
    return { ...publicJwk, d: readParameter(source, 'd', P256_COORDINATE_LENGTH_BYTES) };
  }
  return {
    ...publicJwk,
    d: readParameter(source, 'd'),
    p: readParameter(source, 'p'),
    q: readParameter(source, 'q'),
    dp: readParameter(source, 'dp'),
    dq: readParameter(source, 'dq'),
    qi: readParameter(source, 'qi'),
  };
}

/** RFC 7638 SHA-256 thumbprint, base64url: the fingerprint shown for a key in the admin console. */
export async function computeJwkThumbprint(jwk: PublicSigningJwk): Promise<string> {
  return calculateJwkThumbprint(toPublicSigningJwk(jwk), 'sha256');
}

/**
 * Generates an `RS256` (RSA 3072 by default) or `ES256` (P-256) key pair with a fresh `kid`. The
 * private key only leaves this function as `serializedPrivateJwk`.
 */
export async function generateSigningKey(
  algorithm: SigningAlgorithm,
  options: GenerateSigningKeyOptions = {},
): Promise<GeneratedSigningKey> {
  if (!SIGNING_ALGORITHMS.includes(algorithm)) {
    throw new CryptoError('INVALID_ARGUMENT', 'algorithm must be RS256 or ES256');
  }
  const modulusLength = options.rsaModulusLength ?? RSA_DEFAULT_MODULUS_LENGTH;
  if (!RSA_MODULUS_LENGTHS.includes(modulusLength)) {
    throw new CryptoError('INVALID_ARGUMENT', 'rsaModulusLength must be 2048, 3072 or 4096');
  }
  const kid = generateKid(options.now);

  const { privateKey } = await generateKeyPair(algorithm, { modulusLength, extractable: true });
  const privateJwk = toPrivateSigningJwk({
    ...(await exportJWK(privateKey)),
    kid,
    alg: algorithm,
    use: 'sig',
  });
  const publicJwk = toPublicSigningJwk(privateJwk);

  return {
    kid,
    algorithm,
    publicJwk,
    thumbprint: await computeJwkThumbprint(publicJwk),
    serializedPrivateJwk: JSON.stringify(privateJwk),
  };
}

/**
 * Reads back a decrypted `serializedPrivateJwk`. The result can be handed to `jose` (`importJWK`)
 * or to the `jwks` configuration of `node-oidc-provider`.
 */
export function parsePrivateSigningJwk(serializedPrivateJwk: string): PrivateSigningJwk {
  let jwk: unknown;
  try {
    jwk = JSON.parse(serializedPrivateJwk);
  } catch {
    throw invalidSigningKey('not valid JSON');
  }
  return toPrivateSigningJwk(jwk);
}
