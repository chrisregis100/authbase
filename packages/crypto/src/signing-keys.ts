import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

import { calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose';

import { decodeBase64Url } from './encoding.js';
import { CryptoError } from './errors.js';
import { generateKid } from './tokens.js';

export const SIGNING_ALGORITHMS = ['RS256', 'ES256'] as const;
export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];

const RSA_MODULUS_LENGTHS = [2048, 3072, 4096] as const;
export type RsaModulusLength = (typeof RSA_MODULUS_LENGTHS)[number];

const RSA_DEFAULT_MODULUS_LENGTH = 3072;
// 65537, the only public exponent this package generates.
const RSA_PUBLIC_EXPONENT = 'AQAB';
const P256_COORDINATE_LENGTH_BYTES = 32;

const CONSISTENCY_TEST_MESSAGE = Buffer.from('authbase signing key consistency test', 'utf8');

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

/** Reads a non-zero `Base64urlUInt` (RFC 7518 section 2): big-endian, without leading zero octet. */
function readRsaUnsignedInteger(jwk: Record<string, unknown>, name: string) {
  const value = readParameter(jwk, name);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.byteLength === 0 || bytes[0] === 0) {
    throw invalidSigningKey(`parameter "${name}" is not a minimally encoded unsigned integer`);
  }
  return { value, bytes };
}

function isRsaModulusLength(bitLength: number): boolean {
  return RSA_MODULUS_LENGTHS.some((length) => length === bitLength);
}

/**
 * `signing_keys.public_jwk` is not authenticated, so a weak RSA key must not pass as `RS256`. The
 * modulus is measured in bits, not octets: leading zero octets are refused, since they would let
 * a short modulus fill 256 octets. It must be odd and of a size this package generates, and the
 * exponent must be 65537, the only one it generates.
 */
function readRsaPublicParameters(jwk: Record<string, unknown>): { n: string; e: string } {
  const { value: n, bytes: modulus } = readRsaUnsignedInteger(jwk, 'n');
  const bitLength = modulus.byteLength * 8 - (Math.clz32(modulus.readUInt8(0)) - 24);
  if (!isRsaModulusLength(bitLength)) {
    throw invalidSigningKey('RSA modulus must be 2048, 3072 or 4096 bits long');
  }
  if (modulus.readUInt8(modulus.byteLength - 1) % 2 === 0) {
    throw invalidSigningKey('RSA modulus is even');
  }
  if (jwk.e !== RSA_PUBLIC_EXPONENT) {
    throw invalidSigningKey('RSA public exponent must be 65537, minimally encoded');
  }
  return { n, e: RSA_PUBLIC_EXPONENT };
}

/** Reads P-256 coordinates and lets OpenSSL check that they are a point of the curve. */
function readP256PublicParameters(jwk: Record<string, unknown>): { x: string; y: string } {
  const x = readParameter(jwk, 'x', P256_COORDINATE_LENGTH_BYTES);
  const y = readParameter(jwk, 'y', P256_COORDINATE_LENGTH_BYTES);
  try {
    createPublicKey({ key: { kty: 'EC', crv: 'P-256', x, y }, format: 'jwk' });
  } catch {
    throw invalidSigningKey('"x" and "y" are not a point of P-256');
  }
  return { x, y };
}

/**
 * Signs a fixed message with the private parameters and verifies it with the public ones. The
 * syntax of the private parameters says nothing about whether they belong to the public key;
 * only a signature does. The signature is discarded.
 */
function assertKeyPairConsistency(privateJwk: PrivateSigningJwk): void {
  let consistent: boolean;
  try {
    const signature = sign(
      'sha256',
      CONSISTENCY_TEST_MESSAGE,
      createPrivateKey({ key: { ...privateJwk }, format: 'jwk' }),
    );
    consistent = verify(
      'sha256',
      CONSISTENCY_TEST_MESSAGE,
      createPublicKey({ key: { ...toPublicSigningJwk(privateJwk) }, format: 'jwk' }),
      signature,
    );
  } catch {
    consistent = false;
  }
  if (!consistent) {
    throw invalidSigningKey('private parameters do not match the public key');
  }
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
    return { kty, kid, alg, use: 'sig', ...readRsaPublicParameters(jwk) };
  }
  if (kty === 'EC' && alg === 'ES256' && jwk.crv === 'P-256') {
    return { kty, kid, alg, use: 'sig', crv: 'P-256', ...readP256PublicParameters(jwk) };
  }
  throw invalidSigningKey('"kty", "alg" and "crv" must describe an RS256 or ES256 (P-256) key');
}

function readPrivateParameters(jwk: unknown): PrivateSigningJwk {
  const publicJwk = toPublicSigningJwk(jwk);
  const source = jwk as Record<string, unknown>;
  if (publicJwk.kty === 'EC') {
    return { ...publicJwk, d: readParameter(source, 'd', P256_COORDINATE_LENGTH_BYTES) };
  }
  return {
    ...publicJwk,
    d: readRsaUnsignedInteger(source, 'd').value,
    p: readRsaUnsignedInteger(source, 'p').value,
    q: readRsaUnsignedInteger(source, 'q').value,
    dp: readRsaUnsignedInteger(source, 'dp').value,
    dq: readRsaUnsignedInteger(source, 'dq').value,
    qi: readRsaUnsignedInteger(source, 'qi').value,
  };
}

function toPrivateSigningJwk(jwk: unknown): PrivateSigningJwk {
  const privateJwk = readPrivateParameters(jwk);
  assertKeyPairConsistency(privateJwk);
  return privateJwk;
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
