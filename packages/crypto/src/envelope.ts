import { createCipheriv, createDecipheriv, createSecretKey, randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { isKeyObject } from 'node:util/types';

import { decodeBase64Url } from './encoding.js';
import { CryptoError } from './errors.js';

const ALGORITHM = 'aes-256-gcm';
const KEY_LENGTH_BYTES = 32;
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;

// Upper bound of the PostgreSQL `integer` column `encryption_key_version`.
const MAX_KEY_VERSION = 2_147_483_647;

const ENVELOPE_PATTERN = /^v([1-9]\d{0,9}):([A-Za-z0-9_-]+):([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$/;

export interface MasterKeyringInput {
  /** Version used for new encryptions (`ACTIVE_ENCRYPTION_KEY_VERSION`). */
  readonly activeVersion: number;
  /** 32-byte master keys by version (`MASTER_ENCRYPTION_KEY_V<n>`), including retired ones. */
  readonly keys: ReadonlyMap<number, Uint8Array>;
}

/**
 * Master keys held as `KeyObject`s, which do not print their material when logged. Built by
 * `createMasterKeyring`, which checks the keys; `encryptAtRest` and `decryptAtRest` refuse a
 * keyring holding anything else than 32-byte secret keys.
 */
export interface MasterKeyring {
  readonly activeVersion: number;
  readonly keys: ReadonlyMap<number, KeyObject>;
}

export interface EncryptedEnvelope {
  /** `v<key_version>:<base64url(iv)>:<base64url(authTag)>:<base64url(ciphertext)>` */
  readonly envelope: string;
  /** Value for the `encryption_key_version` column. */
  readonly keyVersion: number;
}

function isKeyVersion(version: number): boolean {
  return Number.isInteger(version) && version >= 1 && version <= MAX_KEY_VERSION;
}

export function createMasterKeyring(input: MasterKeyringInput): MasterKeyring {
  const keys = new Map<number, KeyObject>();
  for (const [version, key] of input.keys) {
    if (!isKeyVersion(version)) {
      throw new CryptoError(
        'INVALID_ARGUMENT',
        `Master key versions must be integers between 1 and ${MAX_KEY_VERSION}`,
      );
    }
    if (key.byteLength !== KEY_LENGTH_BYTES) {
      throw new CryptoError(
        'INVALID_ARGUMENT',
        `Master key v${version} must be exactly ${KEY_LENGTH_BYTES} bytes`,
      );
    }
    keys.set(version, createSecretKey(key));
  }
  if (!keys.has(input.activeVersion)) {
    throw new CryptoError('UNKNOWN_KEY_VERSION', 'No master key for the active key version');
  }
  return { activeVersion: input.activeVersion, keys };
}

/**
 * Reads a master key of a keyring, or `undefined` when it has none for `version`. Only
 * `createMasterKeyring` checks master keys, and nothing at run time makes a keyring come from it:
 * Node.js would take a 32-character string found in a hand-built keyring as the AES key.
 */
function readMasterKey(keyring: MasterKeyring, version: number): KeyObject | undefined {
  const key: unknown = keyring.keys.get(version);
  if (key === undefined) {
    return undefined;
  }
  if (!isKeyVersion(version) || !isKeyObject(key) || key.symmetricKeySize !== KEY_LENGTH_BYTES) {
    throw new CryptoError(
      'INVALID_ARGUMENT',
      'Master keyring must be built with createMasterKeyring',
    );
  }
  return key;
}

// `typeof`: anything but a string would be coerced, `{}` to "[object Object]" and `['a']` to a
// zero byte, so that the AADs of different records would be the same.
function encodeAad(aad: string): Buffer {
  if (typeof aad !== 'string' || aad.length === 0) {
    throw new CryptoError('INVALID_ARGUMENT', 'AAD must be a non-empty string');
  }
  return Buffer.from(aad, 'utf8');
}

function contextAad(prefix: string, identifier: string): string {
  if (typeof identifier !== 'string' || identifier.length === 0) {
    throw new CryptoError(
      'INVALID_ARGUMENT',
      `The identifier of a ${prefix} AAD must be a non-empty string`,
    );
  }
  return `${prefix}:${identifier}`;
}

/** AAD of `signing_keys.private_key_encrypted`. */
export function signingKeyAad(kid: string): string {
  return contextAad('signing_key', kid);
}

/**
 * AAD of a TOTP `mfa_factors.secret_encrypted` (`SEC-04`). Pass `mfa_factors.id` exactly as stored:
 * the secret is bound to its factor, not to the user who owns it.
 */
export function mfaTotpAad(factorId: string): string {
  return contextAad('mfa_totp', factorId);
}

/**
 * Encrypts with AES-256-GCM under the active master key (`SEC-04`). `aad` binds the ciphertext to
 * its record: decryption only succeeds with the same string. A string plaintext is encoded as
 * UTF-8.
 */
export function encryptAtRest(
  plaintext: string | Uint8Array,
  aad: string,
  keyring: MasterKeyring,
): EncryptedEnvelope {
  const data = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
  if (data.byteLength === 0) {
    throw new CryptoError('INVALID_ARGUMENT', 'Plaintext must not be empty');
  }
  const additionalData = encodeAad(aad);
  const keyVersion = keyring.activeVersion;
  const key = readMasterKey(keyring, keyVersion);
  if (key === undefined) {
    throw new CryptoError('UNKNOWN_KEY_VERSION', 'No master key for the active key version');
  }

  // A random 96-bit IV is safe up to 2^32 encryptions per master key (NIST SP 800-38D section 8.3).
  const iv = randomBytes(IV_LENGTH_BYTES);
  const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH_BYTES });
  cipher.setAAD(additionalData);
  const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const envelope = [
    `v${keyVersion}`,
    iv.toString('base64url'),
    authTag.toString('base64url'),
    ciphertext.toString('base64url'),
  ].join(':');
  return { envelope, keyVersion };
}

interface ParsedEnvelope {
  readonly keyVersion: number;
  readonly iv: Buffer;
  readonly authTag: Buffer;
  readonly ciphertext: Buffer;
}

function parseEnvelope(envelope: string): ParsedEnvelope {
  const match = ENVELOPE_PATTERN.exec(envelope);
  const keyVersion = Number(match?.[1]);
  const iv = decodeBase64Url(match?.[2] ?? '');
  const authTag = decodeBase64Url(match?.[3] ?? '');
  const ciphertext = decodeBase64Url(match?.[4] ?? '');
  if (
    !isKeyVersion(keyVersion) ||
    iv?.byteLength !== IV_LENGTH_BYTES ||
    authTag?.byteLength !== AUTH_TAG_LENGTH_BYTES ||
    ciphertext === undefined
  ) {
    throw new CryptoError('INVALID_ENVELOPE', 'Value is not a SEC-04 encryption envelope');
  }
  return { keyVersion, iv, authTag, ciphertext };
}

/**
 * Decrypts an envelope with the master key version it names. Throws `INVALID_ENVELOPE` for a
 * malformed value, `UNKNOWN_KEY_VERSION` when the keyring lacks that version, and
 * `DECRYPTION_FAILED` when authentication fails: altered IV, tag or ciphertext, wrong key, or an
 * `aad` other than the one used to encrypt.
 */
export function decryptAtRest(envelope: string, aad: string, keyring: MasterKeyring): Buffer {
  const additionalData = encodeAad(aad);
  const { keyVersion, iv, authTag, ciphertext } = parseEnvelope(envelope);
  const key = readMasterKey(keyring, keyVersion);
  if (key === undefined) {
    throw new CryptoError(
      'UNKNOWN_KEY_VERSION',
      `No master key for envelope version v${keyVersion}`,
    );
  }

  // Without `authTagLength`, Node.js would also accept tags truncated down to 4 bytes.
  const decipher = createDecipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH_BYTES });
  decipher.setAAD(additionalData);
  decipher.setAuthTag(authTag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new CryptoError('DECRYPTION_FAILED', 'Envelope authentication failed');
  }
}
