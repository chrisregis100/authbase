import { randomBytes } from 'node:crypto';

import { hash, parseOptions, verify } from '@node-rs/argon2';
import type { Algorithm, Version } from '@node-rs/argon2';

import { CryptoError } from './errors.js';

export const ARGON2_DEFAULT_MEMORY_COST_KIB = 65536;
export const ARGON2_MIN_MEMORY_COST_KIB = 19456;
export const ARGON2_MAX_MEMORY_COST_KIB = 262144;

// `Algorithm` and `Version` of @node-rs/argon2 are ambient const enums, whose members
// `isolatedModules` cannot reference, hence the two assertions. These are the values of
// Algorithm.Argon2id and Version.V0x13, the latter being Argon2 version 19 (`v=19` in the PHC
// string); the tests check the `$argon2id$v=19$` prefix they produce.
// eslint-disable-next-line @typescript-eslint/no-unsafe-enum-assignment
const ARGON2ID = 2 as Algorithm;
// eslint-disable-next-line @typescript-eslint/no-unsafe-enum-assignment
const ARGON2_VERSION_19 = 1 as Version;

const TIME_COST = 3;
const PARALLELISM = 1;
const OUTPUT_LENGTH_BYTES = 32;
const SALT_LENGTH_BYTES = 16;

export interface PasswordHashOptions {
  /** Argon2id memory in KiB, 19456 to 262144. Defaults to 65536 (64 MiB). */
  readonly memoryCostKiB?: number;
}

function resolveMemoryCost(options: PasswordHashOptions): number {
  const memoryCostKiB = options.memoryCostKiB ?? ARGON2_DEFAULT_MEMORY_COST_KIB;
  if (
    !Number.isInteger(memoryCostKiB) ||
    memoryCostKiB < ARGON2_MIN_MEMORY_COST_KIB ||
    memoryCostKiB > ARGON2_MAX_MEMORY_COST_KIB
  ) {
    throw new CryptoError(
      'INVALID_ARGUMENT',
      `memoryCostKiB must be an integer between ${ARGON2_MIN_MEMORY_COST_KIB} and ${ARGON2_MAX_MEMORY_COST_KIB}`,
    );
  }
  return memoryCostKiB;
}

// NIST SP 800-63B rev. 3, section 5.1.1.2: the same passphrase typed on two systems can arrive
// composed or decomposed, so it is normalized before hashing. Nothing is trimmed or truncated.
// The form is fixed: stored hashes are hashes of the NFKC form, and with any other form, NFKD
// included, passwords that hold an affected character would stop verifying.
function normalizePassword(password: string): string {
  if (typeof password !== 'string') {
    throw new CryptoError('INVALID_ARGUMENT', 'Password must be a string');
  }
  return password.normalize('NFKC');
}

/**
 * Reads the parameters of a stored hash and refuses anything this package would not have produced,
 * so a tampered row cannot downgrade the algorithm or make one verification allocate gigabytes.
 *
 * `users.password_hash` is `text NOT NULL`: a value that is not a string never comes from a row,
 * always from the calling code, for instance a lookup that found no account. It is reported as
 * `INVALID_ARGUMENT`, not as a stored hash that was altered.
 */
function readMemoryCost(passwordHash: string): number {
  if (typeof passwordHash !== 'string') {
    throw new CryptoError('INVALID_ARGUMENT', 'Password hash must be a string');
  }
  let parameters;
  try {
    parameters = parseOptions(passwordHash);
  } catch {
    throw new CryptoError('INVALID_PASSWORD_HASH', 'Stored password hash is not a PHC string');
  }
  if (
    parameters.algorithm !== ARGON2ID ||
    parameters.version !== ARGON2_VERSION_19 ||
    parameters.timeCost !== TIME_COST ||
    parameters.parallelism !== PARALLELISM ||
    parameters.outputLen !== OUTPUT_LENGTH_BYTES ||
    parameters.saltLen !== SALT_LENGTH_BYTES ||
    parameters.memoryCost < ARGON2_MIN_MEMORY_COST_KIB ||
    parameters.memoryCost > ARGON2_MAX_MEMORY_COST_KIB
  ) {
    throw new CryptoError(
      'INVALID_PASSWORD_HASH',
      'Stored password hash does not use the Argon2id parameters of SEC-03',
    );
  }
  return parameters.memoryCost;
}

/**
 * Hashes a password with Argon2id (`SEC-03`) and returns the PHC string to store. A password that
 * is not a string throws `INVALID_ARGUMENT`; `HASHING_FAILED` is a failure of the computation.
 */
export async function hashPassword(
  password: string,
  options: PasswordHashOptions = {},
): Promise<string> {
  const memoryCost = resolveMemoryCost(options);
  const normalized = normalizePassword(password);
  try {
    return await hash(normalized, {
      algorithm: ARGON2ID,
      version: ARGON2_VERSION_19,
      memoryCost,
      timeCost: TIME_COST,
      parallelism: PARALLELISM,
      outputLen: OUTPUT_LENGTH_BYTES,
      salt: randomBytes(SALT_LENGTH_BYTES),
    });
  } catch {
    throw new CryptoError('HASHING_FAILED', 'Password hashing failed');
  }
}

/**
 * Returns whether `password` matches `passwordHash`. A wrong password yields `false`; a stored hash
 * that is malformed or outside the `SEC-03` parameters throws `INVALID_PASSWORD_HASH`.
 *
 * `INVALID_PASSWORD_HASH` speaks of the stored row only, so that it can raise an alert. The
 * submitted password is checked first: one that is not a string throws `INVALID_ARGUMENT`,
 * whatever the stored hash, and a malformed request cannot pass for an altered row.
 *
 * A `passwordHash` that is not a string throws `INVALID_ARGUMENT` too, without computing anything.
 * When no account matches, pass the hash of `createDummyPasswordHash`, never `undefined`.
 */
export async function verifyPassword(password: string, passwordHash: string): Promise<boolean> {
  const normalized = normalizePassword(password);
  readMemoryCost(passwordHash);
  try {
    return await verify(passwordHash, normalized);
  } catch {
    throw new CryptoError('INVALID_PASSWORD_HASH', 'Stored password hash could not be verified');
  }
}

/**
 * Hash of a random password nobody knows, to compute once at startup. When no account matches a
 * login, run `verifyPassword(submitted, dummyHash)`: it costs the same as a real verification and
 * always returns `false`. Create it with the same options as `hashPassword`.
 */
export async function createDummyPasswordHash(options: PasswordHashOptions = {}): Promise<string> {
  return hashPassword(randomBytes(32).toString('base64url'), options);
}

/**
 * Whether a stored hash was computed with a memory cost other than the one in `options`. Throws
 * `INVALID_PASSWORD_HASH` for a stored hash that is malformed or outside the `SEC-03` parameters,
 * and `INVALID_ARGUMENT` for a `passwordHash` that is not a string.
 */
export function passwordHashNeedsRehash(
  passwordHash: string,
  options: PasswordHashOptions = {},
): boolean {
  return readMemoryCost(passwordHash) !== resolveMemoryCost(options);
}
