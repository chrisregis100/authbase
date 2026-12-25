export { CryptoError } from './errors.js';
export type { CryptoErrorCode } from './errors.js';

export {
  ARGON2_DEFAULT_MEMORY_COST_KIB,
  ARGON2_MAX_MEMORY_COST_KIB,
  ARGON2_MIN_MEMORY_COST_KIB,
  createDummyPasswordHash,
  hashPassword,
  passwordHashNeedsRehash,
  verifyPassword,
} from './password.js';
export type { PasswordHashOptions } from './password.js';

export {
  createMasterKeyring,
  decryptAtRest,
  encryptAtRest,
  mfaTotpAad,
  signingKeyAad,
} from './envelope.js';
export type { EncryptedEnvelope, MasterKeyring, MasterKeyringInput } from './envelope.js';

export {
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
} from './tokens.js';

export {
  computeS256CodeChallenge,
  isValidCodeVerifier,
  isValidS256CodeChallenge,
  verifyS256CodeChallenge,
} from './pkce.js';

export {
  SIGNING_ALGORITHMS,
  computeJwkThumbprint,
  generateSigningKey,
  parsePrivateSigningJwk,
  toPublicSigningJwk,
} from './signing-keys.js';
export type {
  EcPrivateSigningJwk,
  EcPublicSigningJwk,
  GenerateSigningKeyOptions,
  GeneratedSigningKey,
  PrivateSigningJwk,
  PublicSigningJwk,
  RsaModulusLength,
  RsaPrivateSigningJwk,
  RsaPublicSigningJwk,
} from './signing-keys.js';
export type { SigningAlgorithm } from './signing-keys.js';
