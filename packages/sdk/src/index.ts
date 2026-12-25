export { createAuthBaseClient } from './client.js';
export { AuthBaseError, AUTHBASE_ERROR_CODES } from './errors.js';
export type { AuthBaseErrorCode } from './errors.js';

export {
  computeS256CodeChallenge,
  createPkcePair,
  generateCodeChallenge,
  generateCodeVerifier,
  isValidCodeVerifier,
  isValidS256CodeChallenge,
  verifyPkce,
  verifyS256CodeChallenge,
} from './pkce.js';
export { generateNonce, generateState } from './random.js';
export { findRedirectUriViolation } from './uri.js';
export { parseDiscoveryDocument } from './discovery.js';

export type {
  AuthBaseClient,
  AuthBaseConfig,
  AuthBaseTokens,
  AuthBaseUserClaims,
  AuthBaseUserInfo,
  AuthorizationRequest,
  CreateAuthorizationUrlOptions,
  CreateLogoutUrlOptions,
  HandleCallbackParams,
  HandleCallbackResult,
  OidcDiscoveryDocument,
  PkcePair,
  VerifiedAccessToken,
  VerifiedLogoutToken,
  VerifyAccessTokenOptions,
  VerifyIdTokenOptions,
} from './types.js';
