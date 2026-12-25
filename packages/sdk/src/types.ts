export interface AuthBaseConfig {
  /** Canonical issuer, without a trailing slash. Example: `https://auth.authbase.dev`. */
  issuer: string;
  clientId: string;
  /** Required for a confidential client; omitted for a public PKCE client. */
  clientSecret?: string;
  redirectUri: string;
  postLogoutRedirectUri?: string;
  /** Defaults to `["openid", "profile", "email"]`. Must include `openid`. */
  scopes?: string[];
  /** Defaults to `300_000` (5 minutes). */
  jwksCacheTtlMs?: number;
  /** Defaults to `30_000`. Throttles JWKS re-fetch on an unknown `kid`. */
  jwksCooldownMs?: number;
  /** Defaults to `30`. Maximum allowed: `60`. */
  clockToleranceSec?: number;
  /**
   * Accepts `http://localhost` and `http://127.0.0.1` redirect URIs (`SEC-08`, A29).
   * Defaults to `true` when `NODE_ENV !== "production"`.
   */
  allowInsecureLoopback?: boolean;
  /** Confidential-client authentication at the token endpoint. Defaults to `client_secret_basic`. */
  tokenEndpointAuthMethod?: 'client_secret_basic' | 'client_secret_post';
}

export interface AuthBaseTokens {
  accessToken: string;
  idToken: string;
  refreshToken?: string;
  tokenType: 'Bearer';
  expiresIn: number;
  /** UNIX timestamp in seconds. */
  expiresAt: number;
  scope: string;
}

export interface AuthBaseUserClaims {
  sub: string;
  sid: string;
  email?: string;
  emailVerified?: boolean;
  name?: string;
  picture?: string;
  amr?: string[];
  authTime: number;
}

/** `/oauth/userinfo` claims. `sid` and `auth_time` are ID-token claims and may be absent. */
export interface AuthBaseUserInfo {
  sub: string;
  sid?: string;
  email?: string;
  emailVerified?: boolean;
  name?: string;
  picture?: string;
  amr?: string[];
  authTime?: number;
}

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  jwks_uri: string;
  revocation_endpoint: string;
  end_session_endpoint: string;
  response_types_supported: string[];
  response_modes_supported: string[];
  grant_types_supported: string[];
  subject_types_supported: string[];
  id_token_signing_alg_values_supported: string[];
  scopes_supported: string[];
  token_endpoint_auth_methods_supported: string[];
  code_challenge_methods_supported: string[];
  authorization_response_iss_parameter_supported: boolean;
  backchannel_logout_supported?: boolean;
  backchannel_logout_session_supported?: boolean;
}

export interface CreateAuthorizationUrlOptions {
  scopes?: string[];
  prompt?: 'none' | 'login' | 'consent';
  maxAge?: number;
  loginHint?: string;
  uiLocales?: string;
  resource?: string;
  /** Query is the only success mode (`A31`). `fragment` is refused. */
  responseMode?: string;
}

export interface AuthorizationRequest {
  url: string;
  /** 256-bit base64url value. */
  state: string;
  /** 256-bit base64url value. */
  nonce: string;
  /** 256-bit base64url PKCE verifier. */
  codeVerifier: string;
}

export interface HandleCallbackParams {
  callbackUrl: string | URL;
  expectedState: string;
  expectedNonce: string;
  codeVerifier: string;
  /** When set, ID token `auth_time` must be within this many seconds. */
  maxAge?: number;
}

export interface HandleCallbackResult {
  tokens: AuthBaseTokens;
  user: AuthBaseUserClaims;
  rawIdTokenClaims: Record<string, unknown>;
}

export interface VerifyIdTokenOptions {
  expectedNonce?: string;
  maxAge?: number;
}

export interface VerifyAccessTokenOptions {
  expectedAudience?: string;
  requiredScopes?: string[];
}

export interface VerifiedAccessToken {
  sub: string;
  sid: string;
  clientId: string;
  scopes: string[];
  exp: number;
}

export interface CreateLogoutUrlOptions {
  idTokenHint?: string;
  postLogoutRedirectUri?: string;
  state?: string;
}

export interface VerifiedLogoutToken {
  jti: string;
  iss: string;
  sub?: string;
  sid?: string;
  iat: number;
}

export interface AuthBaseClient {
  discover(): Promise<OidcDiscoveryDocument>;
  createAuthorizationUrl(options?: CreateAuthorizationUrlOptions): Promise<AuthorizationRequest>;
  handleCallback(params: HandleCallbackParams): Promise<HandleCallbackResult>;
  verifyIdToken(idToken: string, options?: VerifyIdTokenOptions): Promise<AuthBaseUserClaims>;
  verifyAccessToken(
    accessToken: string,
    options?: VerifyAccessTokenOptions,
  ): Promise<VerifiedAccessToken>;
  refreshTokens(refreshToken: string): Promise<AuthBaseTokens>;
  fetchUserInfo(accessToken: string): Promise<AuthBaseUserInfo>;
  revokeToken(token: string, tokenTypeHint?: 'access_token' | 'refresh_token'): Promise<void>;
  createLogoutUrl(options?: CreateLogoutUrlOptions): Promise<string>;
  /** Phase 2 — Back-Channel Logout 1.0. Implemented so the public contract is complete. */
  verifyLogoutToken(logoutToken: string): Promise<VerifiedLogoutToken>;
}

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}
