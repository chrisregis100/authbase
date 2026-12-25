import type { RemoteJWKSet } from 'jose';

import { resolveConfig } from './config.js';
import type { ResolvedAuthBaseConfig } from './config.js';
import { discover } from './discovery.js';
import type { DiscoveryCache } from './discovery.js';
import { createJwks } from './jwks.js';
import { verifyAccessToken, verifyIdToken, verifyLogoutToken } from './jwt.js';
import {
  assertCallbackIssuer,
  buildLogoutUrl,
  createAuthorizationRequest,
  exchangeAuthorizationCode,
  fetchUserInfo,
  parseCallbackUrl,
  refreshTokens,
  revokeToken,
} from './oauth.js';
import type {
  AuthBaseClient,
  AuthBaseConfig,
  AuthBaseTokens,
  AuthBaseUserClaims,
  AuthBaseUserInfo,
  CreateAuthorizationUrlOptions,
  CreateLogoutUrlOptions,
  HandleCallbackParams,
  HandleCallbackResult,
  OidcDiscoveryDocument,
  VerifiedAccessToken,
  VerifiedLogoutToken,
  VerifyAccessTokenOptions,
  VerifyIdTokenOptions,
} from './types.js';

class AuthBaseClientImpl implements AuthBaseClient {
  readonly #config: ResolvedAuthBaseConfig;
  readonly #discoveryCache: DiscoveryCache = {};
  #jwks: RemoteJWKSet | undefined;
  #jwksUri: string | undefined;

  constructor(config: AuthBaseConfig) {
    this.#config = resolveConfig(config);
  }

  async discover(): Promise<OidcDiscoveryDocument> {
    const document = await discover(this.#config, this.#discoveryCache);
    if (this.#jwks === undefined || this.#jwksUri !== document.jwks_uri) {
      this.#jwks = createJwks(document.jwks_uri, this.#config);
      this.#jwksUri = document.jwks_uri;
    }
    return document;
  }

  async #requireJwks(): Promise<{ discovery: OidcDiscoveryDocument; jwks: RemoteJWKSet }> {
    const discovery = await this.discover();
    if (this.#jwks === undefined) {
      this.#jwks = createJwks(discovery.jwks_uri, this.#config);
      this.#jwksUri = discovery.jwks_uri;
    }
    return { discovery, jwks: this.#jwks };
  }

  async createAuthorizationUrl(options?: CreateAuthorizationUrlOptions) {
    const discovery = await this.discover();
    return createAuthorizationRequest(this.#config, discovery, options);
  }

  async handleCallback(params: HandleCallbackParams): Promise<HandleCallbackResult> {
    const callback = parseCallbackUrl(params);
    assertCallbackIssuer(callback.iss, this.#config.issuer);
    const { discovery, jwks } = await this.#requireJwks();
    const tokens = await exchangeAuthorizationCode({
      config: this.#config,
      discovery,
      code: callback.code,
      codeVerifier: params.codeVerifier,
    });
    const verified = await verifyIdToken({
      idToken: tokens.idToken,
      jwks,
      config: this.#config,
      expectedNonce: params.expectedNonce,
      accessToken: tokens.accessToken,
      ...(params.maxAge === undefined ? {} : { maxAge: params.maxAge }),
    });
    return {
      tokens,
      user: verified.claims,
      rawIdTokenClaims: verified.raw,
    };
  }

  async verifyIdToken(
    idToken: string,
    options?: VerifyIdTokenOptions,
  ): Promise<AuthBaseUserClaims> {
    const { jwks } = await this.#requireJwks();
    const verified = await verifyIdToken({
      idToken,
      jwks,
      config: this.#config,
      ...(options?.expectedNonce === undefined ? {} : { expectedNonce: options.expectedNonce }),
      ...(options?.maxAge === undefined ? {} : { maxAge: options.maxAge }),
    });
    return verified.claims;
  }

  async verifyAccessToken(
    accessToken: string,
    options?: VerifyAccessTokenOptions,
  ): Promise<VerifiedAccessToken> {
    const { discovery, jwks } = await this.#requireJwks();
    return verifyAccessToken({
      accessToken,
      jwks,
      config: this.#config,
      defaultAudience: discovery.userinfo_endpoint,
      ...(options === undefined ? {} : { verifyOptions: options }),
    });
  }

  async refreshTokens(refreshToken: string): Promise<AuthBaseTokens> {
    const { discovery, jwks } = await this.#requireJwks();
    const tokens = await refreshTokens({
      config: this.#config,
      discovery,
      refreshToken,
    });
    await verifyIdToken({
      idToken: tokens.idToken,
      jwks,
      config: this.#config,
      accessToken: tokens.accessToken,
    });
    return tokens;
  }

  async fetchUserInfo(accessToken: string): Promise<AuthBaseUserInfo> {
    const verified = await this.verifyAccessToken(accessToken);
    const discovery = await this.discover();
    return fetchUserInfo({ discovery, accessToken, expectedSub: verified.sub });
  }

  async revokeToken(
    token: string,
    tokenTypeHint?: 'access_token' | 'refresh_token',
  ): Promise<void> {
    const discovery = await this.discover();
    await revokeToken({
      config: this.#config,
      discovery,
      token,
      ...(tokenTypeHint === undefined ? {} : { tokenTypeHint }),
    });
  }

  async createLogoutUrl(options?: CreateLogoutUrlOptions): Promise<string> {
    const discovery = await this.discover();
    return buildLogoutUrl({
      config: this.#config,
      discovery,
      ...(options === undefined ? {} : { request: options }),
    });
  }

  async verifyLogoutToken(logoutToken: string): Promise<VerifiedLogoutToken> {
    const { jwks } = await this.#requireJwks();
    return verifyLogoutToken({
      logoutToken,
      jwks,
      config: this.#config,
    });
  }
}

export function createAuthBaseClient(config: AuthBaseConfig): AuthBaseClient {
  return new AuthBaseClientImpl(config);
}
