import { z } from 'zod';

import { REQUIRED_SCOPE } from './constants.js';
import type { ResolvedAuthBaseConfig } from './config.js';
import { normalizeScopes } from './config.js';
import { UserInfoSchema } from './claims.js';
import { AuthBaseError } from './errors.js';
import { basicAuthHeader, fetchJson, formBody } from './http.js';
import { createPkcePair, isValidCodeVerifier } from './pkce.js';
import { generateNonce, generateState } from './random.js';
import { constantTimeEqual } from './timing.js';
import type {
  AuthBaseTokens,
  AuthBaseUserInfo,
  CreateAuthorizationUrlOptions,
  CreateLogoutUrlOptions,
  HandleCallbackParams,
  OidcDiscoveryDocument,
} from './types.js';
import { assertRedirectUri } from './uri.js';

const TokenResponseSchema = z.object({
  access_token: z.string().min(1),
  token_type: z.string().min(1),
  expires_in: z.number().int().positive(),
  id_token: z.string().min(1),
  refresh_token: z.string().min(1).optional(),
  scope: z.string().optional(),
});

const OAuthErrorSchema = z.object({
  error: z.string().min(1),
  error_description: z.string().optional(),
});

export function buildAuthorizationUrl(options: {
  config: ResolvedAuthBaseConfig;
  discovery: OidcDiscoveryDocument;
  request: CreateAuthorizationUrlOptions | undefined;
  state: string;
  nonce: string;
  codeChallenge: string;
}): string {
  const request = options.request ?? {};
  if (request.responseMode !== undefined && request.responseMode !== 'query') {
    throw new AuthBaseError(
      'UNSUPPORTED_RESPONSE_MODE',
      'response_mode=fragment is not supported',
      'unsupported_response_mode',
    );
  }

  const scopes = normalizeScopes(request.scopes ?? options.config.scopes);
  const url = new URL(options.discovery.authorization_endpoint);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', options.config.clientId);
  url.searchParams.set('redirect_uri', options.config.redirectUri);
  url.searchParams.set('scope', scopes.join(' '));
  url.searchParams.set('state', options.state);
  url.searchParams.set('nonce', options.nonce);
  url.searchParams.set('code_challenge', options.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('response_mode', 'query');
  if (request.prompt !== undefined) {
    url.searchParams.set('prompt', request.prompt);
  }
  if (request.maxAge !== undefined) {
    url.searchParams.set('max_age', String(request.maxAge));
  }
  if (request.loginHint !== undefined) {
    url.searchParams.set('login_hint', request.loginHint);
  }
  if (request.uiLocales !== undefined) {
    url.searchParams.set('ui_locales', request.uiLocales);
  }
  if (request.resource !== undefined) {
    url.searchParams.set('resource', request.resource);
  }
  return url.toString();
}

export function createAuthorizationRequest(
  config: ResolvedAuthBaseConfig,
  discovery: OidcDiscoveryDocument,
  request?: CreateAuthorizationUrlOptions,
): { url: string; state: string; nonce: string; codeVerifier: string } {
  const pkce = createPkcePair();
  const state = generateState();
  const nonce = generateNonce();
  return {
    url: buildAuthorizationUrl({
      config,
      discovery,
      request,
      state,
      nonce,
      codeChallenge: pkce.codeChallenge,
    }),
    state,
    nonce,
    codeVerifier: pkce.codeVerifier,
  };
}

function applyClientAuth(
  config: ResolvedAuthBaseConfig,
  body: URLSearchParams,
  headers: Record<string, string>,
): void {
  if (config.tokenEndpointAuthMethod === 'none') {
    body.set('client_id', config.clientId);
    return;
  }
  if (config.clientSecret === undefined) {
    throw new AuthBaseError('INVALID_CONFIG', 'clientSecret is required for confidential clients');
  }
  if (config.tokenEndpointAuthMethod === 'client_secret_post') {
    body.set('client_id', config.clientId);
    body.set('client_secret', config.clientSecret);
    return;
  }
  headers.Authorization = basicAuthHeader(config.clientId, config.clientSecret);
}

function parseTokenResponse(body: unknown, fallbackScope: string): AuthBaseTokens {
  const parsed = TokenResponseSchema.safeParse(body);
  if (!parsed.success) {
    throw new AuthBaseError('INVALID_TOKEN_RESPONSE', 'Token endpoint response is invalid');
  }
  if (parsed.data.token_type.toLowerCase() !== 'bearer') {
    throw new AuthBaseError('INVALID_TOKEN_RESPONSE', 'Token endpoint token_type must be Bearer');
  }
  const expiresIn = parsed.data.expires_in;
  return {
    accessToken: parsed.data.access_token,
    idToken: parsed.data.id_token,
    tokenType: 'Bearer',
    expiresIn,
    expiresAt: Math.floor(Date.now() / 1000) + expiresIn,
    scope: parsed.data.scope ?? fallbackScope,
    ...(parsed.data.refresh_token === undefined ? {} : { refreshToken: parsed.data.refresh_token }),
  };
}

async function postToken(
  config: ResolvedAuthBaseConfig,
  tokenEndpoint: string,
  fields: Record<string, string | undefined>,
): Promise<AuthBaseTokens> {
  const body = formBody(fields);
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/x-www-form-urlencoded',
  };
  applyClientAuth(config, body, headers);
  const { response, body: json } = await fetchJson(
    tokenEndpoint,
    { method: 'POST', headers, body },
    'TOKEN_REQUEST_FAILED',
    'Token endpoint request failed',
  );
  if (!response.ok) {
    const oauthError = OAuthErrorSchema.safeParse(json);
    throw new AuthBaseError(
      'TOKEN_REQUEST_FAILED',
      'Token endpoint rejected the request',
      oauthError.success ? oauthError.data.error : undefined,
    );
  }
  return parseTokenResponse(json, fields.scope ?? config.scopes.join(' '));
}

export async function exchangeAuthorizationCode(options: {
  config: ResolvedAuthBaseConfig;
  discovery: OidcDiscoveryDocument;
  code: string;
  codeVerifier: string;
}): Promise<AuthBaseTokens> {
  if (!isValidCodeVerifier(options.codeVerifier)) {
    throw new AuthBaseError('INVALID_CALLBACK', 'code_verifier is invalid');
  }
  return postToken(options.config, options.discovery.token_endpoint, {
    grant_type: 'authorization_code',
    code: options.code,
    redirect_uri: options.config.redirectUri,
    code_verifier: options.codeVerifier,
  });
}

export async function refreshTokens(options: {
  config: ResolvedAuthBaseConfig;
  discovery: OidcDiscoveryDocument;
  refreshToken: string;
}): Promise<AuthBaseTokens> {
  if (options.refreshToken === '') {
    throw new AuthBaseError('TOKEN_REQUEST_FAILED', 'refresh_token is required');
  }
  return postToken(options.config, options.discovery.token_endpoint, {
    grant_type: 'refresh_token',
    refresh_token: options.refreshToken,
  });
}

export async function revokeToken(options: {
  config: ResolvedAuthBaseConfig;
  discovery: OidcDiscoveryDocument;
  token: string;
  tokenTypeHint?: 'access_token' | 'refresh_token';
}): Promise<void> {
  if (options.token === '') {
    throw new AuthBaseError('REVOCATION_FAILED', 'token is required');
  }
  const body = formBody({
    token: options.token,
    token_type_hint: options.tokenTypeHint,
  });
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/x-www-form-urlencoded',
  };
  applyClientAuth(options.config, body, headers);
  const { response } = await fetchJson(
    options.discovery.revocation_endpoint,
    { method: 'POST', headers, body },
    'REVOCATION_FAILED',
    'Revocation endpoint request failed',
  );
  if (!response.ok) {
    throw new AuthBaseError('REVOCATION_FAILED', 'Revocation endpoint rejected the request');
  }
}

export async function fetchUserInfo(options: {
  discovery: OidcDiscoveryDocument;
  accessToken: string;
  expectedSub: string;
}): Promise<AuthBaseUserInfo> {
  if (options.accessToken === '') {
    throw new AuthBaseError('USERINFO_FAILED', 'access token is required');
  }
  const { response, body } = await fetchJson(
    options.discovery.userinfo_endpoint,
    {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${options.accessToken}`,
      },
    },
    'USERINFO_FAILED',
    'Userinfo request failed',
  );
  if (!response.ok) {
    throw new AuthBaseError('USERINFO_FAILED', 'Userinfo endpoint rejected the request');
  }
  const parsed = UserInfoSchema.safeParse(body);
  if (!parsed.success) {
    throw new AuthBaseError('USERINFO_FAILED', 'Userinfo response is invalid');
  }
  if (parsed.data.sub !== options.expectedSub) {
    throw new AuthBaseError('USERINFO_FAILED', 'Userinfo subject does not match the access token');
  }
  return {
    sub: parsed.data.sub,
    ...(parsed.data.sid === undefined ? {} : { sid: parsed.data.sid }),
    ...(parsed.data.auth_time === undefined ? {} : { authTime: parsed.data.auth_time }),
    ...(parsed.data.email === undefined ? {} : { email: parsed.data.email }),
    ...(parsed.data.email_verified === undefined
      ? {}
      : { emailVerified: parsed.data.email_verified }),
    ...(parsed.data.name === undefined ? {} : { name: parsed.data.name }),
    ...(parsed.data.picture === undefined ? {} : { picture: parsed.data.picture }),
    ...(parsed.data.amr === undefined ? {} : { amr: parsed.data.amr }),
  };
}

export function parseCallbackUrl(params: HandleCallbackParams): {
  code: string;
  state: string;
  iss: string;
} {
  let url: URL;
  try {
    url = params.callbackUrl instanceof URL ? params.callbackUrl : new URL(params.callbackUrl);
  } catch {
    throw new AuthBaseError('INVALID_CALLBACK', 'callbackUrl is invalid');
  }

  const error = url.searchParams.get('error');
  if (error !== null && error !== '') {
    throw new AuthBaseError('AUTHORIZATION_ERROR', 'Authorization server returned an error', error);
  }

  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  if (code === null || code === '' || state === null || state === '') {
    throw new AuthBaseError('INVALID_CALLBACK', 'callback is missing code or state');
  }
  if (params.expectedState === '' || !constantTimeEqual(state, params.expectedState)) {
    throw new AuthBaseError('INVALID_STATE', 'callback state does not match');
  }
  const iss = url.searchParams.get('iss');
  if (iss === null || iss === '') {
    throw new AuthBaseError('ISSUER_MISMATCH', 'callback is missing iss');
  }
  return { code, state, iss };
}

export function assertCallbackIssuer(iss: string, expectedIssuer: string): void {
  if (iss !== expectedIssuer) {
    throw new AuthBaseError('ISSUER_MISMATCH', 'callback iss does not match the configured issuer');
  }
}

export function buildLogoutUrl(options: {
  config: ResolvedAuthBaseConfig;
  discovery: OidcDiscoveryDocument;
  request?: CreateLogoutUrlOptions;
}): string {
  const request = options.request ?? {};
  const postLogoutRedirectUri =
    request.postLogoutRedirectUri ??
    (request.idTokenHint === undefined ? undefined : options.config.postLogoutRedirectUri);
  if (postLogoutRedirectUri !== undefined) {
    assertRedirectUri(
      postLogoutRedirectUri,
      { allowInsecureLoopback: options.config.allowInsecureLoopback },
      'postLogoutRedirectUri',
    );
    if (request.idTokenHint === undefined || request.idTokenHint === '') {
      throw new AuthBaseError(
        'INVALID_CONFIG',
        'id_token_hint is required when post_logout_redirect_uri is set',
      );
    }
  }

  const url = new URL(options.discovery.end_session_endpoint);
  url.searchParams.set('client_id', options.config.clientId);
  if (request.idTokenHint !== undefined && request.idTokenHint !== '') {
    url.searchParams.set('id_token_hint', request.idTokenHint);
  }
  if (postLogoutRedirectUri !== undefined) {
    url.searchParams.set('post_logout_redirect_uri', postLogoutRedirectUri);
  }
  if (request.state !== undefined && request.state !== '') {
    url.searchParams.set('state', request.state);
  }
  return url.toString();
}

export function assertOpenIdScope(scopes: readonly string[]): void {
  if (!scopes.includes(REQUIRED_SCOPE)) {
    throw new AuthBaseError('INVALID_SCOPE', 'scope must include openid');
  }
}
