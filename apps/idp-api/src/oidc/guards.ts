import {
  findRedirectUriViolation,
  isRegisteredRedirectUri,
  parseScopeParameter,
  REQUIRED_SCOPE,
} from '@authbase/contracts';

import type { IdpEnv } from '../config/env.js';
import { cookieOccurrences, oidcCookieNames, unsignCookieValue } from './cookies.js';

export interface AuthorizeClientRecord {
  readonly clientId: string;
  readonly redirectUris: readonly string[];
  readonly status: 'active' | 'disabled';
}

export type AuthorizeGuardResult =
  | { readonly kind: 'continue' }
  | {
      readonly kind: 'error_page';
      readonly error: 'invalid_request' | 'invalid_client' | 'invalid_redirect_uri';
    }
  | {
      readonly kind: 'redirect';
      readonly error: 'invalid_request' | 'invalid_scope' | 'unsupported_response_mode';
      readonly redirectUri: string;
      readonly state: string | undefined;
    };

export interface ResumeGuardInput {
  readonly uid: string;
  readonly cookieHeader: string | undefined;
  readonly cookieSecure: boolean;
  readonly cookieSigningSecrets: readonly string[];
}

const RESUME_PATH = /^\/oauth\/authorize\/([^/]+)$/;

export function resumeUidFromPath(path: string): string | undefined {
  const match = RESUME_PATH.exec(path);
  return match?.[1];
}

/** ADR-0004 E10: interaction cookie and every resume cookie occurrence must equal `<uid>`. */
export function resumeGuardAllows(input: ResumeGuardInput): boolean {
  if (input.uid.length === 0) {
    return false;
  }
  const names = oidcCookieNames(input.cookieSecure);
  const interactionValues = cookieOccurrences(input.cookieHeader, names.interaction);
  if (interactionValues.length !== 1) {
    return false;
  }
  const interactionUid = unsignCookieValue(interactionValues[0] ?? '', input.cookieSigningSecrets);
  if (interactionUid !== input.uid) {
    return false;
  }
  const resumeValues = cookieOccurrences(input.cookieHeader, names.resume);
  if (resumeValues.length === 0) {
    return false;
  }
  for (const raw of resumeValues) {
    const resumeUid = unsignCookieValue(raw, input.cookieSigningSecrets);
    if (resumeUid !== input.uid) {
      return false;
    }
  }
  return true;
}

export function allowInsecureLoopback(env: IdpEnv): boolean {
  return env.nodeEnv !== 'production';
}

export function evaluateAuthorizeGuards(input: {
  readonly params: URLSearchParams;
  readonly client: AuthorizeClientRecord | undefined;
  readonly env: IdpEnv;
}): AuthorizeGuardResult {
  const clientIds = input.params.getAll('client_id').filter((value) => value.length > 0);
  if (clientIds.length !== 1) {
    return { kind: 'error_page', error: 'invalid_request' };
  }
  if (input.client === undefined || input.client.status !== 'active') {
    return { kind: 'error_page', error: 'invalid_client' };
  }

  const redirectUris = input.params.getAll('redirect_uri').filter((value) => value.length > 0);
  if (redirectUris.length !== 1) {
    return { kind: 'error_page', error: 'invalid_request' };
  }
  const redirectUri = redirectUris[0] ?? '';
  const violation = findRedirectUriViolation(redirectUri, {
    allowInsecureLoopback: allowInsecureLoopback(input.env),
  });
  if (violation !== null || !isRegisteredRedirectUri(input.client.redirectUris, redirectUri)) {
    return { kind: 'error_page', error: 'invalid_redirect_uri' };
  }

  const registeredOk = input.client.redirectUris.every(
    (uri) =>
      findRedirectUriViolation(uri, { allowInsecureLoopback: allowInsecureLoopback(input.env) }) ===
      null,
  );
  if (!registeredOk) {
    return { kind: 'error_page', error: 'invalid_redirect_uri' };
  }

  const responseModes = input.params.getAll('response_mode');
  if (responseModes.length > 1) {
    return {
      kind: 'redirect',
      error: 'unsupported_response_mode',
      redirectUri,
      state: singleOptional(input.params, 'state'),
    };
  }
  const responseMode = responseModes[0];
  if (responseMode !== undefined && responseMode !== 'query') {
    return {
      kind: 'redirect',
      error: 'unsupported_response_mode',
      redirectUri,
      state: singleOptional(input.params, 'state'),
    };
  }

  const scopeValues = input.params.getAll('scope');
  if (scopeValues.length !== 1) {
    return {
      kind: 'redirect',
      error: 'invalid_request',
      redirectUri,
      state: singleOptional(input.params, 'state'),
    };
  }
  const scopes = parseScopeParameter(scopeValues[0] ?? '');
  if (!scopes.includes(REQUIRED_SCOPE)) {
    return {
      kind: 'redirect',
      error: 'invalid_scope',
      redirectUri,
      state: singleOptional(input.params, 'state'),
    };
  }

  return { kind: 'continue' };
}

export function authorizationErrorRedirect(input: {
  readonly redirectUri: string;
  readonly error: string;
  readonly state: string | undefined;
  readonly issuer: string;
}): string {
  const url = new URL(input.redirectUri);
  url.searchParams.set('error', input.error);
  if (input.state !== undefined && input.state.length > 0) {
    url.searchParams.set('state', input.state);
  }
  url.searchParams.set('iss', input.issuer);
  return url.toString();
}

export function errorPageLocation(publicOrigin: string, error: string): string {
  const url = new URL('/error', publicOrigin.endsWith('/') ? publicOrigin : `${publicOrigin}/`);
  url.searchParams.set('error', error);
  return url.toString();
}

function singleOptional(params: URLSearchParams, name: string): string | undefined {
  const values = params.getAll(name);
  if (values.length !== 1) {
    return undefined;
  }
  const value = values[0];
  return value !== undefined && value.length > 0 ? value : undefined;
}
