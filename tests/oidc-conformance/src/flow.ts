import type { ConformanceConfig } from './config.js';
import { CookieJar, basicAuth, fetchManual, locationOf } from './http.js';
import { issueCsrf, mutationHeaders, originHeaders } from './idp.js';
import { createPkcePair, randomState, type PkcePair } from './pkce.js';

export interface IssuedCode {
  readonly code: string;
  readonly state: string;
  readonly pkce: PkcePair;
  readonly jar: CookieJar;
}

export async function authorize(input: {
  readonly config: ConformanceConfig;
  readonly query: URLSearchParams;
  readonly jar?: CookieJar;
}): Promise<Response> {
  return fetchManual(`${input.config.idpOrigin}/oauth/authorize?${input.query.toString()}`, {
    jar: input.jar,
    headers: originHeaders(input.config),
  });
}

export function authorizeQuery(input: {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly challenge: string;
  readonly state: string;
  readonly scope?: string;
  readonly extra?: Record<string, string>;
  readonly omit?: readonly string[];
}): URLSearchParams {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: input.clientId,
    redirect_uri: input.redirectUri,
    scope: input.scope ?? 'openid profile email offline_access',
    state: input.state,
    nonce: randomState(),
    code_challenge: input.challenge,
    code_challenge_method: 'S256',
    ...input.extra,
  });
  for (const key of input.omit ?? []) {
    params.delete(key);
  }
  return params;
}

export async function completeAuthorization(input: {
  readonly config: ConformanceConfig;
  readonly email: string;
  readonly password: string;
  readonly clientId?: string;
  readonly redirectUri?: string;
  readonly approveConsent?: boolean;
}): Promise<IssuedCode> {
  const pkce = createPkcePair();
  const state = randomState();
  const jar = new CookieJar();
  const started = await authorize({
    config: input.config,
    jar,
    query: authorizeQuery({
      clientId: input.clientId ?? input.config.demoApp1ClientId,
      redirectUri: input.redirectUri ?? input.config.demoApp1RedirectUri,
      challenge: pkce.challenge,
      state,
    }),
  });
  const loginUrl = locationOf(started, input.config.idpOrigin);
  const uid = loginUrl.searchParams.get('interaction');
  if (uid === null) {
    throw new Error(`authorize did not start an interaction: ${loginUrl.toString()}`);
  }

  const csrf = await issueCsrf(input.config, jar);
  const loggedIn = await fetchManual(`${input.config.idpOrigin}/api/v1/interactions/${uid}/login`, {
    method: 'POST',
    jar,
    headers: mutationHeaders(input.config, csrf.token),
    body: JSON.stringify({ email: input.email, password: input.password }),
  });
  if (!loggedIn.ok) {
    throw new Error(
      `interaction login failed: ${String(loggedIn.status)} ${await loggedIn.text()}`,
    );
  }

  const resumed = await fetchManual(`${input.config.idpOrigin}/oauth/authorize/${uid}`, {
    jar,
    headers: originHeaders(input.config),
  });
  const resumeLocation = locationOf(resumed, input.config.idpOrigin);
  if (resumeLocation.pathname === '/consent' || resumeLocation.searchParams.has('interaction')) {
    if (input.approveConsent === false) {
      throw new Error('consent was required');
    }
    const consentUid = resumeLocation.searchParams.get('interaction') ?? uid;
    const consentCsrf = await issueCsrf(input.config, jar);
    const consented = await fetchManual(
      `${input.config.idpOrigin}/api/v1/interactions/${consentUid}/consent`,
      {
        method: 'POST',
        jar,
        headers: mutationHeaders(input.config, consentCsrf.token),
        body: JSON.stringify({
          approvedScopes: ['openid', 'profile', 'email', 'offline_access'],
        }),
      },
    );
    if (!consented.ok) {
      throw new Error(`consent failed: ${String(consented.status)} ${await consented.text()}`);
    }
    const afterConsent = await fetchManual(
      `${input.config.idpOrigin}/oauth/authorize/${consentUid}`,
      { jar, headers: originHeaders(input.config) },
    );
    return codeFromRedirect(afterConsent, input, state, pkce, jar);
  }

  return codeFromRedirect(resumed, input, state, pkce, jar);
}

export async function exchangeCode(input: {
  readonly config: ConformanceConfig;
  readonly code: string;
  readonly verifier: string;
  readonly redirectUri?: string;
}): Promise<Response> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri ?? input.config.demoApp1RedirectUri,
    code_verifier: input.verifier,
  });
  return fetch(`${input.config.idpOrigin}/oauth/token`, {
    method: 'POST',
    headers: {
      authorization: basicAuth(input.config.demoApp1ClientId, input.config.demoApp1ClientSecret),
      'content-type': 'application/x-www-form-urlencoded',
    },
    body,
  });
}

function codeFromRedirect(
  response: Response,
  input: { config: ConformanceConfig; redirectUri?: string },
  state: string,
  pkce: PkcePair,
  jar: CookieJar,
): IssuedCode {
  const location = locationOf(response, input.config.idpOrigin);
  const expected = new URL(input.redirectUri ?? input.config.demoApp1RedirectUri);
  if (location.origin !== expected.origin || location.pathname !== expected.pathname) {
    throw new Error(`expected callback redirect, got ${location.toString()}`);
  }
  const code = location.searchParams.get('code');
  if (code === null) {
    throw new Error(`callback missing code: ${location.toString()}`);
  }
  if (location.searchParams.get('state') !== state) {
    throw new Error('callback state mismatch');
  }
  return { code, state, pkce, jar };
}
