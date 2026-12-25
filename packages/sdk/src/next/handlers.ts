import type { AuthBaseClient, CreateAuthorizationUrlOptions } from '../types.js';
import { AuthBaseError } from '../errors.js';
import { constantTimeEqual } from '../timing.js';
import { isSafeReturnTo } from '../uri.js';
import {
  assertSessionSecret,
  chunkCookieValue,
  clearCookieNames,
  cookieBaseName,
  decryptCookieValue,
  encryptCookieValue,
  expiredCookie,
  parseCookieHeader,
  readChunkedCookie,
  serializeCookie,
  sessionCookieOptions,
  shouldUseSecureCookies,
} from './cookies.js';
import type { CookieRecord } from './cookies.js';
import { parseSessionPayload, parseTransactionPayload, TRANSACTION_TTL_SEC } from './payloads.js';
import type { SessionPayload, TransactionPayload } from './payloads.js';

const DEFAULT_COOKIE_PREFIX = 'authbase_rp_';
const DEFAULT_SESSION_TTL_SEC = 14 * 24 * 60 * 60;

export interface AuthBaseNextHandlerOptions {
  sessionSecret: string;
  cookiePrefix?: string;
  defaultReturnTo?: string;
  sessionTtlSec?: number;
  authorizationParams?: CreateAuthorizationUrlOptions;
  onBackchannelLogout?: (event: {
    sid?: string;
    sub?: string;
    jti: string;
  }) => Promise<void> | void;
}

export interface AuthBaseNextHandlers {
  login: (request: Request) => Promise<Response>;
  callback: (request: Request) => Promise<Response>;
  logout: (request: Request) => Promise<Response>;
  session: (request: Request) => Promise<Response>;
  backchannelLogout: (request: Request) => Promise<Response>;
}

function redirect(location: string, cookies: CookieRecord[]): Response {
  const headers = new Headers({
    Location: location,
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
  });
  for (const cookie of cookies) {
    headers.append('Set-Cookie', serializeCookie(cookie));
  }
  return new Response(null, { status: 302, headers });
}

function json(status: number, body: unknown, cookies: CookieRecord[] = []): Response {
  const headers = new Headers({
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
  });
  for (const cookie of cookies) {
    headers.append('Set-Cookie', serializeCookie(cookie));
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function writeEncryptedCookie(
  name: string,
  plaintext: string,
  key: Buffer,
  secure: boolean,
  maxAge: number,
): CookieRecord[] {
  const envelope = encryptCookieValue(plaintext, key, name);
  return chunkCookieValue(name, envelope).map((chunk) => ({
    name: chunk.name,
    value: chunk.value,
    options: sessionCookieOptions(secure, maxAge),
  }));
}

function cookieSecureFlag(name: string, requestSecure: boolean): boolean {
  return name.startsWith('__Host-') || requestSecure;
}

function clearNamedCookies(
  name: string,
  cookies: Map<string, string>,
  secure: boolean,
): CookieRecord[] {
  return clearCookieNames(name, cookies).map((cookieName) =>
    expiredCookie(cookieName, cookieSecureFlag(cookieName, secure)),
  );
}

function cookieFamilyNames(prefix: string, kind: 'tx' | 'session'): string[] {
  return [cookieBaseName(prefix, kind, true), cookieBaseName(prefix, kind, false)];
}

function clearCookieFamily(
  prefix: string,
  kind: 'tx' | 'session',
  cookies: Map<string, string>,
  secure: boolean,
): CookieRecord[] {
  return cookieFamilyNames(prefix, kind).flatMap((name) =>
    clearNamedCookies(name, cookies, secure),
  );
}

function listCookieFamily(
  cookies: Map<string, string>,
  prefix: string,
  kind: 'tx' | 'session',
  preferredSecure: boolean,
): Array<{ name: string; envelope: string }> {
  const names = [
    cookieBaseName(prefix, kind, preferredSecure),
    cookieBaseName(prefix, kind, !preferredSecure),
  ];
  const found: Array<{ name: string; envelope: string }> = [];
  for (const name of names) {
    const envelope = readChunkedCookie(cookies, name);
    if (envelope !== undefined) {
      found.push({ name, envelope });
    }
  }
  return found;
}

function readValidTransactions(
  cookies: Map<string, string>,
  prefix: string,
  preferredSecure: boolean,
  key: Buffer,
  nowSec: number,
): TransactionPayload[] {
  const transactions: TransactionPayload[] = [];
  for (const cookie of listCookieFamily(cookies, prefix, 'tx', preferredSecure)) {
    try {
      transactions.push(
        parseTransactionPayload(decryptCookieValue(cookie.envelope, key, cookie.name), nowSec),
      );
    } catch {
      // Try the alternate transaction cookie before giving up.
    }
  }
  return transactions;
}

function readValidSession(
  cookies: Map<string, string>,
  prefix: string,
  preferredSecure: boolean,
  key: Buffer,
  nowSec: number,
): SessionPayload | undefined {
  for (const cookie of listCookieFamily(cookies, prefix, 'session', preferredSecure)) {
    try {
      return parseSessionPayload(decryptCookieValue(cookie.envelope, key, cookie.name), nowSec);
    } catch {
      // Try the alternate session cookie before giving up.
    }
  }
  return undefined;
}

function resolveReturnTo(request: Request, fallback: string): string {
  const url = new URL(request.url);
  const candidate = url.searchParams.get('returnTo') ?? fallback;
  return isSafeReturnTo(candidate) ? candidate : fallback;
}

function isCrossSiteRequest(request: Request): boolean {
  const fetchSite = request.headers.get('sec-fetch-site');
  if (fetchSite === 'cross-site' || fetchSite === 'same-site') {
    return true;
  }
  const origin = request.headers.get('origin');
  if (origin === null || origin === '') {
    return false;
  }
  try {
    return new URL(origin).origin !== new URL(request.url).origin;
  } catch {
    return true;
  }
}

export function createAuthBaseNextHandlers(
  client: AuthBaseClient,
  options: AuthBaseNextHandlerOptions,
): AuthBaseNextHandlers {
  const key = assertSessionSecret(options.sessionSecret);
  const prefix = options.cookiePrefix ?? DEFAULT_COOKIE_PREFIX;
  const defaultReturnTo = options.defaultReturnTo ?? '/';
  if (!isSafeReturnTo(defaultReturnTo)) {
    throw new AuthBaseError('INVALID_CONFIG', 'defaultReturnTo must be a relative path');
  }
  const sessionTtlSec = options.sessionTtlSec ?? DEFAULT_SESSION_TTL_SEC;

  async function login(request: Request): Promise<Response> {
    const secure = shouldUseSecureCookies(request.url);
    const cookies = parseCookieHeader(request.headers.get('cookie'));
    const txName = cookieBaseName(prefix, 'tx', secure);
    const authorization = await client.createAuthorizationUrl(options.authorizationParams);
    const nowSec = Math.floor(Date.now() / 1000);
    const payload = JSON.stringify({
      state: authorization.state,
      nonce: authorization.nonce,
      codeVerifier: authorization.codeVerifier,
      returnTo: resolveReturnTo(request, defaultReturnTo),
      ...(options.authorizationParams?.maxAge === undefined
        ? {}
        : { maxAge: options.authorizationParams.maxAge }),
      exp: nowSec + TRANSACTION_TTL_SEC,
    });
    return redirect(authorization.url, [
      ...clearCookieFamily(prefix, 'tx', cookies, secure),
      ...writeEncryptedCookie(txName, payload, key, secure, TRANSACTION_TTL_SEC),
    ]);
  }

  async function callback(request: Request): Promise<Response> {
    const secure = shouldUseSecureCookies(request.url);
    const cookies = parseCookieHeader(request.headers.get('cookie'));
    const sessionName = cookieBaseName(prefix, 'session', secure);
    const nowSec = Math.floor(Date.now() / 1000);
    const transactions = readValidTransactions(cookies, prefix, secure, key, nowSec);
    if (transactions.length === 0) {
      return json(400, { error: 'invalid_transaction' });
    }

    const callbackUrl = new URL(request.url);
    const callbackState = callbackUrl.searchParams.get('state') ?? '';
    const transaction = transactions.find(
      (candidate) => callbackState !== '' && constantTimeEqual(callbackState, candidate.state),
    );
    if (transaction === undefined) {
      return json(400, { error: 'callback_failed' });
    }
    if (!isSafeReturnTo(transaction.returnTo)) {
      return json(400, { error: 'invalid_transaction' });
    }

    const clearTx = clearCookieFamily(prefix, 'tx', cookies, secure);
    try {
      const result = await client.handleCallback({
        callbackUrl: request.url,
        expectedState: transaction.state,
        expectedNonce: transaction.nonce,
        codeVerifier: transaction.codeVerifier,
        ...(transaction.maxAge === undefined ? {} : { maxAge: transaction.maxAge }),
      });
      const sessionNowSec = Math.floor(Date.now() / 1000);
      const session: SessionPayload = {
        tokens: result.tokens,
        user: result.user,
        exp:
          sessionNowSec +
          (result.tokens.refreshToken === undefined ? result.tokens.expiresIn : sessionTtlSec),
      };
      return redirect(transaction.returnTo, [
        ...clearTx,
        ...clearCookieFamily(prefix, 'session', cookies, secure),
        ...writeEncryptedCookie(
          sessionName,
          JSON.stringify(session),
          key,
          secure,
          session.exp - sessionNowSec,
        ),
      ]);
    } catch {
      return json(400, { error: 'callback_failed' }, clearTx);
    }
  }

  async function logout(request: Request): Promise<Response> {
    if (request.method !== 'GET' && request.method !== 'POST') {
      return json(405, { error: 'method_not_allowed' });
    }
    if (isCrossSiteRequest(request)) {
      return json(403, { error: 'cross_site_logout' });
    }
    const secure = shouldUseSecureCookies(request.url);
    const cookies = parseCookieHeader(request.headers.get('cookie'));
    const session = readValidSession(cookies, prefix, secure, key, Math.floor(Date.now() / 1000));
    const clearSession = clearCookieFamily(prefix, 'session', cookies, secure);
    let idTokenHint: string | undefined;
    if (session !== undefined) {
      idTokenHint = session.tokens.idToken;
      if (session.tokens.refreshToken !== undefined) {
        try {
          await client.revokeToken(session.tokens.refreshToken, 'refresh_token');
        } catch {
          // Local logout still proceeds if revocation fails.
        }
      }
    }
    const logoutUrl = await client.createLogoutUrl(
      idTokenHint === undefined ? {} : { idTokenHint },
    );
    return redirect(logoutUrl, clearSession);
  }

  function session(request: Request): Promise<Response> {
    const secure = shouldUseSecureCookies(request.url);
    const cookies = parseCookieHeader(request.headers.get('cookie'));
    const payload = readValidSession(cookies, prefix, secure, key, Math.floor(Date.now() / 1000));
    if (payload === undefined) {
      const hasCookie = listCookieFamily(cookies, prefix, 'session', secure).length > 0;
      return Promise.resolve(
        json(
          401,
          { error: 'unauthenticated' },
          hasCookie ? clearCookieFamily(prefix, 'session', cookies, secure) : [],
        ),
      );
    }
    return Promise.resolve(json(200, { user: payload.user, expiresAt: payload.tokens.expiresAt }));
  }

  async function backchannelLogout(request: Request): Promise<Response> {
    if (request.method !== 'POST') {
      return json(405, { error: 'method_not_allowed' });
    }
    const contentType = request.headers.get('content-type') ?? '';
    if (!contentType.includes('application/x-www-form-urlencoded')) {
      return json(400, { error: 'invalid_request' });
    }
    const body = new URLSearchParams(await request.text());
    const logoutToken = body.get('logout_token');
    if (logoutToken === null || logoutToken === '') {
      return json(400, { error: 'invalid_request' });
    }
    if (options.onBackchannelLogout === undefined) {
      return json(501, { error: 'backchannel_logout_unconfigured' });
    }
    try {
      const verified = await client.verifyLogoutToken(logoutToken);
      await options.onBackchannelLogout({
        jti: verified.jti,
        ...(verified.sid === undefined ? {} : { sid: verified.sid }),
        ...(verified.sub === undefined ? {} : { sub: verified.sub }),
      });
      return new Response(null, { status: 200, headers: { 'Cache-Control': 'no-store' } });
    } catch {
      return json(400, { error: 'invalid_request' });
    }
  }

  return { login, callback, logout, session, backchannelLogout };
}
