import { createHash } from 'node:crypto';

import { afterEach, describe, expect, it } from 'vitest';

import { computeS256CodeChallenge, createAuthBaseClient } from '../src/index.js';
import {
  createAuthBaseNextHandlers,
  decryptCookieValue,
  encryptCookieValue,
  getServerSession,
  withAuthBaseMiddleware,
} from '../src/next/index.js';
import { clientConfig, startMockOp, USER_SUB } from './helpers.js';
import type { MockOp } from './helpers.js';

const SESSION_SECRET = 'a'.repeat(32);

function cookieHeaderFrom(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((entry) => entry.split(';', 1)[0] ?? '')
    .filter((entry) => entry !== '' && !entry.endsWith('='))
    .join('; ');
}

function sessionKey(): Buffer {
  return createHash('sha256').update(SESSION_SECRET, 'utf8').digest();
}

function cookieValue(header: string, name: string): string {
  for (const part of header.split('; ')) {
    if (part.startsWith(`${name}=`)) {
      return part.slice(name.length + 1);
    }
  }
  throw new Error(`missing cookie ${name}`);
}

function rebindCookie(envelope: string, fromName: string, toName: string): string {
  const key = sessionKey();
  return encryptCookieValue(decryptCookieValue(envelope, key, fromName), key, toName);
}

describe('Next.js App Router helpers', () => {
  let op: MockOp | undefined;

  afterEach(async () => {
    await op?.close();
    op = undefined;
  });

  it('runs login, callback, session and logout with HttpOnly cookies and no localStorage', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const handlers = createAuthBaseNextHandlers(client, {
      sessionSecret: SESSION_SECRET,
      defaultReturnTo: '/dashboard',
    });

    const loginResponse = await handlers.login(
      new Request('http://127.0.0.1:3001/api/auth/login?returnTo=/dashboard'),
    );
    expect(loginResponse.status).toBe(302);
    const authorizeUrl = new URL(loginResponse.headers.get('Location') ?? '');
    expect(authorizeUrl.searchParams.get('code_challenge_method')).toBe('S256');
    const setCookie = loginResponse.headers.getSetCookie().join('\n');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Lax');
    expect(setCookie.toLowerCase()).not.toContain('localstorage');

    const txCookies = cookieHeaderFrom(loginResponse);
    const state = authorizeUrl.searchParams.get('state') ?? '';
    const nonce = authorizeUrl.searchParams.get('nonce') ?? '';
    const challenge = authorizeUrl.searchParams.get('code_challenge') ?? '';
    const code = op.issueCode({
      nonce,
      codeChallenge: challenge,
      redirectUri: op.redirectUri,
    });

    const callbackResponse = await handlers.callback(
      new Request(
        `${op.redirectUri}?code=${code}&state=${state}&iss=${encodeURIComponent(op.issuer)}`,
        { headers: { cookie: txCookies } },
      ),
    );
    expect(callbackResponse.status).toBe(302);
    expect(callbackResponse.headers.get('Location')).toBe('/dashboard');

    const sessionCookies = cookieHeaderFrom(callbackResponse);
    const sessionResponse = await handlers.session(
      new Request('http://127.0.0.1:3001/api/auth/session', {
        headers: { cookie: sessionCookies },
      }),
    );
    expect(sessionResponse.status).toBe(200);
    const sessionBody = (await sessionResponse.json()) as { user: { sub: string } };
    expect(sessionBody.user.sub).toBe(USER_SUB);

    const serverSession = await getServerSession({
      sessionSecret: SESSION_SECRET,
      request: new Request('http://127.0.0.1:3001/dashboard', {
        headers: { cookie: sessionCookies },
      }),
    });
    expect(serverSession?.user.sub).toBe(USER_SUB);

    const denied = await withAuthBaseMiddleware(new Request('http://127.0.0.1:3001/dashboard'), {
      sessionSecret: SESSION_SECRET,
      protectedPaths: ['/dashboard'],
    });
    expect(denied?.status).toBe(302);

    const allowed = await withAuthBaseMiddleware(
      new Request('http://127.0.0.1:3001/dashboard', { headers: { cookie: sessionCookies } }),
      { sessionSecret: SESSION_SECRET, protectedPaths: ['/dashboard'] },
    );
    expect(allowed).toBeNull();

    const logoutResponse = await handlers.logout(
      new Request('http://127.0.0.1:3001/api/auth/logout', {
        headers: { cookie: sessionCookies, 'sec-fetch-site': 'same-origin' },
      }),
    );
    expect(logoutResponse.status).toBe(302);
    expect(logoutResponse.headers.get('Location')).toContain('/oauth/logout');
    const logoutCookies = logoutResponse.headers.getSetCookie().join('\n');
    expect(logoutCookies).toContain('authbase_rp_session=');
    expect(logoutCookies).toContain('__Host-authbase_rp_session=');
    expect(computeS256CodeChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe(
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    );
  });

  it('rejects a callback with a tampered state cookie transaction', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const handlers = createAuthBaseNextHandlers(client, { sessionSecret: SESSION_SECRET });
    const loginResponse = await handlers.login(new Request('http://127.0.0.1:3001/api/auth/login'));
    const authorizeUrl = new URL(loginResponse.headers.get('Location') ?? '');
    const code = op.issueCode({
      nonce: authorizeUrl.searchParams.get('nonce') ?? '',
      codeChallenge: authorizeUrl.searchParams.get('code_challenge') ?? '',
      redirectUri: op.redirectUri,
    });
    const callbackResponse = await handlers.callback(
      new Request(`${op.redirectUri}?code=${code}&state=wrong-state`, {
        headers: { cookie: cookieHeaderFrom(loginResponse) },
      }),
    );
    expect(callbackResponse.status).toBe(400);
    expect(callbackResponse.headers.getSetCookie().join('\n')).not.toContain('Max-Age=0');
  });

  it('protects application routes by default and leaves auth routes public', async () => {
    const loginAllowed = await withAuthBaseMiddleware(
      new Request('http://127.0.0.1:3001/api/auth/login'),
      { sessionSecret: SESSION_SECRET },
    );
    expect(loginAllowed).toBeNull();

    const denied = await withAuthBaseMiddleware(new Request('http://127.0.0.1:3001/dashboard'), {
      sessionSecret: SESSION_SECRET,
    });
    expect(denied?.status).toBe(302);
  });

  it('reads the session cookie when getServerSession is called with cookies only', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const handlers = createAuthBaseNextHandlers(client, {
      sessionSecret: SESSION_SECRET,
      defaultReturnTo: '/dashboard',
    });
    const loginResponse = await handlers.login(
      new Request('http://127.0.0.1:3001/api/auth/login?returnTo=/dashboard'),
    );
    const authorizeUrl = new URL(loginResponse.headers.get('Location') ?? '');
    const code = op.issueCode({
      nonce: authorizeUrl.searchParams.get('nonce') ?? '',
      codeChallenge: authorizeUrl.searchParams.get('code_challenge') ?? '',
      redirectUri: op.redirectUri,
    });
    const callbackResponse = await handlers.callback(
      new Request(
        `${op.redirectUri}?code=${code}&state=${authorizeUrl.searchParams.get('state') ?? ''}&iss=${encodeURIComponent(op.issuer)}`,
        { headers: { cookie: cookieHeaderFrom(loginResponse) } },
      ),
    );
    const sessionPair = cookieHeaderFrom(callbackResponse);
    const separator = sessionPair.indexOf('=');
    const sessionName = sessionPair.slice(0, separator);
    const sessionValue = sessionPair.slice(separator + 1);
    const serverSession = await getServerSession({
      sessionSecret: SESSION_SECRET,
      cookies: {
        get(name: string) {
          return name === sessionName ? { value: sessionValue } : undefined;
        },
      },
    });
    expect(serverSession?.user.sub).toBe(USER_SUB);
  });

  it('falls through a bad preferred session cookie to a valid alternate', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const handlers = createAuthBaseNextHandlers(client, { sessionSecret: SESSION_SECRET });
    const loginResponse = await handlers.login(new Request('http://127.0.0.1:3001/api/auth/login'));
    const authorizeUrl = new URL(loginResponse.headers.get('Location') ?? '');
    const code = op.issueCode({
      nonce: authorizeUrl.searchParams.get('nonce') ?? '',
      codeChallenge: authorizeUrl.searchParams.get('code_challenge') ?? '',
      redirectUri: op.redirectUri,
    });
    const callbackResponse = await handlers.callback(
      new Request(
        `${op.redirectUri}?code=${code}&state=${authorizeUrl.searchParams.get('state') ?? ''}&iss=${encodeURIComponent(op.issuer)}`,
        { headers: { cookie: cookieHeaderFrom(loginResponse) } },
      ),
    );
    const sessionHeader = cookieHeaderFrom(callbackResponse);
    const validAlternate = rebindCookie(
      cookieValue(sessionHeader, 'authbase_rp_session'),
      'authbase_rp_session',
      '__Host-authbase_rp_session',
    );
    const mixedCookies = `authbase_rp_session=tampered; __Host-authbase_rp_session=${validAlternate}`;
    const sessionResponse = await handlers.session(
      new Request('http://127.0.0.1:3001/api/auth/session', {
        headers: { cookie: mixedCookies },
      }),
    );
    expect(sessionResponse.status).toBe(200);
    const sessionBody = (await sessionResponse.json()) as { user: { sub: string } };
    expect(sessionBody.user.sub).toBe(USER_SUB);
    expect(sessionResponse.headers.getSetCookie().join('\n')).not.toContain('Max-Age=0');
  });

  it('completes callback when the preferred transaction cookie is leftover', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const handlers = createAuthBaseNextHandlers(client, {
      sessionSecret: SESSION_SECRET,
      defaultReturnTo: '/dashboard',
    });
    const firstLogin = await handlers.login(new Request('http://127.0.0.1:3001/api/auth/login'));
    const secondLogin = await handlers.login(new Request('http://127.0.0.1:3001/api/auth/login'));
    const authorizeUrl = new URL(secondLogin.headers.get('Location') ?? '');
    const code = op.issueCode({
      nonce: authorizeUrl.searchParams.get('nonce') ?? '',
      codeChallenge: authorizeUrl.searchParams.get('code_challenge') ?? '',
      redirectUri: op.redirectUri,
    });
    const leftoverPreferred = cookieValue(cookieHeaderFrom(firstLogin), 'authbase_rp_tx');
    const currentAlternate = rebindCookie(
      cookieValue(cookieHeaderFrom(secondLogin), 'authbase_rp_tx'),
      'authbase_rp_tx',
      '__Host-authbase_rp_tx',
    );
    const callbackResponse = await handlers.callback(
      new Request(
        `${op.redirectUri}?code=${code}&state=${authorizeUrl.searchParams.get('state') ?? ''}&iss=${encodeURIComponent(op.issuer)}`,
        {
          headers: {
            cookie: `authbase_rp_tx=${leftoverPreferred}; __Host-authbase_rp_tx=${currentAlternate}`,
          },
        },
      ),
    );
    expect(callbackResponse.status).toBe(302);
    expect(callbackResponse.headers.get('Location')).toBe('/dashboard');
  });

  it('expires leftover alternate transaction cookies on login', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const handlers = createAuthBaseNextHandlers(client, { sessionSecret: SESSION_SECRET });
    const loginResponse = await handlers.login(
      new Request('http://127.0.0.1:3001/api/auth/login', {
        headers: { cookie: '__Host-authbase_rp_tx=leftover' },
      }),
    );
    const setCookie = loginResponse.headers.getSetCookie().join('\n');
    expect(setCookie).toContain('__Host-authbase_rp_tx=');
    expect(setCookie).toContain('Max-Age=0');
    expect(cookieHeaderFrom(loginResponse)).toContain('authbase_rp_tx=');
  });

  it('rejects a cross-site logout navigation', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const handlers = createAuthBaseNextHandlers(client, { sessionSecret: SESSION_SECRET });
    const response = await handlers.logout(
      new Request('http://127.0.0.1:3001/api/auth/logout', {
        headers: { 'sec-fetch-site': 'cross-site' },
      }),
    );
    expect(response.status).toBe(403);
  });
});
